// tests/suite56-authcache-hardening-scope.test.js
// Verifies Category 44 AuthCacheAuditor, PlainEnglishTranslator/RemediationBlueprint AUTHCACHE_* rules,
// HardeningPackGenerator 14 targets (FastAPI, Caddy, Cloudflare Worker),
// and CLI --scope regression fix, --min-score gate, and --format hardening export.

import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawnSync } from 'child_process';
import { AuthCacheAuditor } from '../src/security/auth-cache-auditor.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';
import { PlainEnglishTranslator } from '../src/security/plain-english-translator.js';
import { RemediationBlueprint } from '../src/security/remediation-blueprint.js';
import { HardeningPackGenerator } from '../src/security/hardening-pack-generator.js';

const CLI_PATH = path.resolve(process.cwd(), 'bin', 'underweb-cli.js');

export function runSuite56Tests(suite, assert) {
  suite('Suite 56: Auth/Cache Auditor (Cat 44), 14 Hardening Packs & CLI Scope/Score Gates', () => {
    const sampleSession = {
      url: 'https://auth-test.example.com/',
      primaryDomain: 'auth-test.example.com',
      primaryApex: 'example.com',
      security: { isHttps: true, headers: { 'cache-control': 'private' } },
      requests: [
        {
          url: 'https://auth-test.example.com/api/v1/account',
          type: 'xmlhttprequest',
          status: 200,
          requestHeaders: { authorization: 'Bearer placeholder' },
          responseHeaders: {
            'cache-control': 'public, max-age=300',
            'content-type': 'application/json',
            'access-control-allow-origin': 'https://app.example.com'
          }
        },
        {
          url: 'https://auth-test.example.com/oauth/callback',
          type: 'main_frame',
          status: 302,
          responseHeaders: {
            location: 'http://auth-test.example.com/done?access_token=redacted_sample'
          }
        },
        {
          url: 'http://auth-test.example.com/admin/console',
          type: 'main_frame',
          status: 401,
          responseHeaders: {
            'www-authenticate': 'Basic realm="Admin"'
          }
        },
        {
          url: 'https://auth-test.example.com/login',
          type: 'xmlhttprequest',
          status: 200,
          responseHeaders: {
            'cache-control': 'no-store',
            'set-cookie': '__Host-sid=abc; Domain=example.com; Path=/app'
          }
        }
      ],
      runtime: {
        apis: [],
        scripts: [],
        fetchedScripts: [],
        inlineScripts: [],
        globals: [],
        storage: { localStorageCount: 0, localStorageKeys: [], sessionStorageCount: 0, indexedDbDatabases: [], cookies: [] }
      }
    };

    const ac = AuthCacheAuditor.analyze(sampleSession, sampleSession.security.headers);
    const ids = new Set(ac.findings.map(f => f.id));

    assert(ids.has('AUTHCACHE_SENSITIVE_RESPONSE_CACHEABLE'), 'Detects cacheable sensitive/authenticated response');
    assert(ids.has('AUTHCACHE_AUTH_RESPONSE_MISSING_VARY_COOKIE'), 'Detects shared-cache auth response missing Vary: Cookie/Authorization');
    assert(ids.has('AUTHCACHE_CORS_MISSING_VARY_ORIGIN'), 'Detects dynamic ACAO missing Vary: Origin');
    assert(ids.has('AUTHCACHE_UNSAFE_REDIRECT_LOCATION'), 'Detects TLS downgrade and token query string in redirect Location');
    assert(ids.has('AUTHCACHE_BASIC_AUTH_CHALLENGE'), 'Detects HTTP Basic auth challenge over cleartext HTTP');
    assert(ids.has('AUTHCACHE_COOKIE_PREFIX_VIOLATION'), 'Detects __Host- cookie prefix violating RFC 6265bis');
    const redirectEvidence = ac.findings.find(f => f.id === 'AUTHCACHE_UNSAFE_REDIRECT_LOCATION')?.evidence || '';
    assert(redirectEvidence.includes('<REDACTED>'), 'Redacts query token value in redirect Location evidence');

    // Clean baseline produces zero findings
    const clean = AuthCacheAuditor.analyze({
      url: 'https://clean.example.com/',
      requests: [
        {
          url: 'https://clean.example.com/api/v1/profile',
          status: 200,
          requestHeaders: { authorization: 'Bearer placeholder' },
          responseHeaders: {
            'cache-control': 'no-store, private',
            'access-control-allow-origin': 'https://app.example.com',
            'vary': 'Origin, Authorization',
            'set-cookie': '__Host-sid=abc; Secure; HttpOnly; SameSite=Lax; Path=/'
          }
        },
        {
          url: 'https://clean.example.com/redirect',
          status: 302,
          responseHeaders: { location: 'https://clean.example.com/dashboard' }
        }
      ]
    }, { 'cache-control': 'no-store' });
    assert(clean.findings.length === 0, 'Hardened auth/cache/redirect/cookie responses yield 0 findings');

    // Category 44 integration + translator + blueprint
    const sec = SecurityAnalyzer.analyze(sampleSession, []);
    assert(sec.authCache && sec.authCache.findings.length === 6, 'SecurityAnalyzer attaches Category 44 authCache report');
    const acFinding = sec.findings.find(f => f.id === 'AUTHCACHE_SENSITIVE_RESPONSE_CACHEABLE');
    assert(Boolean(acFinding), 'SecurityAnalyzer merges AUTHCACHE_* findings into report.findings');
    const plain = PlainEnglishTranslator.translateFinding(acFinding);
    assert(Boolean(plain && plain.whatIsOpen && plain.simpleFix), 'PlainEnglishTranslator translates AUTHCACHE_* findings');
    const bp = RemediationBlueprint.build(acFinding);
    assert(Boolean(bp && bp.exactFix && bp.exactFix.includes('no-store')), 'RemediationBlueprint emits exact no-store fix');

    // New HardeningPackGenerator targets (14 total)
    const fastapiPack = HardeningPackGenerator.generate(sec, [], 'fastapi');
    assert(fastapiPack.filename === 'security_headers_middleware.py' && fastapiPack.content.includes('BaseHTTPMiddleware'), 'Generates FastAPI/Starlette middleware pack');
    const caddyPack = HardeningPackGenerator.generate(sec, [], 'caddy');
    assert(caddyPack.filename === 'Caddyfile.security' && caddyPack.content.includes('underweb_security_headers'), 'Generates Caddy security snippet');
    const cfPack = HardeningPackGenerator.generate(sec, [], 'cf-worker');
    assert(cfPack.filename === 'security-headers-worker.js' && cfPack.content.includes('new Headers(response.headers)'), 'Generates Cloudflare Worker header injector');

    // CLI regression fix (--scope -> scopeRules), --min-score, and --format hardening
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uw-cli-s56-'));
    try {
      const snapPath = path.join(tmpDir, 'sample.json');
      fs.writeFileSync(snapPath, JSON.stringify({
        url: 'https://in.example.com/',
        primaryDomain: 'in.example.com',
        primaryApex: 'example.com',
        security: { isHttps: true, headers: { server: 'nginx/1.24.0', 'content-type': 'text/html' } },
        requests: [
          { url: 'https://in.example.com/api/me', type: 'xmlhttprequest', status: 200, responseHeaders: { 'content-type': 'application/json' } },
          { url: 'https://thirdparty.other.org/widget.js', type: 'script', status: 200, responseHeaders: { 'content-type': 'application/javascript' } }
        ],
        runtime: { apis: [], scripts: [], fetchedScripts: [], inlineScripts: [], globals: [], storage: { cookies: [] } }
      }), 'utf8');

      const scopedRun = spawnSync(process.execPath, [
        CLI_PATH, '--input', snapPath, '--scope', '*.example.com', '--format', 'json', '--fail-on', 'NONE'
      ], { encoding: 'utf8' });
      assert(scopedRun.status === 0, 'CLI --scope JSON mode exits 0 with --fail-on NONE');
      const scopedJson = JSON.parse(scopedRun.stdout);
      assert(scopedJson.scopeAudit && scopedJson.scopeAudit.hasExplicitRules === true, 'CLI passes scopeRules properly to SecurityAnalyzer');
      assert(scopedJson.scopeAudit.outOfScopeCount >= 1, 'CLI scopeRules flags thirdparty.other.org as out-of-scope');

      const minScoreFail = spawnSync(process.execPath, [
        CLI_PATH, '--input', snapPath, '--fail-on', 'NONE', '--min-score', '99'
      ], { encoding: 'utf8' });
      assert(minScoreFail.status === 1 && minScoreFail.stdout.includes('Min Score Gate') && minScoreFail.stdout.includes('FAIL'), 'CLI exits 1 when score is below --min-score');

      const hardeningRun = spawnSync(process.execPath, [
        CLI_PATH, '--input', snapPath, '--format', 'hardening', '--platform', 'caddy'
      ], { encoding: 'utf8' });
      assert(hardeningRun.status === 0 && hardeningRun.stdout.includes('underweb_security_headers'), 'CLI --format hardening --platform caddy outputs Caddyfile snippet');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
}
