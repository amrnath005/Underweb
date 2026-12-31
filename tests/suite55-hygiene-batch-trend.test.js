// tests/suite55-hygiene-batch-trend.test.js
// Verifies Category 43 ResponseHygieneAuditor, PlainEnglishTranslator/RemediationBlueprint HYGIENE_* rules,
// trend-chart SVG escaping, and bin/underweb-cli.js --input-dir batch auditing + SARIF/Markdown/JSON output.

import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawnSync } from 'child_process';
import { ResponseHygieneAuditor } from '../src/security/response-hygiene-auditor.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';
import { PlainEnglishTranslator } from '../src/security/plain-english-translator.js';
import { RemediationBlueprint } from '../src/security/remediation-blueprint.js';
import { renderTrendChartSvg } from '../src/ui/dashboard/panels/trend-chart.js';

const CLI_PATH = path.resolve(process.cwd(), 'bin', 'underweb-cli.js');

export function runSuite55Tests(suite, assert) {
  suite('Suite 55: Response Hygiene Auditor (Cat 43), Trend Chart & Batch CLI', () => {
    // 1. Direct unit checks for all 7 ResponseHygieneAuditor findings
    const mainHeaders = {
      'permissions-policy': 'camera=*, geolocation=*',
      'server': 'nginx/1.24.0',
      'x-powered-by': 'Express 4.18.2'
    };
    const session = {
      url: 'https://hygiene-test.example.com/',
      primaryDomain: 'hygiene-test.example.com',
      primaryApex: 'example.com',
      security: { isHttps: true, headers: mainHeaders },
      requests: [
        {
          url: 'https://hygiene-test.example.com/',
          type: 'main_frame',
          status: 200,
          responseHeaders: mainHeaders
        },
        {
          url: 'https://hygiene-test.example.com/uploads/avatar.svg',
          type: 'image',
          status: 200,
          responseHeaders: { 'content-type': 'image/svg+xml' }
        },
        {
          url: 'https://hygiene-test.example.com/auth/logout',
          type: 'xmlhttprequest',
          status: 200,
          responseHeaders: { 'content-type': 'application/json' }
        },
        {
          url: 'https://hygiene-test.example.com/api/v1/profile',
          type: 'xmlhttprequest',
          status: 200,
          responseHeaders: {
            'content-type': 'application/json',
            'timing-allow-origin': '*'
          }
        },
        {
          url: 'https://hygiene-test.example.com/reports/export.csv',
          type: 'other',
          status: 200,
          responseHeaders: {
            'content-type': 'text/csv; charset=utf-8'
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

    const hy = ResponseHygieneAuditor.analyze(session, mainHeaders);
    const hyIds = new Set(hy.findings.map(f => f.id));

    assert(hyIds.has('HYGIENE_PERMISSIONS_POLICY_WILDCARD'), 'Detects Permissions-Policy wildcard "*" on camera/geolocation');
    assert(hyIds.has('HYGIENE_SERVER_VERSION_BANNER'), 'Detects exact software version in Server / X-Powered-By');
    assert(hyIds.has('HYGIENE_INLINE_SVG_ACTIVE_CONTENT'), 'Detects inline image/svg+xml without attachment or sandbox');
    assert(hyIds.has('HYGIENE_LOGOUT_MISSING_CLEAR_SITE_DATA'), 'Detects logout endpoint missing Clear-Site-Data header');
    assert(hyIds.has('HYGIENE_TIMING_ALLOW_ORIGIN_WILDCARD'), 'Detects Timing-Allow-Origin: * on /api/ route');
    assert(hyIds.has('HYGIENE_DOWNLOAD_DISPOSITION_NOSNIFF'), 'Detects CSV download missing attachment / nosniff');
    assert(hyIds.has('HYGIENE_API_MISSING_NOINDEX'), 'Detects API route missing X-Robots-Tag: noindex');
    assert(hy.stats.wildcardPermissionsCount === 2, 'Counts both camera=* and geolocation=* directives');
    assert(hy.stats.versionBannersCount === 2, 'Captures both nginx and Express version banners');

    // 2. Clean response produces zero hygiene findings
    const cleanMain = {
      'permissions-policy': 'camera=(), geolocation=()',
      'server': 'cloudflare',
      'x-content-type-options': 'nosniff'
    };
    const cleanSession = {
      url: 'https://clean.example.com/',
      primaryDomain: 'clean.example.com',
      primaryApex: 'example.com',
      security: { isHttps: true, headers: cleanMain },
      requests: [
        {
          url: 'https://clean.example.com/uploads/logo.svg',
          type: 'image',
          status: 200,
          responseHeaders: { 'content-type': 'image/svg+xml', 'content-disposition': 'attachment', 'content-security-policy': 'sandbox' }
        },
        {
          url: 'https://clean.example.com/logout',
          type: 'xmlhttprequest',
          status: 200,
          responseHeaders: { 'clear-site-data': '"cache", "cookies", "storage"' }
        },
        {
          url: 'https://clean.example.com/api/v1/health',
          type: 'xmlhttprequest',
          status: 200,
          responseHeaders: { 'content-type': 'application/json', 'x-robots-tag': 'noindex, nofollow' }
        },
        {
          url: 'https://clean.example.com/files/doc.pdf',
          type: 'other',
          status: 200,
          responseHeaders: { 'content-type': 'application/pdf', 'content-disposition': 'attachment', 'x-content-type-options': 'nosniff' }
        }
      ],
      runtime: { apis: [], scripts: [], fetchedScripts: [], inlineScripts: [], globals: [], storage: { cookies: [] } }
    };
    const cleanHy = ResponseHygieneAuditor.analyze(cleanSession, cleanMain);
    assert(cleanHy.findings.length === 0, 'Clean hardened headers produce 0 response hygiene findings');

    // 3. Integration with SecurityAnalyzer Category 43, PlainEnglishTranslator, and RemediationBlueprint
    const secReport = SecurityAnalyzer.analyze(session, []);
    assert(secReport.responseHygiene && secReport.responseHygiene.findings.length === 7, 'SecurityAnalyzer attaches Category 43 responseHygiene report');
    const secHyFinding = secReport.findings.find(f => f.id === 'HYGIENE_PERMISSIONS_POLICY_WILDCARD');
    assert(Boolean(secHyFinding), 'SecurityAnalyzer merges HYGIENE_* findings into report.findings');
    const plain = PlainEnglishTranslator.translateFinding(secHyFinding || { id: 'HYGIENE_SERVER_VERSION_BANNER', title: 'banner' });
    assert(Boolean(plain && plain.whatIsOpen && plain.simpleFix), 'PlainEnglishTranslator translates HYGIENE_* finding');
    const bp = RemediationBlueprint.build(secHyFinding || { id: 'HYGIENE_SERVER_VERSION_BANNER', title: 'banner' });
    assert(Boolean(bp && bp.exactFix && bp.exactFix.includes('Permissions-Policy')), 'RemediationBlueprint provides exactFix for HYGIENE_*');

    // 4. Zero-dependency SVG Trend Chart rendering & XSS escaping
    const emptySvg = renderTrendChartSvg([]);
    assert(emptySvg.includes('Save at least 1 assessed session snapshot'), 'Trend chart renders friendly empty state');
    const oneSvg = renderTrendChartSvg([{ label: 'single.test', score: 92, grade: 'A' }]);
    assert(oneSvg.includes('<svg') && oneSvg.includes('<circle') && !oneSvg.includes('<path d="M'), 'Single-point trend chart draws dot without line area');
    const xssSvg = renderTrendChartSvg([
      { label: '<script>x</script>', score: 61, grade: 'D' },
      { label: 'day2.test', score: 88, grade: 'A' }
    ]);
    assert(xssSvg.includes('<svg') && xssSvg.includes('path d="M') && !xssSvg.includes('<script>'), 'Multi-point trend chart draws line and escapes HTML/script labels');

    // 5. Batch CLI --input-dir mode (dedup, SARIF 2.1.0, Markdown, JSON, exit codes)
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uw-batch-cli-'));
    try {
      const cap1 = path.join(tmpDir, '01-home.har');
      const cap2 = path.join(tmpDir, '02-api.json');
      const harDoc = {
        log: {
          version: '1.2',
          pages: [{ title: 'Home', startedDateTime: '2026-12-30T10:00:00.000Z' }],
          entries: [
            {
              request: { method: 'GET', url: 'https://batch.example.com/', headers: [] },
              response: {
                status: 200,
                httpVersion: 'HTTP/2',
                headers: [
                  { name: 'server', value: 'nginx/1.24.0' },
                  { name: 'permissions-policy', value: 'camera=*' }
                ],
                content: { mimeType: 'text/html', size: 120, text: '<html><body>hi</body></html>' }
              }
            }
          ]
        }
      };
      // Intentional duplicate finding target + a second capture
      const snap2 = {
        url: 'https://batch.example.com/',
        primaryDomain: 'batch.example.com',
        primaryApex: 'example.com',
        security: { isHttps: true, headers: { server: 'nginx/1.24.0', 'permissions-policy': 'camera=*' } },
        requests: [
          {
            url: 'https://batch.example.com/api/v1/items',
            type: 'xmlhttprequest',
            status: 500,
            responseHeaders: { 'content-type': 'application/json' }
          }
        ],
        runtime: { apis: [], scripts: [], fetchedScripts: [], inlineScripts: [], globals: [], storage: { cookies: [] } }
      };
      fs.writeFileSync(cap1, JSON.stringify(harDoc), 'utf8');
      fs.writeFileSync(cap2, JSON.stringify(snap2), 'utf8');

      // JSON batch output with --fail-on NONE -> exit 0
      const jsonRun = spawnSync(process.execPath, [CLI_PATH, '--input-dir', tmpDir, '--format', 'json', '--fail-on', 'NONE'], { encoding: 'utf8' });
      assert(jsonRun.status === 0, 'Batch CLI JSON mode with --fail-on NONE exits 0');
      const parsedJson = JSON.parse(jsonRun.stdout);
      assert(parsedJson.mode === 'batch' && parsedJson.pagesScanned === 2, 'Batch CLI reports mode=batch and pagesScanned=2');
      assert(parsedJson.totalBugs >= 1, 'Batch CLI aggregates runtime/HTTP 5xx bugs across captures');
      const dupes = parsedJson.findings.filter(f => f.id === 'HYGIENE_PERMISSIONS_POLICY_WILDCARD');
      assert(dupes.length === 1, 'Batch CLI deduplicates identical findings across captures');

      // SARIF batch output
      const sarifOut = path.join(tmpDir, 'batch.sarif.json');
      const sarifRun = spawnSync(process.execPath, [CLI_PATH, '--input-dir', tmpDir, '--format', 'sarif', '--fail-on', 'NONE', '--output', sarifOut], { encoding: 'utf8' });
      assert(sarifRun.status === 0 && fs.existsSync(sarifOut), 'Batch CLI writes SARIF 2.1.0 file');
      const sarifObj = JSON.parse(fs.readFileSync(sarifOut, 'utf8'));
      assert(sarifObj.version === '2.1.0' && Array.isArray(sarifObj.runs) && sarifObj.runs[0].results.length > 0, 'Batch SARIF 2.1.0 contains unified results');

      // Markdown batch output
      const mdRun = spawnSync(process.execPath, [CLI_PATH, '--input-dir', tmpDir, '--format', 'markdown', '--fail-on', 'NONE'], { encoding: 'utf8' });
      assert(mdRun.status === 0 && mdRun.stdout.includes('Underweb Batch Audit Report') && mdRun.stdout.includes('01-home.har') && mdRun.stdout.includes('02-api.json'), 'Batch CLI renders Markdown summary table');

      // Gate failure exit code 1 with --fail-on HIGH (missing CSP/HSTS or 5xx/high findings)
      const failRun = spawnSync(process.execPath, [CLI_PATH, '--input-dir', tmpDir, '--fail-on', 'LOW'], { encoding: 'utf8' });
      assert(failRun.status === 1 && failRun.stdout.includes('FAIL'), 'Batch CLI exits 1 when findings exceed --fail-on threshold');

      // Empty directory exits 2
      const emptyDir = path.join(tmpDir, 'empty');
      fs.mkdirSync(emptyDir);
      const emptyRun = spawnSync(process.execPath, [CLI_PATH, '--input-dir', emptyDir], { encoding: 'utf8' });
      assert(emptyRun.status === 2, 'Batch CLI exits 2 on directory with no .har/.json files');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
}
