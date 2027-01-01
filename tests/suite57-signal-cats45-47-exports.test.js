// tests/suite57-signal-cats45-47-exports.test.js
// Verifies Wave D:
// - FindingDeduplicator (53x postMessage -> 1 grouped finding)
// - Honest score/grade consistency (no Grade A without CSP, no false Missing CSP when PARTIALLY_ASSESSED)
// - Context snippets (±2 lines) & outbound vs inbound postMessage copy
// - Categories 45–47 (WellKnownAuditor, ThirdPartyRiskScorer, BrowserPermissionAuditor)
// - Upgraded HTML Dossier (print CSS, checkboxes, vendor table, escaping) & CLI --format html / pr-comment
// - 33 new tech signatures + 300-request performance guardrail

import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawnSync } from 'child_process';
import { FindingDeduplicator } from '../src/security/finding-deduplicator.js';
import { extractContextSnippet } from '../src/security/context-snippet.js';
import { PlainEnglishTranslator } from '../src/security/plain-english-translator.js';
import { RemediationBlueprint } from '../src/security/remediation-blueprint.js';
import { WellKnownAuditor } from '../src/security/well-known-auditor.js';
import { ThirdPartyRiskScorer } from '../src/security/third-party-risk-scorer.js';
import { BrowserPermissionAuditor } from '../src/security/browser-permission-auditor.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';
import { ComplianceMatrix } from '../src/security/compliance-matrix.js';
import { buildPrCommentMarkdown } from '../src/ui/dashboard/panels/export-utils.js';
import { FingerprintEngine } from '../src/detection/fingerprint-engine.js';

const CLI_PATH = path.resolve(process.cwd(), 'bin', 'underweb-cli.js');

export function runSuite57Tests(suite, assert) {
  suite('Suite 57: Signal Quality Pack, Categories 45-47, HTML/PR Exports & Perf Guardrail', () => {
    // 1. FindingDeduplicator collapses 53x identical postMessage findings into 1
    const spamFindings = Array.from({ length: 53 }, (_, i) => ({
      id: `POSTMESSAGE_WILDCARD_TARGET_ORIGIN_${i + 1}`,
      title: 'Wildcard targetOrigin in Outbound postMessage',
      severity: 'LOW',
      category: 'POSTMESSAGE',
      cwe: 'CWE-345',
      affectedUrl: 'https://spa.example.com/',
      evidence: `Outbound postMessage used targetOrigin "*": msg ${i + 1}`
    }));
    const dedup = FindingDeduplicator.deduplicate(spamFindings);
    assert(dedup.findings.length === 1 && dedup.collapsedCount === 52, 'Collapses 53 identical outbound postMessage warnings into 1 finding');
    assert(dedup.findings[0].occurrences === 53 && dedup.findings[0].title.includes('×53'), 'Grouped finding records occurrences=53 and (×53) title suffix');
    assert(dedup.findings[0].sampleEvidences.length === 3, 'Retains up to 3 unique sample evidences');

    // 2. Score / Grade consistency guards
    const partialTab = SecurityAnalyzer.analyze({
      url: 'https://no-headers.example.com/',
      primaryDomain: 'no-headers.example.com',
      primaryApex: 'example.com',
      security: { isHttps: true, headers: {} },
      requests: [],
      runtime: { apis: [], scripts: [], fetchedScripts: [], inlineScripts: [], globals: [], storage: { cookies: [] } }
    }, []);
    assert(partialTab.assessmentState === 'PARTIALLY_ASSESSED' && partialTab.grade === 'N/A', 'PARTIALLY_ASSESSED tab returns grade N/A (never fake Grade A)');
    assert(!partialTab.findings.some(f => f.id === 'CSP_COMPREHENSIVE_MISSING'), 'Does not emit false Missing CSP finding when headers were not captured');

    const noCspAssessed = SecurityAnalyzer.analyze({
      url: 'https://nocsp.example.com/',
      primaryDomain: 'nocsp.example.com',
      primaryApex: 'example.com',
      security: {
        isHttps: true,
        headers: {
          'strict-transport-security': 'max-age=31536000',
          'x-frame-options': 'DENY',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'strict-origin-when-cross-origin',
          'cross-origin-opener-policy': 'same-origin',
          'cross-origin-embedder-policy': 'require-corp',
          'cross-origin-resource-policy': 'same-origin'
        }
      },
      requests: [],
      runtime: { apis: [], scripts: [], fetchedScripts: [], inlineScripts: [], globals: [], storage: { cookies: [] } }
    }, []);
    assert(noCspAssessed.grade !== 'A' && noCspAssessed.score <= 84, 'Caps score/grade below A when observed headers omit CSP');

    // 3. Outbound vs inbound postMessage copy & blueprint separation
    const outPlain = PlainEnglishTranslator.translateFinding({ id: 'POSTMESSAGE_WILDCARD_TARGET_ORIGIN_1', category: 'POSTMESSAGE' });
    const outBp = RemediationBlueprint.build({ id: 'POSTMESSAGE_WILDCARD_TARGET_ORIGIN_1', category: 'POSTMESSAGE' });
    assert(outPlain.whatIsOpen.includes('Outbound') && outPlain.hackerAngle.includes('NOT by itself'), 'PlainEnglishTranslator distinguishes outbound postMessage wildcard');
    assert(outBp.weakSection.includes('Outbound') && outBp.exactFix.includes('TARGET_ORIGIN'), 'RemediationBlueprint emits outbound targetOrigin fix');

    // 4. Surrounding context snippet helper
    const code = 'const a = 1;\nconst b = 2;\nconst c = location.href;\nconst d = 4;\nconst e = 5;';
    const snip = extractContextSnippet(code, 3, 11, 1, 120);
    assert(snip.includes('>    3 | const c = location.href;') && snip.includes('   2 | const b = 2;') && snip.includes('   4 | const d = 4;'), 'extractContextSnippet captures ±1 surrounding lines with marker');

    // 5. Category 45: WellKnownAuditor
    const wk = WellKnownAuditor.analyze({
      url: 'https://wk.example.com/',
      requests: [
        { url: 'https://wk.example.com/.well-known/security.txt', status: 200, responseBody: 'Policy: https://wk.example.com/policy\nExpires: 2020-01-01T00:00:00.000Z' },
        { url: 'https://wk.example.com/robots.txt', status: 200, responseBody: 'User-agent: *\nDisallow: /admin/\nDisallow: /backup-db/' },
        { url: 'https://wk.example.com/manifest.json', status: 200, responseBody: JSON.stringify({ start_url: 'http://wk.example.com/', scope: 'https://other.org/' }) }
      ]
    });
    const wkIds = new Set(wk.findings.map(f => f.id));
    assert(wkIds.has('WELLKNOWN_SECURITY_TXT_MISSING_CONTACT'), 'Detects security.txt missing Contact field');
    assert(wkIds.has('WELLKNOWN_SECURITY_TXT_EXPIRED'), 'Detects expired security.txt');
    assert(wkIds.has('WELLKNOWN_ROBOTS_SENSITIVE_DISALLOW'), 'Detects sensitive Disallow paths in robots.txt');
    assert(wkIds.has('WELLKNOWN_MANIFEST_OVERBROAD_SCOPE'), 'Detects insecure/cross-origin PWA manifest scope');

    // 6. Category 46: ThirdPartyRiskScorer
    const tpr = ThirdPartyRiskScorer.analyze({
      url: 'https://shop.example.com/',
      primaryApex: 'example.com',
      requests: [
        { url: 'https://analytics.vendor.net/tracker.js', host: 'analytics.vendor.net', type: 'script', status: 200, requestHeaders: { cookie: 'a=1' } },
        { url: 'https://cdn.static.org/logo.png', host: 'cdn.static.org', type: 'image', status: 200 }
      ]
    }, { missingSri: ['https://analytics.vendor.net/tracker.js'] });
    assert(tpr.vendors.length === 2 && tpr.highestRiskVendor.host === 'analytics.vendor.net', 'Ranks higher-risk third-party script vendor first');
    assert(tpr.highestRiskVendor.riskScore >= 70 && tpr.findings.some(f => f.id === 'VENDOR_HIGH_RISK_THIRD_PARTY'), 'Emits VENDOR_HIGH_RISK_THIRD_PARTY for high-blast-radius script host');

    // 7. Category 47: BrowserPermissionAuditor
    const bpAud = BrowserPermissionAuditor.analyze({
      url: 'https://app.example.com/',
      runtime: {
        inlineScripts: ['navigator.mediaDevices.getUserMedia({ video: true }); navigator.clipboard.readText();']
      }
    }, {});
    assert(bpAud.detectedApis.length === 2 && bpAud.unrestrictedApis.length === 2, 'Detects camera & clipboard-read usage missing Permissions-Policy');
    assert(bpAud.findings.some(f => f.id === 'PERM_API_UNRESTRICTED_BY_POLICY'), 'Emits PERM_API_UNRESTRICTED_BY_POLICY finding');

    // 8. Upgraded HTML Dossier & PR comment formatter
    const fullSec = SecurityAnalyzer.analyze({
      url: 'https://full.example.com/',
      primaryDomain: 'full.example.com',
      primaryApex: 'example.com',
      security: { isHttps: true, headers: { server: 'nginx/1.24.0' } },
      requests: [
        { url: 'https://analytics.vendor.net/tracker.js', host: 'analytics.vendor.net', type: 'script', status: 200, requestHeaders: { cookie: 'x=1' } },
        { url: 'https://full.example.com/robots.txt', status: 200, responseBody: 'Disallow: /admin/' }
      ],
      runtime: {
        postMessages: spamFindings.slice(0, 5).map(() => ({ targetOrigin: '*', isWildcard: true, payloadPreview: 'ping' })),
        inlineScripts: ['<script>bad</script>; navigator.geolocation.getCurrentPosition(() => {});'],
        scripts: [], fetchedScripts: [], apis: [], globals: [], storage: { cookies: [] }
      }
    }, []);
    assert(fullSec.rawFindingsCount > fullSec.totalFindings && fullSec.collapsedDuplicatesCount >= 4, 'SecurityAnalyzer exposes rawFindingsCount and collapsedDuplicatesCount');
    assert(fullSec.wellKnown && fullSec.thirdPartyRisk && fullSec.browserPermissions, 'SecurityAnalyzer attaches Categories 45-47 reports');

    const html = ComplianceMatrix.exportHtmlDossier(fullSec, [{ name: 'Umami' }]);
    assert(html.includes('@media print') && html.includes('type="checkbox"') && html.includes('Third-Party Vendor Risk Ranking'), 'HTML Dossier includes print CSS, interactive checkboxes, and vendor table');
    assert(!html.includes('<script>bad</script>'), 'HTML Dossier escapes embedded script text safely');

    const prMd = buildPrCommentMarkdown(fullSec, { passed: false, threshold: 'HIGH', counts: { critical: 0, high: 1, medium: 0, low: 1, info: 0 } }, { scoreDelta: -6, gateStatus: 'FAIL_REGRESSION' });
    assert(prMd.includes('Underweb Passive Security Gate: **FAIL**') && prMd.includes('-6 pts'), 'PR comment card formats gate verdict and score delta');

    // 9. New tech signatures detection spot-check
    const techs = FingerprintEngine.detect({
      url: 'https://modern.example.com/',
      security: { isHttps: true, headers: { 'x-powered-by': 'Hono', 'cf-pages-project': 'demo' } },
      requests: [
        { url: 'https://challenges.cloudflare.com/turnstile/v0/api.js', type: 'script' },
        { url: 'https://cdn.paddle.com/paddle/v2/paddle.js', type: 'script' }
      ],
      runtime: {
        globals: ['umami'],
        apis: [{ url: 'https://my.convex.cloud/api/query' }],
        domMetrics: { scripts: ['https://cdn.paddle.com/paddle/v2/paddle.js'] }
      }
    });
    const techIds = new Set(techs.map(t => t.techId || t.id));
    assert(techIds.has('hono') && techIds.has('cloudflare-pages') && techIds.has('cloudflare-turnstile') && techIds.has('paddle') && techIds.has('convex'), 'Detects new Hono, Cloudflare Pages, Turnstile, Paddle & Convex signatures');

    // 10. CLI --format html & --format pr-comment
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uw-s57-'));
    try {
      const snap = path.join(tmpDir, 's57.json');
      fs.writeFileSync(snap, JSON.stringify({
        url: 'https://cli57.example.com/',
        primaryDomain: 'cli57.example.com',
        primaryApex: 'example.com',
        security: { isHttps: true, headers: { server: 'nginx/1.24.0' } },
        requests: [],
        runtime: { apis: [], scripts: [], fetchedScripts: [], inlineScripts: [], globals: [], storage: { cookies: [] } }
      }), 'utf8');

      const htmlRun = spawnSync(process.execPath, [CLI_PATH, '--input', snap, '--format', 'html', '--fail-on', 'NONE'], { encoding: 'utf8' });
      assert(htmlRun.status === 0 && htmlRun.stdout.includes('<!DOCTYPE html>') && htmlRun.stdout.includes('@media print'), 'CLI --format html outputs standalone printable HTML dossier');

      const prRun = spawnSync(process.execPath, [CLI_PATH, '--input', snap, '--format', 'pr-comment', '--fail-on', 'NONE'], { encoding: 'utf8' });
      assert(prRun.status === 0 && prRun.stdout.includes('Underweb Passive Security Gate:'), 'CLI --format pr-comment outputs PR comment card');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // 11. Performance guardrail: 300-request synthetic capture completes quickly
    const perfReqs = Array.from({ length: 300 }, (_, i) => ({
      url: `https://${i % 5 === 0 ? `cdn${i % 10}.external.net` : 'perf.example.com'}/res/${i}.js`,
      host: i % 5 === 0 ? `cdn${i % 10}.external.net` : 'perf.example.com',
      type: i % 3 === 0 ? 'script' : 'xmlhttprequest',
      status: 200,
      responseHeaders: { 'content-type': i % 3 === 0 ? 'application/javascript' : 'application/json' }
    }));
    const t0 = Date.now();
    const perfReport = SecurityAnalyzer.analyze({
      url: 'https://perf.example.com/',
      primaryDomain: 'perf.example.com',
      primaryApex: 'example.com',
      security: { isHttps: true, headers: { server: 'cloudflare', 'x-content-type-options': 'nosniff' } },
      requests: perfReqs,
      runtime: { apis: [], scripts: [], fetchedScripts: [], inlineScripts: [], globals: [], storage: { cookies: [] } }
    }, []);
    const elapsedMs = Date.now() - t0;
    assert(perfReport && elapsedMs < 2000, `300-request SecurityAnalyzer pass finishes under 2000ms (${elapsedMs}ms)`);
  });
}
