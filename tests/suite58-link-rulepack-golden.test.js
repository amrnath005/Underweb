// tests/suite58-link-rulepack-golden.test.js
// Verifies Wave E:
// - Category 48 LinkIntegrityAuditor (all 5 checks + clean baseline + translator/blueprint)
// - RulePackIO portable JSON export/import, schema checks & size guard
// - 3 anonymized real-world golden regression snapshots (SPA behind CDN, SaaS API app, E-commerce storefront)

import { LinkIntegrityAuditor } from '../src/security/link-integrity-auditor.js';
import { RulePackIO } from '../src/security/rule-pack-io.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';
import { PlainEnglishTranslator } from '../src/security/plain-english-translator.js';
import { RemediationBlueprint } from '../src/security/remediation-blueprint.js';

export function runSuite58Tests(suite, assert) {
  suite('Suite 58: Link Integrity (Cat 48), RulePackIO & Golden Site Regressions', () => {
    // 1. All 5 LinkIntegrityAuditor findings
    const dirtyHtml = `
      <!doctype html>
      <html>
        <head>
          <base href="http://evil-cdn.other.org/assets/">
          <link rel="canonical" href="http://site.example.com/">
          <link rel="preload" href="http://cdn.example.com/app.js" as="script">
        </head>
        <body>
          <form method="POST" action="http://site.example.com/submit"><button>Go</button></form>
          <a href="https://external.example.org/docs" target="_blank">Docs</a>
          <a href="javascript:doThing()">Run</a>
        </body>
      </html>`;
    const dirtySession = {
      url: 'https://site.example.com/',
      primaryDomain: 'site.example.com',
      primaryApex: 'example.com',
      security: { isHttps: true, headers: { 'content-type': 'text/html' } },
      requests: [
        {
          url: 'https://site.example.com/',
          type: 'main_frame',
          status: 200,
          responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
          responseBody: dirtyHtml
        }
      ],
      runtime: { apis: [], scripts: [], fetchedScripts: [], inlineScripts: [], globals: [], storage: { cookies: [] } }
    };

    const li = LinkIntegrityAuditor.analyze(dirtySession);
    const liIds = new Set(li.findings.map(f => f.id));
    assert(liIds.has('LINK_EXTERNAL_HTTP_FORM_ACTION'), 'Detects cleartext http:// form action on HTTPS page');
    assert(liIds.has('LINK_BASE_TAG_EXTERNAL_ORIGIN'), 'Detects external/insecure <base href> tag');
    assert(liIds.has('LINK_MIXED_CANONICAL_OR_PRELOAD'), 'Detects cleartext http:// canonical/preload link');
    assert(liIds.has('LINK_TABNABBING_MISSING_REL'), 'Detects target="_blank" anchor missing rel="noopener noreferrer"');
    assert(liIds.has('LINK_JAVASCRIPT_URI_HREF'), 'Detects inline javascript: URI in href/action');

    // Clean HTML baseline
    const cleanLi = LinkIntegrityAuditor.analyze({
      url: 'https://clean.example.com/',
      security: { isHttps: true },
      requests: [{
        url: 'https://clean.example.com/',
        type: 'main_frame',
        status: 200,
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: '<html><head><link rel="canonical" href="https://clean.example.com/"></head><body><form action="/save"></form><a href="https://docs.example.org" target="_blank" rel="noopener noreferrer">Docs</a></body></html>'
      }]
    });
    assert(cleanLi.findings.length === 0, 'Clean HTTPS HTML links/forms yield 0 LinkIntegrityAuditor findings');

    // Category 48 integration + translator + blueprint
    const sec = SecurityAnalyzer.analyze(dirtySession, []);
    assert(sec.linkIntegrity && sec.linkIntegrity.findings.length === 5, 'SecurityAnalyzer attaches Category 48 linkIntegrity report');
    const linkFinding = sec.findings.find(f => f.id === 'LINK_BASE_TAG_EXTERNAL_ORIGIN');
    assert(Boolean(linkFinding), 'SecurityAnalyzer merges LINK_* findings into report.findings');
    const pe = PlainEnglishTranslator.translateFinding(linkFinding);
    const bp = RemediationBlueprint.build(linkFinding);
    assert(Boolean(pe && pe.whatIsOpen && pe.simpleFix), 'PlainEnglishTranslator translates LINK_* findings');
    assert(Boolean(bp && bp.exactFix && bp.exactFix.includes('base-uri')), 'RemediationBlueprint provides exact CSP base-uri fix');

    // 2. RulePackIO portable export/import & guards
    const sampleTpl = JSON.stringify([{
      id: 'CUSTOM_INTERNAL_HEADER',
      info: { name: 'Internal Debug Header', severity: 'LOW' },
      matchers: [{ type: 'header', name: 'x-internal-debug', pattern: 'true' }]
    }]);
    const exported = RulePackIO.exportPack(sampleTpl, 'admin-v2, internal-api, staging');
    const imported = RulePackIO.importPack(exported);
    assert(imported.ok === true && imported.templates.length === 1 && imported.secListWords.length === 3, 'RulePackIO round-trips custom templates and SecList words');
    assert(RulePackIO.importPack('{bad json').ok === false, 'RulePackIO rejects malformed JSON');
    assert(RulePackIO.importPack(' '.repeat(300 * 1024)).ok === false, 'RulePackIO enforces 256 KB size cap');

    // 3. Golden Regression Fixture A: Modern Static SPA behind Cloudflare (pre-existing tab, no main headers)
    const goldenSpa = SecurityAnalyzer.analyze({
      url: 'https://spa-golden.example.com/',
      primaryDomain: 'spa-golden.example.com',
      primaryApex: 'example.com',
      security: { isHttps: true, headers: {} },
      requests: [
        { url: 'https://spa-golden.example.com/assets/index-abc123.js', host: 'spa-golden.example.com', type: 'script', status: 200 },
        { url: 'https://spa-golden.example.com/cdn-cgi/rum', host: 'spa-golden.example.com', type: 'xmlhttprequest', status: 200 }
      ],
      runtime: {
        postMessages: Array.from({ length: 12 }, () => ({ targetOrigin: '*', isWildcard: true, payloadPreview: 'ui_ping' })),
        inlineScripts: [], fetchedScripts: [], scripts: [], apis: [], globals: [], storage: { cookies: [] }
      }
    }, []);
    assert(goldenSpa.assessmentState === 'PARTIALLY_ASSESSED' && goldenSpa.grade === 'N/A', 'Golden SPA (no headers) stays PARTIALLY_ASSESSED with grade N/A');
    assert(goldenSpa.collapsedDuplicatesCount >= 11, 'Golden SPA collapses repeated outbound postMessage warnings');
    assert(goldenSpa.leaks.length === 0, 'Golden SPA has zero false-positive secret leaks');

    // 4. Golden Regression Fixture B: Hardened SaaS API App (CSP + HSTS + Isolation)
    const goldenSaas = SecurityAnalyzer.analyze({
      url: 'https://saas-golden.example.com/',
      primaryDomain: 'saas-golden.example.com',
      primaryApex: 'example.com',
      security: {
        isHttps: true,
        headers: {
          'content-security-policy': "default-src 'self'; script-src 'self' 'strict-dynamic'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
          'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
          'x-frame-options': 'DENY',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'strict-origin-when-cross-origin',
          'permissions-policy': 'camera=(), microphone=(), geolocation=()',
          'cross-origin-opener-policy': 'same-origin',
          'cross-origin-embedder-policy': 'require-corp',
          'cross-origin-resource-policy': 'same-origin',
          'cache-control': 'no-store, private'
        }
      },
      requests: [
        {
          url: 'https://saas-golden.example.com/api/v1/me',
          host: 'saas-golden.example.com',
          type: 'xmlhttprequest',
          status: 200,
          responseHeaders: { 'content-type': 'application/json', 'cache-control': 'no-store, private', 'x-robots-tag': 'noindex' }
        }
      ],
      runtime: { apis: [], scripts: [], fetchedScripts: [], inlineScripts: [], globals: [], storage: { cookies: [] } }
    }, [{ name: '__Host-session', value: 'x', domain: 'saas-golden.example.com', path: '/', secure: true, httpOnly: true, sameSite: 'lax' }]);
    assert(goldenSaas.grade === 'A' && goldenSaas.score >= 90, `Golden hardened SaaS earns Grade A (${goldenSaas.score}/100)`);
    assert(goldenSaas.findings.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH').length === 0, 'Golden hardened SaaS triggers 0 CRITICAL/HIGH false positives');

    // 5. Golden Regression Fixture C: E-Commerce Storefront with Third-Party Script Vendor
    const goldenShop = SecurityAnalyzer.analyze({
      url: 'https://shop-golden.example.com/',
      primaryDomain: 'shop-golden.example.com',
      primaryApex: 'example.com',
      security: { isHttps: true, headers: { server: 'nginx/1.22.1', 'x-content-type-options': 'nosniff' } },
      requests: [
        { url: 'https://analytics.advendor.test/pixel.js', host: 'analytics.advendor.test', type: 'script', status: 200, requestHeaders: { cookie: 'vid=1' } },
        { url: 'https://cdn.static.test/hero.webp', host: 'cdn.static.test', type: 'image', status: 200 }
      ],
      runtime: { apis: [], scripts: [], fetchedScripts: [], inlineScripts: [], globals: [], storage: { cookies: [] } }
    }, []);
    assert(goldenShop.grade !== 'A', 'Golden storefront missing CSP/HSTS does not receive Grade A');
    assert(goldenShop.thirdPartyRisk && goldenShop.thirdPartyRisk.stats.totalVendors === 2, 'Golden storefront ranks both third-party vendors');
  });
}
