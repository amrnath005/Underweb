// tests/suite59-cats49-50-csv-sigs.test.js
// Verifies Wave F (50-Category & 270-Signature Milestone):
// - Category 49 ApiResponseHygieneAuditor (unbounded collection, verbose error keys, risky methods, JSONP)
// - Category 50 ContentExposureAuditor (bulk emails masked, debug query flags, HTML comment hints, JSON-LD PII)
// - buildFindingsCsv formula-injection neutralization
// - New tech signatures spot-check across Intercom, Razorpay, OpenAI, Framer & Lucide

import { ApiResponseHygieneAuditor } from '../src/security/api-response-hygiene-auditor.js';
import { ContentExposureAuditor } from '../src/security/content-exposure-auditor.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';
import { PlainEnglishTranslator } from '../src/security/plain-english-translator.js';
import { RemediationBlueprint } from '../src/security/remediation-blueprint.js';
import { buildFindingsCsv } from '../src/ui/dashboard/panels/export-utils.js';
import { FingerprintEngine } from '../src/detection/fingerprint-engine.js';

export function runSuite59Tests(suite, assert) {
  suite('Suite 59: API & Content Auditors (Cats 49-50), Findings CSV & 270 Signatures', () => {
    // 1. Category 49: ApiResponseHygieneAuditor
    const hugeItems = Array.from({ length: 210 }, (_, i) => ({ id: i }));
    const apiSession = {
      url: 'https://api-test.example.com/',
      primaryDomain: 'api-test.example.com',
      primaryApex: 'example.com',
      security: { isHttps: true, headers: { 'content-type': 'text/html' } },
      requests: [
        {
          url: 'https://api-test.example.com/api/v1/items',
          type: 'xmlhttprequest',
          status: 200,
          responseHeaders: { 'content-type': 'application/json', allow: 'GET, POST, TRACE' },
          responseBody: JSON.stringify({ items: hugeItems })
        },
        {
          url: 'https://api-test.example.com/api/v1/crash',
          type: 'xmlhttprequest',
          status: 500,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ error: 'Boom', stack: 'Error at app.js:12', sql: 'SELECT 1' })
        },
        {
          url: 'https://api-test.example.com/api/v1/widget?callback=myCb',
          type: 'script',
          status: 200,
          responseHeaders: { 'content-type': 'application/javascript' },
          responseBody: 'myCb({"ok":true})'
        }
      ],
      runtime: { apis: [], scripts: [], fetchedScripts: [], inlineScripts: [], globals: [], storage: { cookies: [] } }
    };
    const ah = ApiResponseHygieneAuditor.analyze(apiSession);
    const ahIds = new Set(ah.findings.map(f => f.id));
    assert(ahIds.has('APIHYGIENE_RISKY_HTTP_METHODS'), 'Detects TRACE method advertised in Allow header');
    assert(ahIds.has('APIHYGIENE_JSONP_CALLBACK_EXPOSED'), 'Detects JSONP callback response reflection');
    assert(ahIds.has('APIHYGIENE_UNBOUNDED_COLLECTION'), 'Detects unpaginated 200+ item JSON collection');
    assert(ahIds.has('APIHYGIENE_VERBOSE_ERROR_KEYS'), 'Detects stack/sql debug keys in JSON 500 error');

    // 2. Category 50: ContentExposureAuditor
    const emailsHtml = ['alice', 'bob', 'carol', 'dave', 'erin']
      .map(n => `<p>${n}@corp-alpha.biz</p>`).join('\n');
    const contentSession = {
      url: 'https://content.example.com/?debug=true',
      primaryDomain: 'content.example.com',
      primaryApex: 'example.com',
      security: { isHttps: true, headers: { 'content-type': 'text/html' } },
      requests: [
        {
          url: 'https://content.example.com/?debug=true',
          type: 'main_frame',
          status: 200,
          responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
          responseBody: `<html><body><!-- TODO fix auth bypass on staging.internal -->${emailsHtml}<script type="application/ld+json">{"@type":"Person","email":"sales@corp-alpha.biz","telephone":"+1-555-0100"}</script></body></html>`
        }
      ],
      runtime: { apis: [], scripts: [], fetchedScripts: [], inlineScripts: [], globals: [], storage: { cookies: [] } }
    };
    const ce = ContentExposureAuditor.analyze(contentSession);
    const ceIds = new Set(ce.findings.map(f => f.id));
    assert(ceIds.has('EXPOSURE_DEBUG_QUERY_PARAMS'), 'Detects debug=true query parameter');
    assert(ceIds.has('EXPOSURE_HTML_COMMENT_INTERNAL_HINT'), 'Detects HTML comment internal/security hint');
    assert(ceIds.has('EXPOSURE_BULK_EMAIL_ADDRESSES'), 'Detects >= 5 unique plaintext email addresses');
    assert(ce.maskedEmails.every(e => e.includes('***@')), 'Masks exposed email addresses in evidence');
    assert(ceIds.has('EXPOSURE_JSON_LD_CONTACT_FIELDS'), 'Detects JSON-LD direct contact fields');

    // 3. Integration in SecurityAnalyzer (Categories 49 & 50) + translator/blueprint
    const secApi = SecurityAnalyzer.analyze(apiSession, []);
    const secContent = SecurityAnalyzer.analyze(contentSession, []);
    assert(secApi.apiHygiene && secApi.apiHygiene.findings.length === 4, 'SecurityAnalyzer attaches Category 49 apiHygiene report');
    assert(secContent.contentExposure && secContent.contentExposure.findings.length === 4, 'SecurityAnalyzer attaches Category 50 contentExposure report');
    const apiF = secApi.findings.find(f => f.id === 'APIHYGIENE_VERBOSE_ERROR_KEYS');
    const expF = secContent.findings.find(f => f.id === 'EXPOSURE_HTML_COMMENT_INTERNAL_HINT');
    assert(Boolean(PlainEnglishTranslator.translateFinding(apiF).simpleFix), 'PlainEnglishTranslator translates APIHYGIENE_*');
    assert(Boolean(RemediationBlueprint.build(apiF).exactFix.includes('requestId')), 'RemediationBlueprint provides APIHYGIENE_* fix');
    assert(Boolean(PlainEnglishTranslator.translateFinding(expF).whatIsOpen), 'PlainEnglishTranslator translates EXPOSURE_*');
    assert(Boolean(RemediationBlueprint.build(expF).exactFix), 'RemediationBlueprint handles EXPOSURE_*');

    // 4. Formula-safe findings CSV export
    const csv = buildFindingsCsv([
      {
        severity: 'HIGH',
        id: 'TEST_1',
        title: '=cmd|"/C calc"!A0',
        category: 'XSS',
        cwe: 'CWE-79',
        occurrences: 3,
        bountyTriage: { tier: 'TIER_1_SUBMITTABLE_LEAD' },
        affectedUrl: 'https://a.test/',
        parameter: 'q',
        plainEnglish: { whatIsOpen: '+danger "quoted"' }
      }
    ]);
    assert(csv.includes('Severity,ID,Title') && csv.includes("'=cmd|"), 'Findings CSV neutralizes leading formula = prefix');
    assert(csv.includes("'+danger \"\"quoted\"\""), 'Findings CSV neutralizes + prefix and doubles quotes');

    // 5. New tech signatures spot-check (270 total milestone)
    const techs = FingerprintEngine.detect({
      url: 'https://saas270.example.com/',
      security: { isHttps: true, headers: { 'x-powered-by': 'Directus' } },
      requests: [
        { url: 'https://widget.intercom.io/widget/abc', type: 'script' },
        { url: 'https://checkout.razorpay.com/v1/checkout.js', type: 'script' }
      ],
      runtime: {
        globals: ['lottie'],
        apis: [{ url: 'https://api.openai.com/v1/chat/completions' }, { url: 'https://api.anthropic.com/v1/messages' }],
        domMetrics: { scripts: ['https://framerusercontent.com/sites/app.js'] }
      }
    });
    const techIds = new Set(techs.map(t => t.techId || t.id));
    assert(techIds.has('directus') && techIds.has('intercom') && techIds.has('razorpay') && techIds.has('openai') && techIds.has('anthropic') && techIds.has('framer'), 'Detects new Directus, Intercom, Razorpay, OpenAI, Anthropic & Framer signatures');
  });
}
