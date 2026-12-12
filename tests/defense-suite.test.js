// tests/defense-suite.test.js
// Tests for PageMetadataAuditor (masked PII/admin hygiene), CsrfHygieneAuditor,
// DomNavigationAuditor, AiSurfaceAuditor, deep CSP rules, and Cache Deception upgrades.

import { PageMetadataAuditor } from '../src/security/page-metadata-auditor.js';
import { CsrfHygieneAuditor } from '../src/security/csrf-hygiene-auditor.js';
import { DomNavigationAuditor } from '../src/security/dom-navigation-auditor.js';
import { AiSurfaceAuditor } from '../src/security/ai-surface-auditor.js';
import { CspAnalyzer } from '../src/security/csp-analyzer.js';
import { ServiceWorkerAuditor } from '../src/security/serviceworker-auditor.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';

export function runDefenseSuiteTests(suite, assert) {
  suite('Masked Metadata, CSRF, DOM Navigation, AI Surface, CSP & Cache Deception (Panel 20)', () => {
    // 1. PageMetadataAuditor strictly masks PII & distinguishes SEO author attribution
    const rawAdminEmail = 'alice.admin@internalcorp.example';
    const metaReport = PageMetadataAuditor.audit({
      url: 'https://news.target.com/articles/security-update',
      runtime: {
        domMetrics: {
          seoMetadata: { authorMeta: 'Jane Reporter', jsonLdAuthors: ['Jane Reporter'] },
          htmlComments: ['<!-- TODO: ping alice.admin@internalcorp.example on internal-staging -->']
        },
        apis: [
          {
            url: 'https://news.target.com/wp-json/wp/v2/users',
            response: JSON.stringify([{ id: 1, slug: 'rootadmin', email: rawAdminEmail, is_admin: true }])
          }
        ]
      }
    });
    const metaSerialized = JSON.stringify(metaReport);
    assert(!metaSerialized.includes(rawAdminEmail), 'Strictly masks raw admin email from PageMetadataAuditor output');
    assert(metaReport.stats.publicAuthorsCount === 2, 'Separates intentional SEO author attribution');
    assert(metaReport.stats.commentLeaksCount === 1, 'Flags leaked developer HTML comment');
    assert(metaReport.stats.adminExposureCount === 1, 'Flags exposed user/admin metadata endpoint');
    assert(metaReport.findings.some(f => f.cwe === 'CWE-615'), 'Maps HTML comment exposure to CWE-615');
    assert(metaReport.findings.some(f => f.id === 'PAGE_ADMIN_USER_METADATA_EXPOSED' && f.cwe === 'CWE-200'), 'Maps user metadata leak to CWE-200');

    // 2. CsrfHygieneAuditor
    const csrfReport = CsrfHygieneAuditor.audit(
      {
        url: 'https://app.target.com/settings',
        runtime: {
          domMetrics: {
            forms: [
              { action: 'https://app.target.com/settings/email', method: 'POST', hasPassword: true, hasCsrfToken: false, isSearchForm: false },
              { action: 'https://app.target.com/search', method: 'POST', hasPassword: false, hasCsrfToken: false, isSearchForm: true }
            ]
          }
        },
        requests: [
          { url: 'https://app.target.com/api/v1/account/transfer', method: 'POST', requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' } }
        ]
      },
      [{ name: 'session_id', sameSite: 'no_restriction' }]
    );
    assert(csrfReport.stats.vulnerableFormsCount === 1, 'Flags non-search POST form missing CSRF token');
    assert(csrfReport.stats.unprotectedMutationsCount === 1, 'Flags mutating POST lacking anti-CSRF header');
    assert(csrfReport.findings.some(f => f.id === 'CSRF_FORM_MISSING_TOKEN' && f.cwe === 'CWE-352'), 'Maps missing form token to CWE-352');
    assert(csrfReport.findings.some(f => f.id === 'CSRF_MUTATION_WEAK_SAMESITE' && f.severity === 'HIGH'), 'Flags mutation + weak SameSite cookie');

    // 3. DomNavigationAuditor (Open Redirect, Tabnabbing, DOM Clobbering)
    const domNavReport = DomNavigationAuditor.audit({
      url: 'https://app.target.com/login?next=https://evil-phish.example/steal',
      runtime: {
        domMetrics: {
          unsafeTargetBlankCount: 2,
          unsafeTargetBlankSamples: ['https://external.example/docs'],
          clobberCandidates: [{ identifier: 'config', reason: 'Collides with sensitive window global "config"' }]
        }
      }
    });
    assert(domNavReport.stats.redirectVectorsCount === 1, 'Detects off-origin redirect parameter');
    assert(domNavReport.stats.clobberCount === 1, 'Detects DOM clobbering global collision candidate');
    assert(domNavReport.stats.tabnabbingCount === 2, 'Detects reverse tabnabbing external links');
    assert(domNavReport.findings.some(f => f.cwe === 'CWE-601'), 'Maps open redirect parameter to CWE-601');
    assert(domNavReport.findings.some(f => f.cwe === 'CWE-1022'), 'Maps tabnabbing links to CWE-1022');

    // 4. AiSurfaceAuditor
    const aiReport = AiSurfaceAuditor.audit({
      url: 'https://chat.target.com/',
      runtime: {
        inlineScripts: [
          'const systemPrompt = "You are a confidential enterprise assistant."; fetch("https://api.openai.com/v1/chat/completions");',
          'box.innerHTML = marked.parse(aiResponse);'
        ]
      },
      requests: [
        { url: 'https://api.openai.com/v1/chat/completions', requestHeaders: { authorization: 'Bearer redacted' } }
      ]
    });
    assert(aiReport.stats.directCallsCount === 1, 'Detects direct browser LLM provider call');
    assert(aiReport.stats.exposedPromptsCount === 1, 'Detects client-side serialized system prompt');
    assert(aiReport.stats.unsanitizedSinksCount === 1, 'Detects unsanitized AI markdown HTML sink');
    assert(aiReport.findings.some(f => f.id === 'AI_CLIENT_DIRECT_PROVIDER_CALL'), 'Emits AI direct call finding');
    assert(aiReport.findings.some(f => f.id === 'AI_UNSANITIZED_OUTPUT_SINK' && f.cwe === 'CWE-79'), 'Emits unsanitized AI HTML sink finding');

    // 5. Upgraded CspAnalyzer & ServiceWorkerAuditor (Cache Deception)
    const cspDeep = CspAnalyzer.analyze("default-src 'self'; script-src 'self' data: https://*.workers.dev", '', [], 'https://app.target.com');
    assert(cspDeep.findings.some(f => f.id === 'CSP_DATA_URI_SCRIPT'), 'Flags data: URI in script-src');
    assert(cspDeep.findings.some(f => f.id === 'CSP_WILDCARD_SUBDOMAIN_HOST'), 'Flags multi-tenant PaaS wildcard subdomain in CSP');
    assert(cspDeep.findings.some(f => f.id === 'CSP_MISSING_FORM_ACTION'), 'Flags missing form-action directive');

    const cspReportOnly = CspAnalyzer.analyze('', "default-src 'self'", [], 'https://app.target.com');
    assert(cspReportOnly.findings.some(f => f.id === 'CSP_REPORT_ONLY_ONLY'), 'Flags unenforced Report-Only CSP');

    const cacheDeception = ServiceWorkerAuditor.audit({
      url: 'https://app.target.com/',
      requests: [
        {
          url: 'https://app.target.com/account/profile/fake.css',
          requestHeaders: { cookie: 'session_id=abc' },
          responseHeaders: { 'cache-control': 'max-age=600', 'cf-cache-status': 'HIT' }
        }
      ]
    });
    assert(cacheDeception.stats.cacheDeceptionRiskCount === 1, 'Flags path-confusion authenticated CDN cache HIT');

    // 6. Full SecurityAnalyzer Pipeline Integration
    const secFull = SecurityAnalyzer.analyze({
      url: 'https://app.target.com/?redirect=https://evil.example/',
      primaryDomain: 'app.target.com',
      runtime: {
        domMetrics: {
          forms: [{ action: 'https://app.target.com/save', method: 'POST', hasCsrfToken: false }],
          htmlComments: ['<!-- internal admin@target.example -->'],
          unsafeTargetBlankCount: 1,
          unsafeTargetBlankSamples: ['https://ext.example']
        },
        inlineScripts: ['const systemPrompt = "Keep internal rules hidden";']
      }
    });
    assert(secFull.pageMetadata && secFull.csrfAudit && secFull.domNavigation && secFull.aiSurface, 'Exposes all 4 new audit reports on SecurityAnalyzer output');
    assert(secFull.findings.some(f => f.id === 'CSRF_FORM_MISSING_TOKEN' && f.blueprint && f.blueprint.exactFix), 'Attaches RemediationBlueprint to CSRF findings');
  });
}
