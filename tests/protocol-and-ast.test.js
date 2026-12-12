// tests/protocol-and-ast.test.js
// Automated test suite for JS AST Auditor (Panel 15), OAuth Inspector (Panel 16), and SW/Cache Auditor (Panel 17).

import { JsAstAuditor } from '../src/security/js-ast-auditor.js';
import { OAuthInspector } from '../src/security/oauth-inspector.js';
import { ServiceWorkerAuditor } from '../src/security/serviceworker-auditor.js';

export function runProtocolAndAstTests(suite, assert) {
  suite('JS AST, OAuth/OIDC & Service Worker / Cache Auditors (Panels 15 to 17)', () => {
    // 1. JS AST Deobfuscation & Hidden Route Auditor
    const jsReport = JsAstAuditor.analyze({
      url: 'https://app.target.com/',
      runtime: {
        inlineScripts: [
          'const api = "/api/v1/internal/admin-users"; const isAdmin = true; eval(atob("YWxlcnQoMSk="));'
        ]
      }
    });
    assert(jsReport.obfuscationHits.length === 1, 'Detects Base64 eval obfuscation chain');
    assert(jsReport.hiddenRoutes.includes('/api/v1/internal/admin-users'), 'Extracts hidden internal/admin route');
    assert(jsReport.featureFlags.some(f => f.flag === 'isAdmin' && f.value === 'true'), 'Extracts client-side isAdmin feature flag');
    assert(jsReport.findings.some(f => f.cwe === 'CWE-95'), 'Maps obfuscated eval to CWE-95');

    // 2. OAuth 2.0 / OIDC State-Machine Inspector
    const oauthReport = OAuthInspector.inspect({
      url: 'https://auth.target.com/authorize?client_id=spa123&response_type=code&redirect_uri=http://evil.example.com/cb',
      requests: [
        { url: 'https://app.target.com/callback#access_token=eyJhbGciOiJIUzI1NiJ9.test.sig' }
      ]
    });
    assert(oauthReport.flows.length === 2, 'Observed 2 OAuth flows (authorize + implicit fragment)');
    assert(oauthReport.stats.missingPkceCount === 1, 'Flags missing PKCE on authorization code flow');
    assert(oauthReport.stats.missingStateCount === 1, 'Flags missing state CSRF parameter');
    assert(oauthReport.stats.implicitLeakCount === 1, 'Flags implicit fragment token exposure');
    assert(oauthReport.findings.some(f => f.cwe === 'CWE-319'), 'Flags insecure HTTP redirect_uri');

    // 3. Service Worker & Web Cache Deception Auditor
    const swReport = ServiceWorkerAuditor.audit({
      url: 'https://app.target.com/',
      runtime: {
        serviceWorkers: [{ scriptURL: 'https://cdn-other.com/sw.js', scope: 'https://app.target.com/' }]
      },
      requests: [
        {
          url: 'https://app.target.com/api/v1/me/profile',
          responseHeaders: { 'cache-control': 'public, max-age=3600' }
        }
      ]
    });
    assert(swReport.stats.cacheDeceptionRiskCount === 1, 'Flags public caching on /api/v1/me/profile');
    assert(swReport.findings.some(f => f.cwe === 'CWE-525'), 'Maps Web Cache Deception risk to CWE-525');
    assert(swReport.findings.some(f => f.cwe === 'CWE-346'), 'Flags cross-origin Service Worker script');
  });
}
