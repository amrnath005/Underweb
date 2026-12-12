// tests/remediation-blueprint.test.js
// Automated test suite for RemediationBlueprint & fetchedScripts JS bundle auditing.

import { RemediationBlueprint } from '../src/security/remediation-blueprint.js';
import { JsAstAuditor } from '../src/security/js-ast-auditor.js';

export function runRemediationBlueprintTests(suite, assert) {
  suite('Remediation Blueprints & Fetched JS Bundle Auditing', () => {
    // 1. CSP Blueprint
    const cspBp = RemediationBlueprint.build({
      id: 'CSP_MISSING',
      category: 'CSP',
      affectedUrl: 'https://app.example.com/'
    });
    assert(cspBp.weakSection.includes('Content-Security-Policy'), 'CSP blueprint identifies weak header');
    assert(cspBp.howHackersAbuse.includes('<script>'), 'CSP blueprint explains attacker abuse');
    assert(cspBp.exactFix.includes('add_header Content-Security-Policy'), 'CSP blueprint provides copy-paste Nginx/Express fix');

    // 2. PostMessage Blueprint
    const pmBp = RemediationBlueprint.build({
      id: 'POSTMESSAGE_MISSING_ORIGIN',
      category: 'POSTMESSAGE',
      parameter: 'window.onmessage'
    });
    assert(pmBp.weakSection.includes('addEventListener("message")'), 'PostMessage blueprint pinpoints message listener');
    assert(pmBp.exactFix.includes('TRUSTED_ORIGINS.has(event.origin)'), 'PostMessage blueprint provides origin allowlist code');

    // 3. IDOR Blueprint
    const idorBp = RemediationBlueprint.build({
      id: 'IDOR_SEQUENTIAL_ID',
      category: 'ACCESS_CONTROL',
      cwe: 'CWE-639',
      parameter: 'user_id',
      affectedUrl: 'https://app.example.com/api/v1/users/42'
    });
    assert(idorBp.weakSection.includes('user_id'), 'IDOR blueprint pinpoints parameter');
    assert(idorBp.exactFix.includes('ownerId: req.user.id'), 'IDOR blueprint provides server-side ownership check');

    // 4. Background-Fetched Production Script Bundle Auditing
    const bundleReport = JsAstAuditor.analyze({
      url: 'https://app.example.com/',
      runtime: {
        fetchedScripts: [
          {
            source: 'https://app.example.com/assets/main.8a9f2.js',
            code: 'const adminPath = "/api/v2/admin/billing"; const bypassAuth = false;'
          }
        ]
      }
    });
    assert(bundleReport.stats.scriptsAudited === 1, 'Audits background-fetched production JS bundle');
    assert(bundleReport.hiddenRoutes.includes('/api/v2/admin/billing'), 'Extracts hidden admin route from fetched bundle');
    assert(bundleReport.featureFlags.some(f => f.flag === 'bypassAuth'), 'Extracts feature flag from fetched bundle');
  });
}
