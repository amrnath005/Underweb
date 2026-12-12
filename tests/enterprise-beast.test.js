// tests/enterprise-beast.test.js
// Automated test suite for PrototypePollutionAuditor, SensitiveSchemaProfiler (OWASP API3),
// and ComplianceMatrix + HTML Security Dossier Exporter (Panel 19).

import { PrototypePollutionAuditor } from '../src/security/prototype-pollution-auditor.js';
import { SensitiveSchemaProfiler } from '../src/security/sensitive-schema-profiler.js';
import { ComplianceMatrix } from '../src/security/compliance-matrix.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';

export function runEnterpriseBeastTests(suite, assert) {
  suite('Prototype Pollution, API3 Over-Fetching & Standards Compliance (Panel 19)', () => {
    // 1. PrototypePollutionAuditor
    const protoReport = PrototypePollutionAuditor.audit({
      url: 'https://app.target.com/?__proto__[isAdmin]=true',
      runtime: {
        prototypePollutedKeys: ['isAdmin'],
        inlineScripts: ['function deepMerge(dst, src) { for (let k in src) { dst[k] = src[k]; } }']
      }
    });
    assert(protoReport.stats.urlVectorsCount === 1, 'Detects __proto__ vector in URL');
    assert(protoReport.stats.mergeSinksCount === 1, 'Detects unguarded recursive merge sink');
    assert(protoReport.stats.pollutedKeysCount === 1, 'Detects active Object.prototype canary pollution');
    assert(protoReport.findings.some(f => f.id === 'PROTO_POLLUTION_RUNTIME_CANARY' && f.severity === 'CRITICAL'), 'Emits CRITICAL finding for active prototype pollution');
    assert(protoReport.findings.some(f => f.cwe === 'CWE-1321'), 'Maps prototype pollution to CWE-1321');

    // 2. SensitiveSchemaProfiler (OWASP API3 + CWE-209)
    const rawHash = '$2b$12$SuperSecretHashValue123456';
    const schemaReport = SensitiveSchemaProfiler.profile({
      runtime: {
        apis: [
          {
            url: 'https://app.target.com/api/v1/users/profile',
            response: JSON.stringify({ id: 42, username: 'alice', password_hash: rawHash, totp_secret: 'JBSWY3DPEHPK3PXP' })
          },
          {
            url: 'https://app.target.com/api/v1/orders',
            response: 'Error: SQLSTATE[42S02] at Object.query (/app/dist/db.js:114:22)'
          }
        ]
      }
    });
    const schemaJson = JSON.stringify(schemaReport);
    assert(!schemaJson.includes(rawHash), 'Masks sensitive API3 property values in profiler output');
    assert(schemaReport.stats.excessiveExposureCount === 1, 'Detects OWASP API3 excessive sensitive JSON properties');
    assert(schemaReport.stats.stackTraceCount === 1, 'Detects exposed Node.js stack trace');
    assert(schemaReport.findings.some(f => f.id === 'API3_EXCESSIVE_DATA_EXPOSURE' && f.cwe === 'CWE-213'), 'Maps API3 over-fetching to CWE-213');
    assert(schemaReport.findings.some(f => f.id === 'API_VERBOSE_STACK_TRACE_LEAK' && f.cwe === 'CWE-209'), 'Maps stack trace exposure to CWE-209');

    // 3. ComplianceMatrix & Standalone HTML Dossier Export
    const fullSec = SecurityAnalyzer.analyze({
      url: 'https://app.target.com/',
      primaryDomain: 'app.target.com',
      requests: [
        {
          url: 'https://app.target.com/',
          method: 'GET',
          type: 'main_frame',
          status: 200,
          responseHeaders: {
            'strict-transport-security': 'max-age=31536000',
            'content-security-policy': "default-src 'self'",
            'x-content-type-options': 'nosniff'
          }
        }
      ]
    });
    assert(fullSec.compliance && fullSec.compliance.controls.length === 5, 'ComplianceMatrix evaluates 5 formal standards controls');
    assert(fullSec.compliance.compliancePercent >= 80, 'Compliant headers earn >= 80% score');

    const htmlDossier = ComplianceMatrix.exportHtmlDossier(fullSec, [{ name: 'Next.js' }]);
    assert(htmlDossier.includes('<!DOCTYPE html>') && htmlDossier.includes('OWASP ASVS'), 'Exports valid standalone HTML Executive Dossier');
    assert(htmlDossier.includes('XSS Blast Radius'), 'HTML Dossier includes Blast Radius summary');
  });
}
