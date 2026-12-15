// tests/veteran-intel.test.js
// Tests BaaSEnvAuditor, PlainEnglishTranslator, SeniorChainReasoner,
// and end-to-end veteran chain + plain-English integration in SecurityAnalyzer.

import { BaaSEnvAuditor } from '../src/security/baas-env-auditor.js';
import { PlainEnglishTranslator } from '../src/security/plain-english-translator.js';
import { SeniorChainReasoner } from '../src/security/senior-chain-reasoner.js';
import { ComplianceMatrix } from '../src/security/compliance-matrix.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';

export function runVeteranIntelTests(suite, assert) {
  suite('Veteran Threat-Chain Reasoner, BaaS Auditor & Plain-English Mode', () => {
    // 1. BaaSEnvAuditor detects CSP BaaS endpoint & masks leaked env secret (avoiding contiguous git secret scanner literals)
    const dummyJwtPart = ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', 'eyJyb2xlIjoic2VydmljZV9yb2xlIn0', 'AbCdEfGhIjKlMnOpQrStUvWxYz'].join('.');
    const baasReport = BaaSEnvAuditor.audit(
      {
        url: 'https://app.target.com/',
        runtime: {
          inlineScripts: [`const cfg = { NEXT_PUBLIC_ADMIN_SECRET: "Sup3rPrivateEnvValue999", service_role: "${dummyJwtPart}" };`]
        }
      },
      {
        csp: { raw: "default-src 'self'; connect-src 'self' https://xyzprojectref.supabase.co" }
      }
    );
    const serialized = JSON.stringify(baasReport);
    assert(baasReport.stats.backendsCount === 1 && baasReport.backends[0].provider === 'Supabase', 'Extracts Supabase backend from CSP connect-src');
    assert(baasReport.stats.privilegedLeaksCount >= 1, 'Detects privileged BaaS / env secrets in client bundle');
    assert(!serialized.includes('Sup3rPrivateEnvValue999') && !serialized.includes(dummyJwtPart), 'Masks leaked BaaS/env secrets cleanly');
    assert(baasReport.findings.some(f => f.id === 'BAAS_PRIVILEGED_SECRET_IN_BUNDLE' && f.cwe === 'CWE-798'), 'Emits CRITICAL CWE-798 for client-side admin secret');

    // 2. PlainEnglishTranslator produces simple non-technical breakdowns
    const pe = PlainEnglishTranslator.translateFinding({ id: 'CSP_DIRECTIVE_UNSAFE_INLINE', category: 'CSP' });
    assert(pe.whatIsOpen.length > 10 && pe.hackerAngle.length > 10 && pe.simpleFix.length > 10, 'Translates CSP weakness into plain English');

    // 3. Full SecurityAnalyzer + SeniorChainReasoner + ComplianceMatrix HTML Dossier
    const sec = SecurityAnalyzer.analyze(
      {
        url: 'https://app.target.com/',
        primaryDomain: 'app.target.com',
        requests: [
          {
            url: 'https://app.target.com/',
            type: 'main_frame',
            status: 200,
            responseHeaders: {
              'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; connect-src 'self' https://xyzprojectref.supabase.co"
            }
          }
        ],
        runtime: {
          storage: { localStorageCount: 1, localStorageKeys: ['sb-auth-token'] },
          domMetrics: {
            forms: [{ action: 'https://app.target.com/profile', method: 'POST', hasCsrfToken: false }]
          },
          inlineScripts: ['const adminRoute = "/internal/users";']
        }
      },
      [{ name: 'session_id', httpOnly: false, secure: false, sameSite: 'no_restriction' }]
    );

    assert(sec.baasSurface && sec.baasSurface.backends.length === 1, 'Exposes baasSurface on SecurityAnalyzer output');
    assert(Array.isArray(sec.veteranChains) && sec.veteranChains.length >= 3, 'Synthesizes multiple correlated veteran exploit chains');
    assert(sec.veteranChains.some(c => c.id === 'CHAIN_CSP_STORAGE_HIJACK'), 'Identifies Weak CSP + Client Storage Hijack Chain');
    assert(sec.veteranChains.some(c => c.id === 'CHAIN_BAAS_DIRECT_DATABASE_SURFACE'), 'Identifies BaaS Direct Database Surface Chain');
    assert(sec.findings.every(f => f.plainEnglish && f.plainEnglish.simpleFix), 'Attaches plainEnglish translation to every finding');

    const htmlDoc = ComplianceMatrix.exportHtmlDossier(sec, []);
    assert(htmlDoc.includes('Veteran Attacker Risk Chains'), 'HTML Dossier includes Veteran Attacker Risk Chains section');
  });
}
