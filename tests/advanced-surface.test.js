// tests/advanced-surface.test.js
// Tests for SsrfSinkAuditor (CWE-918), TemplateUploadAuditor (CWE-1336 / CWE-434),
// JwtAuditor deep kid/jku/exp/claim checks, and GraphqlHarvester batching/introspection security.

import { SsrfSinkAuditor } from '../src/security/ssrf-sink-auditor.js';
import { TemplateUploadAuditor } from '../src/security/template-upload-auditor.js';
import { JwtAuditor } from '../src/security/jwt-auditor.js';
import { GraphqlHarvester } from '../src/security/graphql-harvester.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';

export function runAdvancedSurfaceTests(suite, assert) {
  suite('SSRF Surface, CSTI/Uploads, Deep JWT & GraphQL Batching (Panel 20)', () => {
    // 1. SsrfSinkAuditor (Cloud Metadata + Fetch Proxy Surface)
    const ssrfReport = SsrfSinkAuditor.audit({
      url: 'https://app.target.com/tools/preview?url=http://169.254.169.254/latest/meta-data/',
      requests: [
        {
          url: 'https://app.target.com/api/webhook',
          method: 'POST',
          requestBody: JSON.stringify({ callback_url: 'https://hooks.partner.example/notify' })
        }
      ]
    });
    assert(ssrfReport.stats.internalTargetsCount === 1, 'Detects cloud metadata IP in URL param');
    assert(ssrfReport.stats.proxySurfacesCount === 1, 'Detects webhook callback URL parameter surface');
    assert(ssrfReport.findings.some(f => f.id === 'SSRF_INTERNAL_METADATA_TARGET' && f.severity === 'CRITICAL' && f.cwe === 'CWE-918'), 'Emits CRITICAL CWE-918 finding for cloud metadata SSRF');

    // 2. TemplateUploadAuditor (Unsafe template HTML + AngularJS CSTI + File upload accept)
    const tplUpReport = TemplateUploadAuditor.audit({
      url: 'https://app.target.com/upload',
      runtime: {
        domMetrics: {
          frameworkMarkers: [{ framework: 'AngularJS', marker: '[ng-app]' }],
          fileInputs: [{ name: 'avatar', accept: '', formAction: 'https://app.target.com/upload', isCrossOrigin: false }]
        },
        inlineScripts: ['const preview = sanitizer.bypassSecurityTrustHtml(userHtml);']
      }
    });
    assert(tplUpReport.stats.templateSinksCount === 1, 'Detects Angular template trust bypass');
    assert(tplUpReport.stats.cstiSurfacesCount === 1, 'Detects AngularJS CSTI surface');
    assert(tplUpReport.stats.uploadRisksCount === 1, 'Detects unrestricted file upload input');
    assert(tplUpReport.findings.some(f => f.cwe === 'CWE-1336'), 'Maps AngularJS CSTI to CWE-1336');
    assert(tplUpReport.findings.some(f => f.cwe === 'CWE-434'), 'Maps unrestricted file upload to CWE-434');

    // 3. JwtAuditor deep checks (kid traversal, external jku, missing exp, sensitive claim key)
    const makeJwt = (h, p) =>
      `${Buffer.from(JSON.stringify(h)).toString('base64url')}.${Buffer.from(JSON.stringify(p)).toString('base64url')}.sig`;
    const weakJwt = makeJwt(
      { alg: 'HS256', kid: '../../etc/passwd', jku: 'https://evil.example/jwks.json' },
      { sub: 'u1', secret: 'top-secret-masked' }
    );
    const jwtAudit = JwtAuditor.audit({
      url: 'https://app.target.com/',
      requests: [{ url: 'https://app.target.com/api/me', requestHeaders: { authorization: `Bearer ${weakJwt}` } }]
    });
    assert(!JSON.stringify(jwtAudit.findings).includes('top-secret-masked'), 'Masks sensitive JWT claim values from findings');
    assert(jwtAudit.findings.some(f => f.id === 'JWT_HEADER_KID_JKU_RISK' && f.cwe === 'CWE-347'), 'Flags kid/jku JWT header risk');
    assert(jwtAudit.findings.some(f => f.id === 'JWT_MISSING_EXPIRATION' && f.cwe === 'CWE-613'), 'Flags missing JWT exp claim');
    assert(jwtAudit.findings.some(f => f.id === 'JWT_SENSITIVE_CLAIM_EXPOSED' && f.cwe === 'CWE-200'), 'Flags sensitive claim key in JWT');

    // 4. GraphqlHarvester array batching, introspection & deep nesting
    const deepQuery = 'query Deep { a { b { c { d { e { f { id } } } } } } }';
    const gqlBatch = GraphqlHarvester.harvest([
      {
        url: 'https://app.target.com/graphql',
        method: 'POST',
        postData: JSON.stringify([
          { query: 'query Intro { __schema { types { name } } }' },
          { query: deepQuery }
        ])
      }
    ]);
    assert(gqlBatch.stats.totalOperations === 2, 'Parses batched GraphQL array operations');
    assert(gqlBatch.stats.batchCount === 1 && gqlBatch.stats.maxBatchSize === 2, 'Tracks GraphQL array batch metrics');
    assert(gqlBatch.stats.maxDepthObserved >= 7, 'Computes GraphQL query depth accurately');
    const gqlFindings = GraphqlHarvester.auditSecurity(gqlBatch, 'https://app.target.com/graphql');
    assert(gqlFindings.some(f => f.id === 'GRAPHQL_INTROSPECTION_QUERIED'), 'Flags GraphQL introspection query');
    assert(gqlFindings.some(f => f.id === 'GRAPHQL_QUERY_BATCHING_OBSERVED' && f.cwe === 'CWE-770'), 'Flags GraphQL query batching DoS surface');
    assert(gqlFindings.some(f => f.id === 'GRAPHQL_DEEP_NESTING_RISK' && f.cwe === 'CWE-400'), 'Flags deeply nested GraphQL query');

    // 5. End-to-End SecurityAnalyzer Integration
    const fullSec = SecurityAnalyzer.analyze({
      url: 'https://app.target.com/import?fetch_url=http://127.0.0.1:8080/internal',
      primaryDomain: 'app.target.com',
      runtime: {
        domMetrics: { fileInputs: [{ name: 'doc', accept: '', formAction: 'https://app.target.com/upload' }] },
        inlineScripts: ['const safe = v => `<div v-html="raw">${v}</div>`;'],
        apis: [{ url: 'https://app.target.com/graphql', postData: JSON.stringify([{ query: '{ __schema { queryType { name } } }' }, { query: deepQuery }]) }]
      }
    });
    assert(fullSec.ssrfSurface && fullSec.templateUpload, 'Exposes ssrfSurface and templateUpload reports');
    assert(fullSec.findings.some(f => f.id === 'SSRF_INTERNAL_METADATA_TARGET' && f.blueprint && f.blueprint.exactFix), 'Attaches RemediationBlueprint to SSRF findings');
    assert(fullSec.findings.some(f => f.id === 'GRAPHQL_QUERY_BATCHING_OBSERVED'), 'Includes GraphQL security findings in SecurityAnalyzer');
  });
}
