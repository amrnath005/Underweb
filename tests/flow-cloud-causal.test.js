// tests/flow-cloud-causal.test.js
// Automated test suite for CloudAssetHarvester, ClickCausalTracer, and AuditFlowTracker.

import { CloudAssetHarvester } from '../src/security/cloud-asset-harvester.js';
import { ClickCausalTracer } from '../src/security/click-causal-tracer.js';
import { AuditFlowTracker } from '../src/security/audit-flow-tracker.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';

export function runFlowCloudCausalTests(suite, assert) {
  suite('Cloud Assets, Click-to-API Causal Tracer & 7-Stage Audit Flow', () => {
    // 1. CloudAssetHarvester
    const cloud = CloudAssetHarvester.harvest({
      url: 'https://app.acme.com/',
      primaryApex: 'acme.com',
      requests: [
        { url: 'https://cdn-assets.s3.amazonaws.com/public/logo.png' },
        { url: 'https://auth.acme.com/oauth/token' }
      ],
      runtime: {
        inlineScripts: [
          'const backup = "https://storage.googleapis.com/acme-backups"; const hook = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX";'
        ]
      }
    });
    assert(cloud.stats.bucketsCount === 2, 'Harvested 2 cloud storage buckets (S3 + GCS)');
    assert(cloud.subdomains.includes('auth.acme.com'), 'Extracted subdomain auth.acme.com');
    assert(cloud.stats.webhooksCount === 1, 'Detected 1 exposed Slack webhook URL');
    assert(cloud.findings.some(f => f.id === 'CLOUD_EXPOSED_WEBHOOK_URL' && f.severity === 'HIGH'), 'Emits HIGH finding for exposed webhook');

    // 2. ClickCausalTracer
    const causal = ClickCausalTracer.trace(
      {
        interactionLogs: [
          { timestamp: 1000, label: 'Export Users Button', selector: '#btn-export' }
        ],
        requests: [
          { url: 'https://app.acme.com/api/v1/users/42', method: 'GET', type: 'fetch', timeStamp: 1250 },
          { url: 'https://app.acme.com/logo.png', method: 'GET', type: 'image', timeStamp: 1100 }
        ]
      },
      { candidateEndpoints: [{ sampleUrl: 'https://app.acme.com/api/v1/users/42' }] }
    );
    assert(causal.chains.length === 1, 'Correlated 1 UI interaction to API call');
    assert(causal.chains[0].riskTag === 'IDOR_SURFACE', 'Tagged causal chain as IDOR_SURFACE');
    assert(causal.chains[0].apis.length === 1, 'Ignored static image request in API causal chain');

    // 3. AuditFlowTracker & SecurityAnalyzer Integration
    const secReport = SecurityAnalyzer.analyze({
      url: 'https://app.acme.com/',
      primaryDomain: 'app.acme.com',
      requests: [
        {
          url: 'https://app.acme.com/',
          method: 'GET',
          type: 'main_frame',
          status: 200,
          responseHeaders: { 'content-type': 'text/html' }
        },
        {
          url: 'https://app.acme.com/api/v1/users/42',
          method: 'GET',
          type: 'fetch',
          status: 200,
          responseHeaders: { 'cache-control': 'public' }
        }
      ],
      interactionLogs: [{ timestamp: 2000, label: 'Profile', selector: '#profile' }]
    });

    assert(secReport.auditFlow && secReport.auditFlow.stages.length === 7, 'SecurityAnalyzer produces 7-stage AuditFlow');
    assert(secReport.auditFlow.stats.weakStagesCount > 0, 'AuditFlow identifies weak stages');
    assert(secReport.findings.every(f => f.blueprint && f.blueprint.exactFix), 'Every finding has an attached RemediationBlueprint');
  });
}
