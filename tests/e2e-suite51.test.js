// tests/e2e-suite51.test.js
// Automated QA Suite 51 & Multi-Layer E2E Integration Harness:
// - IndexedDB StorageManager.unwrapSnapshot & Cross-Tab Role Correlation
// - DevTools Body Telemetry (MessageRouter -> TabSession -> SecurityAnalyzer / HAR 1.2 Redaction)
// - GraphQL SDL Schema Synthesizer & Cross-Session Schema Drift
// - Client CVE Advisories (Chart.js CVE-2020-7746, Quill CVE-2025-15056, Swiper CVE-2026-27212)
// - Third-Party Script URL & Version Drift Tracking in SessionDiffEngine

import { StorageManager } from '../src/storage/indexeddb.js';
import { TabSession, SessionManager } from '../src/background/session-manager.js';
import { MessageRouter } from '../src/background/message-router.js';
import { IdorDiffStudio } from '../src/security/idor-diff-studio.js';
import { normalizeHarHeaders } from '../src/ui/devtools/devtools.js';
import { GraphqlHarvester } from '../src/security/graphql-harvester.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';
import { DependencyAuditor } from '../src/security/dependency-auditor.js';
import { BundleStreamScanner } from '../src/security/bundle-stream-scanner.js';
import { SessionDiffEngine } from '../src/security/session-diff-engine.js';
import { BountyTriageFilter, BOUNTY_TRIAGE_MODES } from '../src/security/bounty-triage-filter.js';
import { HarExporter } from '../src/security/har-exporter.js';
import { SarifGenerator } from '../src/security/sarif-generator.js';

export function runSuite51SyncTests(suite, assert) {
  suite('Suite 51a: IndexedDB unwrapSnapshot & Role Correlation', () => {
    const innerSnap = {
      url: 'https://portal.example.org/profile',
      primaryDomain: 'portal.example.org',
      primaryApex: 'example.org',
      startTime: 1700000000000,
      stats: { totalRequests: 2, thirdPartyCount: 0 },
      requests: [
        {
          id: 'r1',
          url: 'https://portal.example.org/profile',
          type: 'main_frame',
          method: 'GET',
          status: 200,
          responseHeaders: { 'strict-transport-security': 'max-age=31536000' }
        }
      ],
      runtime: {
        apis: [
          {
            url: 'https://portal.example.org/api/v1/account/42',
            method: 'GET',
            status: 200,
            response: '{"id":42,"email":"guest@example.org","role":"member"}'
          }
        ]
      }
    };

    const wrappedRecord = {
      id: 901,
      url: innerSnap.url,
      primaryDomain: innerSnap.primaryDomain,
      startTime: innerSnap.startTime,
      stats: innerSnap.stats,
      domainsCount: 1,
      snapshot: innerSnap
    };

    const unwrapped = StorageManager.unwrapSnapshot(wrappedRecord);
    assert(unwrapped && unwrapped.id === 901, 'Preserves DB record id after unwrapping snapshot');
    assert((unwrapped.runtime?.apis || []).length === 1, 'Restores runtime.apis from wrapped IndexedDB snapshot');
    assert(StorageManager.unwrapSnapshot(innerSnap) === innerSnap, 'Returns already-unwrapped snapshots intact');

    const currentSnap = {
      url: 'https://portal.example.org/profile',
      primaryDomain: 'portal.example.org',
      primaryApex: 'example.org',
      runtime: {
        apis: [
          {
            url: 'https://portal.example.org/api/v1/account/41',
            method: 'GET',
            status: 200,
            response: '{"id":41,"email":"admin@example.org","role":"admin","ssn":"123-45-6789"}'
          }
        ]
      }
    };

    const corr = IdorDiffStudio.autoCorrelateSameOriginTabs(currentSnap, [wrappedRecord]);
    assert(corr.peerCount === 1, 'Auto role correlation matches wrapped same-apex IndexedDB session record');

    const diff = IdorDiffStudio.compareRecordedTabSnapshots(currentSnap, unwrapped);
    assert(diff.comparedCount >= 1 && diff.results.length >= 1, 'Compares unwrapped snapshot API responses across tabs');
  });

  suite('Suite 51b: GraphQL SDL Synthesizer & Cross-Session Schema Drift', () => {
    const requests = [
      {
        url: 'https://api.example.org/graphql',
        method: 'POST',
        postData: JSON.stringify({
          operationName: 'GetAccountProfile',
          variables: { userId: '42', includeAudit: true, limit: 10 },
          query: 'query GetAccountProfile($userId: ID!, $includeAudit: Boolean, $limit: Int) { user(id: $userId) { id email role auditLogs } }'
        })
      },
      {
        url: 'https://api.example.org/graphql',
        method: 'POST',
        postData: JSON.stringify({
          operationName: 'PromoteMember',
          variables: { targetId: '99' },
          query: 'mutation PromoteMember($targetId: ID!) { updateRole(id: $targetId) { id role } }'
        })
      }
    ];

    const harvested = GraphqlHarvester.harvest(requests);
    const sdlRes = GraphqlHarvester.generateSdl(harvested, { requests });
    assert(sdlRes.sdl.includes('type Query {'), 'Synthesizes Query root type in .graphql SDL');
    assert(sdlRes.sdl.includes('type Mutation {'), 'Synthesizes Mutation root type in .graphql SDL');
    assert(sdlRes.sdl.includes('GetAccountProfile(') && sdlRes.sdl.includes('userId: ID') && sdlRes.sdl.includes('limit: Int'), 'Infers GraphQL argument types from observed variables');
    assert(sdlRes.sdl.includes('type GetAccountProfileResult {'), 'Generates result Object type from queried GraphQL fields');
    assert(sdlRes.typeCount >= 3 && sdlRes.fieldCount >= 4, 'Tracks synthesized SDL type and field counts accurately');

    const introspectedSession = {
      requests: [
        {
          url: 'https://api.example.org/graphql',
          method: 'POST',
          responseBody: JSON.stringify({
            data: {
              __schema: {
                types: [
                  {
                    kind: 'OBJECT',
                    name: 'BillingInvoice',
                    fields: [
                      { name: 'id', type: { kind: 'NON_NULL', ofType: { kind: 'SCALAR', name: 'ID' } } },
                      { name: 'amountCents', type: { kind: 'SCALAR', name: 'Int' } }
                    ]
                  }
                ]
              }
            }
          })
        }
      ]
    };
    const introspectedSdl = GraphqlHarvester.generateSdl({ operations: [], endpoints: ['https://api.example.org/graphql'] }, introspectedSession);
    assert(introspectedSdl.sdl.includes('type BillingInvoice {') && introspectedSdl.sdl.includes('id: ID!'), 'Incorporates captured __schema introspection types into SDL');

    const drift = GraphqlHarvester.compareSchemas(
      [
        { type: 'QUERY', name: 'GetAccountProfile', fields: ['id', 'email', 'role', 'mfaSecret'] },
        { type: 'MUTATION', name: 'ExportAllUsers', fields: ['jobId'] }
      ],
      [
        { type: 'QUERY', name: 'GetAccountProfile', fields: ['id', 'email'] },
        { type: 'MUTATION', name: 'LegacyReset', fields: ['ok'] }
      ]
    );
    assert(drift.hasDrift === true, 'Detects GraphQL schema drift across sessions');
    assert(drift.addedOperations.includes('MUTATION:ExportAllUsers'), 'Identifies newly introduced GraphQL operations');
    assert(drift.removedOperations.includes('MUTATION:LegacyReset'), 'Identifies removed GraphQL operations');
    assert(drift.expandedFields.length === 1 && drift.expandedFields[0].newFields.includes('mfaSecret'), 'Identifies newly queried fields on existing operations');
  });

  suite('Suite 51c: Expanded CVEs (Chart.js, Quill, Swiper) & Script Drift', () => {
    const chunkScan = BundleStreamScanner.scanChunk(
      'https://cdn.example.net/app.js',
      '/*! Chart.js v2.9.3 */ /*! Quill v2.0.3 */ /*! Swiper 11.1.0 */'
    );
    assert(chunkScan.dependencyBanners.some(b => /chart\.js/i.test(b.library) && b.version === '2.9.3'), 'BundleStreamScanner extracts Chart.js banner version');
    assert(chunkScan.dependencyBanners.some(b => /quill/i.test(b.library) && b.version === '2.0.3'), 'BundleStreamScanner extracts Quill banner version');
    assert(chunkScan.dependencyBanners.some(b => /swiper/i.test(b.library) && b.version === '11.1.0'), 'BundleStreamScanner extracts Swiper banner version');

    const urlExtracted = DependencyAuditor.extractVersionsFromScripts(
      [{ source: 'https://app.example.org/bundle.js', code: '/*! Chart.js v2.9.3 */' }],
      [
        'https://cdn.jsdelivr.net/npm/quill@2.0.3/dist/quill.js',
        'https://cdn.jsdelivr.net/npm/swiper@11.1.0/swiper-bundle.min.js'
      ]
    );
    const vulnFindings = DependencyAuditor.audit(urlExtracted);
    assert(vulnFindings.some(f => f.cve === 'CVE-2020-7746'), 'Detects Chart.js CVE-2020-7746 in <= 2.9.3');
    assert(vulnFindings.some(f => f.cve === 'CVE-2025-15056'), 'Detects Quill CVE-2025-15056 in <= 2.0.3');
    assert(vulnFindings.some(f => f.cve === 'CVE-2026-27212'), 'Detects Swiper CVE-2026-27212 in 6.5.1 - 12.1.1');

    const patchedFindings = DependencyAuditor.audit([
      { id: 'chartjs', name: 'Chart.js', version: '2.9.4' },
      { id: 'quill', name: 'Quill', version: '2.0.4' },
      { id: 'swiper', name: 'Swiper', version: '12.1.2' }
    ]);
    assert(patchedFindings.length === 0, 'Does not false-positive on fixed versions (Chart.js 2.9.4, Quill 2.0.4, Swiper 12.1.2)');

    const baseWrapped = {
      id: 50,
      snapshot: {
        url: 'https://app.example.org',
        primaryDomain: 'app.example.org',
        primaryApex: 'example.org',
        stats: { totalRequests: 5 },
        thirdPartyDomains: ['cdn.jsdelivr.net'],
        requests: [
          { url: 'https://app.example.org', type: 'main_frame', responseHeaders: {} },
          { url: 'https://cdn.jsdelivr.net/npm/chart.js@2.9.3/dist/Chart.min.js', type: 'script' },
          { url: 'https://cdn.tracker.invalid/old-pixel.js', type: 'script' },
          { url: 'https://cdn.vendor.net/sdk/@1.0.0/widget.js', type: 'script' }
        ],
        runtime: { fetchedScripts: [] }
      }
    };

    const currentSess = {
      url: 'https://app.example.org',
      primaryDomain: 'app.example.org',
      primaryApex: 'example.org',
      stats: { totalRequests: 6 },
      thirdPartyDomains: ['cdn.jsdelivr.net', 'analytics.newvendor.io'],
      requests: [
        { url: 'https://app.example.org', type: 'main_frame', responseHeaders: {} },
        { url: 'https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/Chart.umd.min.js', type: 'script' },
        { url: 'https://analytics.newvendor.io/telemetry.js', type: 'script' },
        { url: 'https://cdn.vendor.net/sdk/@1.2.0/widget.js', type: 'script' }
      ],
      runtime: { fetchedScripts: [] }
    };

    const diff = SessionDiffEngine.compare(currentSess, baseWrapped);
    assert(diff.hasScriptDrift === true, 'Flags third-party script and version drift');
    assert(diff.newThirdPartyScripts.includes('https://analytics.newvendor.io/telemetry.js'), 'Records newly added third-party scripts');
    assert(diff.removedThirdPartyScripts.includes('https://cdn.tracker.invalid/old-pixel.js'), 'Records removed third-party scripts');
    assert(diff.scriptVersionDrifts.some(d => d.key === 'chartjs' && d.fromVersion === '2.9.3' && d.toVersion === '4.4.1'), 'Tracks library version drift across sessions');
    assert(diff.scriptVersionDrifts.some(d => d.fromVersion === '1.0.0' && d.toVersion === '1.2.0'), 'Tracks uncataloged CDN path semver bumps');
  });
}

export async function runSuite51AsyncE2ETests(suite, assert) {
  const results = [];
  const check = (ok, msg) => results.push({ ok: !!ok, msg });

  const normalizedHeaders = normalizeHarHeaders([
    { name: 'Content-Type', value: 'application/json' },
    { name: 'Authorization', value: 'Bearer eyJhbGciOiJIUzI1NiJ9.top.secret' }
  ]);
  check(normalizedHeaders['content-type'] === 'application/json', 'DevTools HAR header normalizer lowercases header names');
  check(normalizedHeaders.authorization.startsWith('Bearer '), 'DevTools HAR header normalizer preserves header values cleanly');

  const sessionManager = new SessionManager();
  const router = new MessageRouter(sessionManager);

  const contentHandler = router.handlers.get('CONTENT_TELEMETRY');
  const devtoolsHandler = router.handlers.get('DEVTOOLS_BODY_TELEMETRY');
  check(typeof devtoolsHandler === 'function', 'MessageRouter registers DEVTOOLS_BODY_TELEMETRY handler');

  await contentHandler({
    tabId: 77,
    url: 'https://shop.target.example/dashboard',
    payload: {
      scripts: ['https://cdn.jsdelivr.net/npm/quill@2.0.3/dist/quill.min.js'],
      apis: [],
      fetchedScripts: [],
      harvestedResources: [
        {
          url: 'https://cdn.jsdelivr.net/npm/quill@2.0.3/dist/quill.min.js',
          initiatorType: 'script',
          status: 200
        }
      ]
    }
  }, { tab: { id: 77, url: 'https://shop.target.example/dashboard' } });

  const session = sessionManager.getOrCreate(77, 'https://shop.target.example/dashboard');
  session.recordRequest({
    id: 'main-1',
    url: 'https://shop.target.example/dashboard',
    type: 'main_frame',
    method: 'GET',
    status: 200,
    responseHeaders: { 'content-type': 'text/html' }
  });

  const dtRes = await devtoolsHandler({
    tabId: 77,
    payload: {
      url: 'https://shop.target.example/graphql',
      method: 'POST',
      status: 200,
      statusText: 'OK',
      mimeType: 'application/json',
      time: 42,
      requestHeaders: normalizedHeaders,
      responseHeaders: { 'content-type': 'application/json', 'cache-control': 'public, max-age=3600' },
      postData: JSON.stringify({
        operationName: 'GetBillingConfig',
        variables: { orgId: '101' },
        query: 'query GetBillingConfig($orgId: ID!) { org(id: $orgId) { id plan stripeKey } }'
      }),
      responseBody: JSON.stringify({
        data: { org: { id: '101', stripeKey: ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWxYz99887766'].join('_') } }
      })
    }
  });
  check(dtRes && dtRes.success === true, 'DEVTOOLS_BODY_TELEMETRY ingests non-XHR response body cleanly');

  const snap = session.getSnapshot();
  const storageCompact = session.getStorageSnapshot();
  check((storageCompact.requests.find(r => r.url.includes('/graphql'))?.responseBody || '').length <= 4096, 'Compacts DevTools responseBody within MV3 storage snapshot limits');

  const report = SecurityAnalyzer.analyze(snap, []);
  check(report.findings.some(f => String(f.id || '').includes('STRIPE')), 'LeakDetector detects secret leaked inside DevTools responseBody');
  check(report.findings.some(f => f.cve === 'CVE-2025-15056'), 'SecurityAnalyzer surfaces Quill CVE from observed runtime script URL');
  check(report.graphql?.sdl?.sdl.includes('GetBillingConfig('), 'SecurityAnalyzer attaches synthesized GraphQL SDL to report');

  const triage = BountyTriageFilter.filter(report.findings, BOUNTY_TRIAGE_MODES.LEADS_ONLY);
  check(triage.stats.tier1Count >= 1 && triage.filtered.length >= 1, 'BountyTriageFilter surfaces Tier-1 Lead from DevTools body leak');

  const harJson = HarExporter.serialize(snap, { rawScopeRules: '*.target.example', redactAuthHeaders: true });
  const harObj = JSON.parse(harJson);
  const gqlEntry = harObj.log.entries.find(e => e.request.url.includes('/graphql'));
  check(!!gqlEntry && gqlEntry.response.content.text.includes('sk_live_'), 'HAR exporter includes DevTools-captured response body');
  check(gqlEntry.request.headers.some(h => h.name.toLowerCase() === 'authorization' && h.value === '[REDACTED_BY_UNDERWEB]'), 'HAR exporter redacts sensitive Authorization header');

  const sarifObj = JSON.parse(SarifGenerator.serialize(report.findings, { targetUrl: snap.url }));
  check(Array.isArray(sarifObj.runs) && sarifObj.runs[0].results.length >= 1, 'SarifGenerator serializes multi-layer findings cleanly');

  suite('Suite 51d: End-to-End Multi-Layer DevTools -> Analyzer -> HAR/SARIF/SDL Pipeline', () => {
    results.forEach(r => assert(r.ok, r.msg));
  });
}
