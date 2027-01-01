// tests/test-runner.js
// Automated zero-dependency unit test suite for Underweb algorithms and analyzers.

import { DomainUtils } from '../src/utils/domain-utils.js';
import { UrlUtils } from '../src/utils/url-utils.js';
import { Parsers } from '../src/utils/parsers.js';
import { ResourceClassifier, RESOURCE_CATEGORIES } from '../src/network/resource-classifier.js';
import { DirectedGraph } from '../src/architecture/graph.js';
import { BreadthFirstSearch } from '../src/algorithms/bfs.js';
import { DepthFirstSearch } from '../src/algorithms/dfs.js';
import { ShortestPath } from '../src/algorithms/shortest-path.js';
import { Centrality } from '../src/algorithms/centrality.js';
import { ConnectedComponents } from '../src/algorithms/connected-components.js';
import { DependencyDepth } from '../src/algorithms/dependency-depth.js';
import { EvidenceRecord, EVIDENCE_TYPES } from '../src/evidence/evidence-engine.js';
import { IpAnalyzer } from '../src/infrastructure/ip-analyzer.js';
import { AsnAnalyzer } from '../src/infrastructure/asn-analyzer.js';
import { TabSession, SessionManager } from '../src/background/session-manager.js';
import { createMockSession } from '../src/utils/mock-data.js';
import { ApiDetector } from '../src/network/api-detector.js';
import { WebSocketAnalyzer } from '../src/network/websocket-analyzer.js';
import { FingerprintEngine } from '../src/detection/fingerprint-engine.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';
import { MixedContentDetector } from '../src/security/mixed-content.js';
import { HeaderAnalyzer } from '../src/security/header-analyzer.js';
import { GraphExporter } from '../src/architecture/graph-exporter.js';
import { WasmDetector } from '../src/detection/wasm-detector.js';
import { SourcemapDetector } from '../src/detection/sourcemap-detector.js';
import { LeakDetector } from '../src/security/leak-detector.js';
import { BountyReportBuilder } from '../src/security/bounty-report-builder.js';
import { SourceTreeReconstructor } from '../src/security/source-tree-reconstructor.js';
import { RouteHarvester } from '../src/security/route-harvester.js';
import { JwtAuditor } from '../src/security/jwt-auditor.js';
import { runSecurityPipelineTests } from './security-pipeline.test.js';
import { runBountyPipelineTests } from './bounty-pipeline.test.js';
import { runAutonomousSecurityTests } from './autonomous-security.test.js';
import { runPostMessageTests } from './postmessage-analyzer.test.js';
import { runExtendedReconTests } from './extended-reconnaissance.test.js';
import { runIdorDiffStudioTests } from './idor-diff-studio.test.js';
import { runFraudShieldTests } from './fraud-shield.test.js';
import { runProtocolAndAstTests } from './protocol-and-ast.test.js';
import { runRemediationBlueprintTests } from './remediation-blueprint.test.js';
import { runHydrationInspectorTests } from './hydration-inspector.test.js';
import { runFlowCloudCausalTests } from './flow-cloud-causal.test.js';
import { runBundlePipelineWiringTests } from './bundle-pipeline-wiring.test.js';
import { runV2HardeningPrivacyDiffTests } from './v2-hardening-privacy-diff.test.js';
import { runBlastDeobfDnsTests } from './blast-deobf-dns.test.js';
import { runEnterpriseBeastTests } from './enterprise-beast.test.js';
import { runDefenseSuiteTests } from './defense-suite.test.js';
import { runAdvancedSurfaceTests } from './advanced-surface.test.js';
import { runRuntimeTelemetryTests } from './runtime-telemetry.test.js';
import { runVeteranIntelTests } from './veteran-intel.test.js';
import { runRecon5x5Tests } from './recon-5x5.test.js';
import { runSemgrepNucleiLabTests, runSemgrepNucleiLabAsyncTests } from './semgrep-nuclei-lab.test.js';
import { runBounty5x5Tests } from './bounty-5x5.test.js';
import { runDevQaLazyChunkTests, runDevQaAsyncTests } from './devqa-lazychunks.test.js';
import { runSuite51SyncTests, runSuite51AsyncE2ETests } from './e2e-suite51.test.js';
import { runSuite52Tests } from './v2-bugs-leaks-fixes.test.js';
import { runSuite53Tests } from './defensive-pro-suite53.test.js';
import { runSuite54Tests } from './suite54-cli-escaping.test.js';
import { runSuite55Tests } from './suite55-hygiene-batch-trend.test.js';
import { runSuite56Tests } from './suite56-authcache-hardening-scope.test.js';
import { runSuite57Tests } from './suite57-signal-cats45-47-exports.test.js';
import { runSuite58Tests } from './suite58-link-rulepack-golden.test.js';
import { runSuite59Tests } from './suite59-cats49-50-csv-sigs.test.js';

let passed = 0;
let failed = 0;

function assert(condition, message) {
  if (condition) {
    passed++;
    console.log(`  \x1b[32m✔ PASS:\x1b[0m ${message}`);
  } else {
    failed++;
    console.error(`  \x1b[31m✖ FAIL:\x1b[0m ${message}`);
  }
}

function suite(name, fn) {
  console.log(`\n\x1b[36m--- Suite: ${name} ---\x1b[0m`);
  return fn();
}

// -------------------------------------------------------------
// 1. DomainUtils & eTLD+1 Tests
// -------------------------------------------------------------
suite('DomainUtils & eTLD+1 Decomposition', () => {
  assert(DomainUtils.getApexDomain('example.com') === 'example.com', 'Standard single TLD');
  assert(DomainUtils.getApexDomain('sub.example.com') === 'example.com', 'Subdomain of standard TLD');
  assert(DomainUtils.getApexDomain('api.cdn.service.co.uk') === 'service.co.uk', 'Multi-part suffix .co.uk');
  assert(DomainUtils.getApexDomain('app.vercel.app') === 'app.vercel.app', 'Vercel app subdomain');
  assert(DomainUtils.isFirstParty('cdn.example.com', 'example.com') === true, 'First-party comparison');
  assert(DomainUtils.isFirstParty('analytics.google.com', 'example.com') === false, 'Third-party comparison');
  assert(DomainUtils.isIpAddress('192.168.1.1') === true, 'IPv4 address detection');
  assert(DomainUtils.isIpAddress('example.com') === false, 'Hostname is not IP');
});

// -------------------------------------------------------------
// 2. ResourceClassifier Tests
// -------------------------------------------------------------
suite('ResourceClassifier', () => {
  assert(
    ResourceClassifier.classify({ url: 'https://example.com/api/v1/products', type: 'xmlhttprequest' }) === RESOURCE_CATEGORIES.API,
    'Classifies /api/ endpoint as API'
  );
  assert(
    ResourceClassifier.classify({ url: 'https://www.google-analytics.com/g/collect', type: 'other' }) === RESOURCE_CATEGORIES.ANALYTICS,
    'Classifies Google Analytics as ANALYTICS'
  );
  assert(
    ResourceClassifier.classify({ url: 'https://js.stripe.com/v3/', type: 'script' }) === RESOURCE_CATEGORIES.PAYMENT,
    'Classifies Stripe as PAYMENT'
  );
  assert(
    ResourceClassifier.classify({ url: 'https://example.com/main.bundle.js', type: 'script' }) === RESOURCE_CATEGORIES.SCRIPT,
    'Classifies JavaScript bundle as SCRIPT'
  );
});

// -------------------------------------------------------------
// 3. DirectedGraph & CS Algorithms Tests
// -------------------------------------------------------------
suite('DirectedGraph & Computer Science Algorithms', () => {
  const g = new DirectedGraph();
  g.addNode('Website', 'Website', 'WEBSITE');
  g.addNode('Bundle.js', 'Bundle.js', 'SCRIPT');
  g.addNode('API_Gateway', 'API_Gateway', 'API');
  g.addNode('Database', 'Database', 'HOST');
  g.addNode('Tracker', 'Tracker', 'TRACKER');

  g.addEdge('Website', 'Bundle.js', 'LOADS');
  g.addEdge('Bundle.js', 'API_Gateway', 'CALLS');
  g.addEdge('API_Gateway', 'Database', 'CONNECTS_TO');
  g.addEdge('Website', 'Tracker', 'CONNECTS_TO');

  // Shortest Path
  const path = ShortestPath.findPath(g, 'Website', 'Database');
  assert(path.found === true && path.distance === 3, 'Shortest path found with 3 hops');
  assert(path.path.join('->') === 'Website->Bundle.js->API_Gateway->Database', 'Correct path trajectory');

  // BFS & DFS
  const bfs = BreadthFirstSearch.traverse(g, 'Website');
  assert(bfs.visitedOrder.length === 5, 'BFS visits all reachable nodes');

  const dfs = DepthFirstSearch.traverse(g, 'Website');
  assert(dfs.hasCycle === false, 'Graph is a DAG without cycles');

  // Centrality
  const degrees = Centrality.degreeCentrality(g);
  assert(degrees.get('Website').outDegree === 2, 'Website out-degree is 2');
  assert(degrees.get('API_Gateway').inDegree === 1, 'API_Gateway in-degree is 1');

  // Dependency Depth
  const depth = DependencyDepth.compute(g, 'Website');
  assert(depth.maxDepth === 3, 'Max dependency depth is 3');

  // Connected Components
  const components = ConnectedComponents.findComponents(g);
  assert(components.length === 1 && components[0].length === 5, 'All nodes belong to 1 connected component');
});

// -------------------------------------------------------------
// 4. Evidence Engine Confidence Scoring Tests
// -------------------------------------------------------------
suite('EvidenceEngine Confidence Calculation', () => {
  const rec = new EvidenceRecord('nextjs', 'Next.js', 'META_FRAMEWORK');
  rec.addSignal(EVIDENCE_TYPES.DOM_MARKER, '#__next', 'matched', 'Root DOM node #__next found');
  rec.addSignal(EVIDENCE_TYPES.WINDOW_GLOBAL, 'window.__NEXT_DATA__', 'present', 'Next data global found');

  assert(rec.status === 'OBSERVED', 'Status is OBSERVED from direct runtime signals');
  assert(rec.confidence === 'HIGH', 'Confidence is HIGH with multiple direct signals');
  assert(rec.score >= 0.85, 'Score exceeds 0.85 threshold');
});

// -------------------------------------------------------------
// 5. Infrastructure & ASN Tests
// -------------------------------------------------------------
suite('Infrastructure & ASN Matcher', () => {
  assert(IpAnalyzer.isPrivate('127.0.0.1') === true, '127.0.0.1 is private');
  assert(IpAnalyzer.isPrivate('192.168.1.100') === true, '192.168.1.100 is private');
  assert(IpAnalyzer.isPrivate('104.16.123.96') === false, '104.16.123.96 is public');

  const cfAsn = AsnAnalyzer.lookup('104.16.50.5');
  assert(cfAsn.asn === 'AS13335' && cfAsn.org.includes('Cloudflare'), 'Resolves Cloudflare ASN');

  const awsAsn = AsnAnalyzer.lookup('52.1.2.3');
  assert(awsAsn.asn === 'AS16509' && awsAsn.org.includes('Amazon'), 'Resolves AWS ASN');
});

// -------------------------------------------------------------
// 6. TabSession & SessionManager Lifecycle (Phase 1)
// -------------------------------------------------------------
suite('TabSession & SessionManager Lifecycle', () => {
  const session = new TabSession(42, 'https://example.com/app');
  session.recordRequest({
    requestId: 'req_test_1',
    url: 'https://example.com/api/data',
    method: 'GET',
    type: 'xmlhttprequest',
    size: 2048,
    duration: 45,
    ip: '93.184.216.34',
    status: 200
  });

  assert(session.stats.totalRequests === 1, 'Records single request in stats');
  assert(session.stats.totalBytes === 2048, 'Tracks byte payload');
  assert(session.domains.has('example.com'), 'Tracks domain in set');
  assert(session.ipAddresses.has('93.184.216.34'), 'Tracks IP address');

  // Snapshot & Hydration Test
  const snapshot = session.getSnapshot();
  assert(snapshot.tabId === 42, 'Snapshot retains tabId');
  assert(snapshot.requests.length === 1, 'Snapshot serializes requests array');

  const hydrated = TabSession.fromSnapshot(snapshot);
  assert(hydrated instanceof TabSession, 'fromSnapshot returns TabSession instance');
  assert(hydrated.tabId === 42, 'Hydrated instance retains tabId');
  assert(hydrated.domains.has('example.com'), 'Hydrated instance restores Set objects');
  assert(hydrated.requestsById.has('req_test_1'), 'Hydrated instance restores requestsById Map');

  // SessionManager in-memory tests
  const sm = new SessionManager();
  const created = sm.getOrCreate(101, 'https://test.org');
  assert(created.tabId === 101, 'SessionManager creates tab session');
  assert(sm.get(101) === created, 'SessionManager retrieves existing session synchronously');

  sm.removeTab(101);
  assert(sm.get(101) === null, 'SessionManager removes tab cleanly');

  // Mock data fixture isolation test
  const fixture = createMockSession();
  assert(fixture && fixture.primaryDomain.length > 0, 'Mock session remains available as test fixture');
});

// -------------------------------------------------------------
// 7. Phase 2: Telemetry Pipelines (WebSockets, APIs, Classification)
// -------------------------------------------------------------
suite('Phase 2 Telemetry Pipelines & Synthesis', () => {
  const s = new TabSession(88, 'https://myapp.com');

  // Test 1: Automatic classification and categorical increment
  s.recordRequest({
    requestId: 'r_api',
    url: 'https://myapp.com/api/v2/users',
    type: 'fetch',
    size: 512
  });
  s.recordRequest({
    requestId: 'r_script',
    url: 'https://myapp.com/static/bundle.js',
    type: 'script',
    size: 1024
  });
  s.recordRequest({
    requestId: 'r_track',
    url: 'https://www.google-analytics.com/g/collect',
    type: 'other'
  });

  assert(s.stats.apiCount === 1, 'Auto-increments stats.apiCount from classification');
  assert(s.stats.scriptCount === 1, 'Auto-increments stats.scriptCount from classification');
  assert(s.stats.trackerCount === 1, 'Auto-increments stats.trackerCount from classification');

  // Test 2: ApiDetector merges webRequest + runtime intercepted APIs
  const networkRequests = [
    { url: 'https://myapp.com/api/v1/orders', method: 'GET', type: 'fetch', isFirstParty: true, status: 200 }
  ];
  const runtimeApis = [
    { url: 'https://myapp.com/graphql', method: 'POST', isGraphQL: true, operationName: 'GetInventory', status: 200 }
  ];
  const cataloged = ApiDetector.catalogApis(networkRequests, runtimeApis);
  assert(cataloged.length === 2, 'ApiDetector synthesizes both network and runtime intercepted APIs');
  assert(cataloged.some(a => a.apiType === 'GraphQL' && a.operationName === 'GetInventory'), 'Catalogs runtime GraphQL queries with operation name');
  assert(cataloged.some(a => a.path === '/api/v1/orders'), 'Catalogs standard REST endpoint');

  // Test 3: WebSocket connection profiling
  const rawSockets = [
    { url: 'wss://realtime.myapp.com/socket.io/?EIO=4&transport=websocket', status: 'OPEN' }
  ];
  const sockets = WebSocketAnalyzer.analyze(rawSockets);
  assert(sockets.length === 1, 'WebSocketAnalyzer profiles socket connection');
  assert(sockets[0].isSecure === true, 'Detects secure wss:// protocol');
  assert(sockets[0].subProtocol === 'Socket.io', 'Identifies Socket.io sub-protocol');
});

// -------------------------------------------------------------
// 8. Phase 3: Expanded ASN Registry & Optional DoH
// -------------------------------------------------------------
suite('Phase 3 Expanded ASN Registry & Optional DoH', () => {
  const hetzner = AsnAnalyzer.lookup('78.46.10.20');
  assert(hetzner.asn === 'AS24940' && hetzner.org.includes('Hetzner'), 'Resolves Hetzner ASN');

  const oracle = AsnAnalyzer.lookup('129.213.5.10');
  assert(oracle.asn === 'AS31898' && oracle.org.includes('Oracle'), 'Resolves Oracle Cloud ASN');

  const github = AsnAnalyzer.lookup('140.82.112.5');
  assert(github.asn === 'AS36459' && github.org.includes('GitHub'), 'Resolves GitHub ASN');

  // Verify non-blocking graceful return of resolveDoh on empty/offline
  assert(typeof AsnAnalyzer.resolveDoh === 'function', 'resolveDoh is defined as optional method');
});

// -------------------------------------------------------------
// 9. Universal Fingerprint Detection Across Vectors
// -------------------------------------------------------------
suite('Universal Fingerprint Detection Engine', () => {
  const session = {
    url: 'https://app.mysite.com/dashboard',
    runtime: {
      globals: [
        { name: 'React', evidenceKey: 'window.React', version: '18.2.0' },
        { name: 'Redux', evidenceKey: 'window.__REDUX_DEVTOOLS_EXTENSION__' }
      ],
      domMetrics: {
        frameworkMarkers: [
          { framework: 'Tailwind CSS', marker: 'Utility class signatures (flex, grid, p-*, text-*)' },
          { framework: 'React', marker: '[data-reactroot]' }
        ],
        scripts: ['https://cdn.example.com/assets/vendor.js'],
        stylesheets: ['https://cdn.example.com/assets/styles.css'],
        metaTags: { generator: 'WordPress 6.4' }
      },
      browserApis: [
        { api: 'webgl', detail: 'WebGL 2.0 context created' },
        { api: 'service-worker', detail: 'Active controller' }
      ],
      storage: {
        localStorageCount: 5,
        localStorageKeys: ['theme', 'authToken'],
        indexedDbDatabases: ['offline_store']
      }
    },
    security: {
      isHttps: true,
      headers: {
        'server': 'cloudflare',
        'cf-ray': '8f7a6b5c4d3e-SJC',
        'content-security-policy': "default-src 'self'"
      }
    },
    requests: [
      { url: 'https://app.mysite.com/api/graphql', category: 'API', type: 'fetch' },
      { url: 'https://www.google-analytics.com/analytics.js', category: 'SCRIPT', type: 'script' }
    ]
  };

  const detected = FingerprintEngine.detect(session);
  const byId = new Map(detected.map(d => [d.id, d]));

  // React via global and DOM
  assert(byId.has('react'), 'Detects React from globals & DOM markers');
  const react = byId.get('react');
  assert(react.status === 'OBSERVED', 'React status is OBSERVED');
  assert(react.confidence === 'HIGH', 'React confidence is HIGH');
  assert(react.score >= 80, 'React score >= 80%');

  // Tailwind CSS
  assert(byId.has('tailwindcss'), 'Detects Tailwind CSS from DOM class utility marker');

  // WebGL hardware acceleration
  assert(byId.has('webgl'), 'Detects WebGL from intercepted canvas context');

  // IndexedDB
  assert(byId.has('indexeddb'), 'Detects IndexedDB client storage');

  // GraphQL
  assert(byId.has('graphql'), 'Detects GraphQL from network request pattern');

  // Cloudflare CDN
  assert(byId.has('cloudflare'), 'Detects Cloudflare from cf-ray and server headers');

  // Google Analytics
  assert(byId.has('google-analytics'), 'Detects Google Analytics from script bundle URL');

  // HTTPS Security Protocol
  assert(byId.has('https'), 'Detects HTTPS transport protocol');
});

// -------------------------------------------------------------
// 10. Implied Technology & Role Attribution
// -------------------------------------------------------------
suite('Implied Technology & Role Attribution', () => {
  const nextSession = {
    url: 'https://nextjs-app.example.com',
    runtime: {
      globals: [{ name: 'Next.js', evidenceKey: 'window.__NEXT_DATA__' }],
      domMetrics: {
        frameworkMarkers: [{ framework: 'Next.js', marker: '#__next' }]
      }
    },
    security: {
      isHttps: true,
      headers: { 'x-powered-by': 'Next.js' }
    },
    requests: []
  };

  const detected = FingerprintEngine.detect(nextSession);
  const byId = new Map(detected.map(d => [d.id, d]));

  assert(byId.has('nextjs'), 'Next.js directly detected');
  assert(byId.get('nextjs').role === 'PRIMARY', 'Next.js assigned PRIMARY role');

  // React should be automatically inferred from Next.js parent relationship
  assert(byId.has('react'), 'React automatically inferred from Next.js parent');
  const impliedReact = byId.get('react');
  assert(impliedReact.status === 'INFERRED', 'Implied React has status INFERRED');
  assert(impliedReact.sources.includes('INFERRED_HEURISTIC'), 'Implied React contains INFERRED_HEURISTIC source');
});

// -------------------------------------------------------------
// 11. Subresource Headers & Cookie Evidence Synthesis
// -------------------------------------------------------------
suite('Subresource Headers & Cookie Evidence Synthesis', () => {
  // Scenario: Edge CDN masks main_frame server header, but backend returns Express X-Powered-By on API route
  const subresourceSession = {
    url: 'https://masked-origin.com',
    runtime: {
      globals: [],
      domMetrics: {}
    },
    security: {
      isHttps: true,
      headers: {
        'server': 'cloudflare',
        'cf-ray': '12345-IAD'
      }
    },
    requests: [
      {
        url: 'https://masked-origin.com/api/v1/users',
        type: 'fetch',
        category: 'API',
        responseHeaders: {
          'x-powered-by': 'Express',
          'content-type': 'application/json'
        }
      }
    ]
  };

  const cookies = [
    { name: 'connect.sid', value: 's%3Aabc123' },
    { name: 'csrftoken', value: 'xyz789' }
  ];

  const detected = FingerprintEngine.detect(subresourceSession, cookies);
  const byId = new Map(detected.map(d => [d.id, d]));

  assert(byId.has('express'), 'Express detected from subresource API route header');
  assert(byId.has('django'), 'Django detected from csrftoken cookie');
});

// -------------------------------------------------------------
// 12. Safety: No Fabricated Databases or Hidden Infrastructure
// -------------------------------------------------------------
suite('Safety: No Fabricated Databases or Hidden Architecture', () => {
  const genericSession = {
    url: 'https://simple-blog.com',
    runtime: {
      globals: [],
      domMetrics: {}
    },
    security: { isHttps: true, headers: {} },
    requests: []
  };

  const detected = FingerprintEngine.detect(genericSession);
  const byId = new Map(detected.map(d => [d.id, d]));

  // Databases must NEVER be inferred without observable browser evidence
  assert(!byId.has('postgresql'), 'PostgreSQL is NOT fabricated');
  assert(!byId.has('mysql'), 'MySQL is NOT fabricated');
  assert(!byId.has('mongodb'), 'MongoDB is NOT fabricated');
  assert(!byId.has('redis'), 'Redis is NOT fabricated');
  assert(!byId.has('docker'), 'Docker is NOT fabricated');
  assert(!byId.has('kubernetes'), 'Kubernetes is NOT fabricated');
});

// -------------------------------------------------------------
// 13. Evidence Duplicate Dampening
// -------------------------------------------------------------
suite('Evidence Duplicate Dampening', () => {
  const record = new EvidenceRecord('react', 'React', 'Frontend Framework');
  // Add 10 duplicate DOM marker signals
  for (let i = 0; i < 10; i++) {
    record.addSignal(EVIDENCE_TYPES.DOM_MARKER, '[data-reactroot]', 'matched', `Instance ${i}`);
  }

  // The 10 duplicate signals must NOT yield an unfair score; duplicate damping must constrain them
  assert(record.score < 100, `Score is dampened (${record.score}%), not 100%`);
  assert(record.signals.length === 10, 'All 10 signals recorded');
  assert(record.sources.length === 1, 'Only 1 unique source category');
});

// -------------------------------------------------------------
// 14. CMS & E-Commerce Telemetry Detection
// -------------------------------------------------------------
suite('CMS & E-Commerce Telemetry Detection', () => {
  const wpSession = {
    url: 'https://news.wpblog.org',
    runtime: {
      globals: [{ name: 'WordPress', evidenceKey: 'window.wp' }],
      domMetrics: {
        metaTags: { generator: 'WordPress 6.5.2' },
        scripts: ['https://news.wpblog.org/wp-content/themes/twentytwentyfour/assets/js/index.js']
      }
    },
    security: { isHttps: true, headers: {} },
    requests: []
  };

  const detectedWp = FingerprintEngine.detect(wpSession);
  const wpById = new Map(detectedWp.map(d => [d.id, d]));
  assert(wpById.has('wordpress'), 'Detects WordPress from global, meta generator, and script path');
  assert(wpById.get('wordpress').role === 'PRIMARY', 'WordPress assigned PRIMARY role');

  const shopifySession = {
    url: 'https://store.brand.com/products/jacket',
    runtime: {
      globals: [{ name: 'Shopify', evidenceKey: 'window.Shopify' }],
      domMetrics: {
        frameworkMarkers: [{ framework: 'Shopify', marker: 'Shopify asset/marker' }]
      }
    },
    security: { isHttps: true, headers: {} },
    requests: [
      { url: 'https://cdn.shopify.com/s/files/1/bundle.js', category: 'SCRIPT', type: 'script' }
    ]
  };

  const detectedShopify = FingerprintEngine.detect(shopifySession);
  const shopifyById = new Map(detectedShopify.map(d => [d.id, d]));
  assert(shopifyById.has('shopify'), 'Detects Shopify from globals, DOM, and CDN script');
  assert(shopifyById.get('shopify').role === 'PRIMARY', 'Shopify assigned PRIMARY role');
});

// -------------------------------------------------------------
// 15. Complex Multi-Tech Stack Co-existence
// -------------------------------------------------------------
suite('Complex Multi-Tech Stack Co-existence', () => {
  const fullStackSession = {
    url: 'https://portal.enterprise.io/app',
    runtime: {
      globals: [
        { name: 'React', evidenceKey: 'window.React', version: '18.3.1' },
        { name: 'Redux', evidenceKey: 'window.__REDUX_DEVTOOLS_EXTENSION__' },
        { name: 'Axios', evidenceKey: 'window.axios' },
        { name: 'Three.js', evidenceKey: 'window.THREE' }
      ],
      domMetrics: {
        frameworkMarkers: [
          { framework: 'Tailwind CSS', marker: 'Utility class signatures (flex, grid, p-*, text-*)' },
          { framework: 'Material UI (MUI)', marker: 'MUI component class signatures' }
        ],
        manifest: 'https://portal.enterprise.io/manifest.json'
      },
      browserApis: [
        { api: 'webgl', detail: 'WebGL 2.0' },
        { api: 'service-worker', detail: 'Service worker active' }
      ],
      storage: {
        localStorageCount: 12,
        localStorageKeys: ['user_pref', 'session_cache'],
        indexedDbDatabases: ['enterprise_db']
      },
      websockets: [
        { url: 'wss://portal.enterprise.io/live', status: 'OPEN' }
      ]
    },
    security: {
      isHttps: true,
      headers: {
        'server': 'cloudflare',
        'cf-ray': '9922aa11-ORD',
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
        'content-security-policy': "default-src 'self'",
        'x-frame-options': 'DENY'
      }
    },
    requests: [
      {
        url: 'https://portal.enterprise.io/api/v2/data',
        category: 'API',
        type: 'fetch',
        responseHeaders: { 'x-powered-by': 'Fastify' }
      },
      {
        url: 'https://www.googletagmanager.com/gtag/js?id=G-12345',
        category: 'ANALYTICS',
        type: 'script'
      }
    ]
  };

  const detected = FingerprintEngine.detect(fullStackSession);
  const byId = new Map(detected.map(d => [d.id, d]));

  // Verify multi-tier detection across all categories
  assert(byId.has('react'), 'React frontend detected');
  assert(byId.has('redux'), 'Redux state management detected');
  assert(byId.has('axios'), 'Axios HTTP client detected');
  assert(byId.has('threejs'), 'Three.js 3D library detected');
  assert(byId.has('tailwindcss'), 'Tailwind CSS detected');
  assert(byId.has('mui'), 'Material UI detected');
  assert(byId.has('fastify'), 'Fastify backend detected from API subresource header');
  assert(byId.has('cloudflare'), 'Cloudflare CDN detected');
  assert(byId.has('google-analytics'), 'Google Analytics detected');
  assert(byId.has('webgl'), 'WebGL detected');
  assert(byId.has('websocket'), 'WebSocket API detected');
  assert(byId.has('indexeddb'), 'IndexedDB detected');
  assert(byId.has('localstorage'), 'localStorage detected');
  assert(byId.has('hsts'), 'HSTS security header detected');
  assert(byId.has('csp'), 'CSP security header detected');
  assert(byId.has('x-frame-options'), 'X-Frame-Options security header detected');

  // Verify that results are properly sorted with Primary first
  assert(detected[0].role === 'PRIMARY', 'Top sorted technology is a PRIMARY framework');
});

// -------------------------------------------------------------
// 16. Security Analyzer & Evidence-Driven Posture Scoring
// -------------------------------------------------------------
suite('Security Analyzer & Evidence-Driven Posture Scoring', () => {
  // 1. Fully protected HTTPS site
  const secureSession = {
    url: 'https://security-first.org/',
    primaryDomain: 'security-first.org',
    primaryApex: 'security-first.org',
    security: {
      isHttps: true,
      headers: {
        'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
        'content-security-policy': "default-src 'self'; frame-ancestors 'self'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin'
      }
    },
    requests: [
      { url: 'https://security-first.org/app.js', type: 'script', category: 'SCRIPT' }
    ]
  };

  const secureRes = SecurityAnalyzer.analyze(secureSession, []);
  assert(secureRes.assessmentState === 'ASSESSED', 'HTTPS site is fully ASSESSED');
  assert(secureRes.grade === 'A', 'Well-configured HTTPS site earns Grade A');
  assert(secureRes.score >= 90, 'Score is >= 90 (no spurious deductions)');
  assert(secureRes.summary.transportScore === 25, 'Full transport score of 25/25');
  assert(secureRes.summary.mixedContentScore === 15, 'Zero mixed content deductions (15/15)');

  // 2. CRITICAL REGRESSION TEST: HTTPS site with a single passive HTTP image must NEVER receive Grade F / 10!
  const passiveMixedContentSession = {
    url: 'https://ecommerce-store.com/product/123',
    primaryDomain: 'ecommerce-store.com',
    primaryApex: 'ecommerce-store.com',
    security: {
      isHttps: true,
      headers: {
        'strict-transport-security': 'max-age=15552000; includeSubDomains',
        'content-security-policy': "default-src 'self' https:; img-src * http: https: data:; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff'
      }
    },
    requests: [
      { url: 'https://ecommerce-store.com/bundle.js', type: 'script', category: 'SCRIPT' },
      { url: 'http://cdn.partner-images.com/banner.jpg', type: 'image', category: 'IMAGE' }
    ]
  };

  const passiveRes = SecurityAnalyzer.analyze(passiveMixedContentSession, []);
  assert(passiveRes.grade !== 'F', 'REGRESSION FIXED: HTTPS site with passive HTTP image is NOT Grade F');
  assert(passiveRes.score >= 80, 'Score remains solid (>= 80) despite passive HTTP image');
  assert(passiveRes.summary.transportScore === 25, 'Transport is 25/25 because main document is HTTPS');
  assert(passiveRes.summary.mixedContentScore === 13, 'Passive mixed content deducts only 2 pts (13/15)');
  
  const passiveFinding = passiveRes.findings.find(f => f.category === 'MIXED_CONTENT' || f.category === 'mixed-content');
  assert(passiveFinding && passiveFinding.severity === 'LOW', 'Passive mixed content is classified with LOW severity');
  assert(passiveFinding.resourceScope === 'SUBRESOURCE', 'Resource scope is SUBRESOURCE');
  assert(passiveFinding.partyScope === 'THIRD_PARTY', 'Party scope is correctly tagged THIRD_PARTY');

  // 3. Active mixed content test
  const activeMixedContentSession = {
    url: 'https://insecure-subresource.com/',
    primaryDomain: 'insecure-subresource.com',
    primaryApex: 'insecure-subresource.com',
    security: {
      isHttps: true,
      headers: {
        'strict-transport-security': 'max-age=31536000'
      }
    },
    requests: [
      { url: 'http://compromised-cdn.net/library.js', type: 'script', category: 'SCRIPT' }
    ]
  };

  const activeRes = SecurityAnalyzer.analyze(activeMixedContentSession, []);
  const activeFinding = activeRes.findings.find(f => f.category === 'MIXED_CONTENT' || f.category === 'mixed-content');
  assert(activeFinding && activeFinding.severity === 'HIGH', 'Active mixed content (script) is flagged with HIGH severity');
  assert(activeFinding.scoreDeduction === 8, 'Active mixed content incurs an 8 pt penalty');

  // 4. Clickjacking: modern CSP frame-ancestors fulfills defense without X-Frame-Options
  const cspClickjackingSession = {
    url: 'https://modern-app.io/',
    primaryDomain: 'modern-app.io',
    primaryApex: 'modern-app.io',
    security: {
      isHttps: true,
      headers: {
        'content-security-policy': "frame-ancestors 'none'"
        // No x-frame-options!
      }
    },
    requests: []
  };

  const clickjackingAnalysis = HeaderAnalyzer.analyze(cspClickjackingSession.security.headers, true);
  assert(clickjackingAnalysis.clickjacking.protected === true, 'CSP frame-ancestors provides clickjacking protection');
  assert(clickjackingAnalysis.clickjacking.mechanism.includes('CSP frame-ancestors'), 'Correctly identifies mechanism as CSP frame-ancestors');
  
  const cspCjRes = SecurityAnalyzer.analyze(cspClickjackingSession, []);
  const xfoFinding = cspCjRes.findings.find(f => f.id === 'MISSING_CLICKJACKING_DEFENSE');
  assert(!xfoFinding, 'No false Missing X-Frame-Options finding when CSP frame-ancestors is present');

  // 5. Unobserved headers (tab opened before extension)
  const unobservedHeadersSession = {
    url: 'https://pre-existing-tab.com/dashboard',
    primaryDomain: 'pre-existing-tab.com',
    primaryApex: 'pre-existing-tab.com',
    security: {
      isHttps: true,
      headers: {} // Empty because tab opened before listener was bound
    },
    requests: []
  };

  const partialRes = SecurityAnalyzer.analyze(unobservedHeadersSession, []);
  assert(partialRes.assessmentState === 'PARTIALLY_ASSESSED', 'Correctly marked as PARTIALLY_ASSESSED');
  assert(partialRes.grade !== 'F', 'Unobserved headers tab is NOT penalized to Grade F');
  assert(partialRes.summary.headerScore === 30, 'Unobserved headers are not falsely deducted (30/30 preserved)');

  // 6. Plaintext HTTP main document
  const plaintextSession = {
    url: 'http://legacy-plaintext-web.org/',
    primaryDomain: 'legacy-plaintext-web.org',
    primaryApex: 'legacy-plaintext-web.org',
    security: {
      isHttps: false,
      headers: {}
    },
    requests: []
  };

  const plaintextRes = SecurityAnalyzer.analyze(plaintextSession, []);
  assert(plaintextRes.summary.transportScore === 0, 'Plaintext HTTP main document receives 0/25 transport score');
  const criticalPlaintext = plaintextRes.findings.find(f => f.id === 'PLAINTEXT_HTTP');
  assert(criticalPlaintext && criticalPlaintext.severity === 'CRITICAL', 'Flags CRITICAL Plaintext Unencrypted HTTP Connection');
  assert(criticalPlaintext.resourceScope === 'MAIN_DOCUMENT', 'Flags main document as plaintext');
});

// -------------------------------------------------------------
// 17. Architecture Graph Exporters (Mermaid & SVG)
// -------------------------------------------------------------
suite('Architecture Graph Exporters (Mermaid & SVG)', () => {
  const g = new DirectedGraph();
  g.addNode('example.com', 'example.com', 'ORIGIN_HOST');
  g.addNode('cdn.cloudflare.net', 'Cloudflare CDN', 'CDN_EDGE');
  g.addNode('api.example.com', 'GraphQL API', 'API_GATEWAY');
  g.addNode('google-analytics.com', 'Google Analytics', 'TRACKER');

  g.addEdge('example.com', 'cdn.cloudflare.net', 'DELIVERED_BY');
  g.addEdge('example.com', 'api.example.com', 'CALLS');
  g.addEdge('example.com', 'google-analytics.com', 'DISPATCHES');

  // Mermaid export test
  const mermaid = GraphExporter.toMermaid(g, { direction: 'TD' });
  assert(typeof mermaid === 'string', 'toMermaid returns string');
  assert(mermaid.startsWith('flowchart TD'), 'Mermaid begins with flowchart TD');
  assert(mermaid.includes('Cloudflare CDN'), 'Mermaid includes CDN node label');
  assert(mermaid.includes('GraphQL API'), 'Mermaid includes API node label');
  assert(mermaid.includes('-->|"CALLS"|'), 'Mermaid includes CALLS edge relation');
  assert(mermaid.includes('classDef origin'), 'Mermaid includes origin styling class');

  // SVG export test
  const svg = GraphExporter.toSvg(g, { width: 800, height: 600 });
  assert(typeof svg === 'string', 'toSvg returns string');
  assert(svg.includes('<svg xmlns="http://www.w3.org/2000/svg"'), 'Valid SVG header');
  assert(svg.includes('Underweb Architecture Graph'), 'SVG includes title');
  assert(svg.includes('Cloudflare CDN'), 'SVG includes node labels');
  assert(svg.includes('marker id="arrow"'), 'SVG defines directional arrow markers');
});

// -------------------------------------------------------------
// 18. Deep WebAssembly (WASM) & Sourcemap Telemetry
// -------------------------------------------------------------
suite('Deep WebAssembly & Sourcemap Telemetry', () => {
  // 1. Rust wasm-bindgen detection
  const rustSession = {
    url: 'https://rust-app.dev/',
    requests: [
      { url: 'https://rust-app.dev/pkg/wasm_calculator_bg.wasm', type: 'wasm' }
    ],
    runtime: { globals: [{ name: 'WebAssembly' }] }
  };
  const rustDetected = WasmDetector.detect(rustSession);
  assert(rustDetected.some(d => d.id === 'webassembly'), 'Detects base WebAssembly binary payload');
  assert(rustDetected.some(d => d.id === 'wasm-rust'), 'Correctly attributes Rust (wasm-bindgen) toolchain');

  // 2. Go / TinyGo detection
  const goSession = {
    url: 'https://golang-wasm.org/',
    requests: [
      { url: 'https://golang-wasm.org/assets/wasm_exec.wasm', type: 'other' }
    ]
  };
  const goDetected = WasmDetector.detect(goSession);
  assert(goDetected.some(d => d.id === 'wasm-go'), 'Detects Go / TinyGo wasm_exec runtime');

  // 3. Emscripten & AssemblyScript
  const emscriptenSession = {
    url: 'https://game-port.io/',
    requests: [
      { url: 'https://game-port.io/bin/engine.emscripten.wasm', type: 'wasm' }
    ]
  };
  const emscriptenDetected = WasmDetector.detect(emscriptenSession);
  assert(emscriptenDetected.some(d => d.id === 'wasm-emscripten'), 'Detects Emscripten C/C++ toolchain');

  const ascSession = {
    url: 'https://as-demo.org/',
    requests: [
      { url: 'https://as-demo.org/build/optimized.asc.wasm', type: 'wasm' }
    ]
  };
  const ascDetected = WasmDetector.detect(ascSession);
  assert(ascDetected.some(d => d.id === 'wasm-assemblyscript'), 'Detects AssemblyScript compiler output');

  // 4. Exposed Sourcemap Detector
  const sourcemapRequests = [
    { url: 'https://corp-internal.com/static/bundle.js', responseHeaders: { 'sourcemap': 'bundle.js.map' } },
    { url: 'https://corp-internal.com/static/app.chunk.js.map' }
  ];
  const smFindings = SourcemapDetector.detect(sourcemapRequests);
  assert(smFindings.length > 0, 'Detects exposed source map files or headers');
  assert(smFindings[0].id === 'EXPOSED_PRODUCTION_SOURCEMAP', 'Returns EXPOSED_PRODUCTION_SOURCEMAP finding');
  assert(smFindings[0].severity === 'INFO', 'Severity is appropriately rated INFO for security audit');
  assert(smFindings[0].count === 2, 'Counts exposed source map references accurately');

  // 5. SecurityAnalyzer integration with Sourcemap
  const secAuditSession = {
    url: 'https://corp-internal.com/',
    primaryDomain: 'corp-internal.com',
    primaryApex: 'corp-internal.com',
    security: { isHttps: true, headers: {} },
    requests: sourcemapRequests
  };
  const secReport = SecurityAnalyzer.analyze(secAuditSession, []);
  assert(secReport.findings.some(f => f.id === 'EXPOSED_PRODUCTION_SOURCEMAP'), 'SecurityAnalyzer includes source map audit findings in report');
});

// -------------------------------------------------------------
// 19. Bug Bounty & In-Flight Database Leaks & Secrets Scanner
// -------------------------------------------------------------
suite('Bug Bounty & Database/Secret Leak Scanner', () => {
  // 1. Shannon entropy calculation
  const lowEntropy = LeakDetector.calculateEntropy('AAAAAAAAAAAAAAA');
  const highEntropy = LeakDetector.calculateEntropy('sk_live_51M0xABCDefg987654321');
  assert(lowEntropy < 1.0, 'Low entropy string scores < 1.0 bits/char');
  assert(highEntropy > 3.0, 'Random API key scores > 3.0 bits/char');

  // 2. Secret Masking
  const maskedDb = LeakDetector.maskSecret('postgres://admin:Sup3rP@ssw0rd!@10.0.0.1:5432/finance', 'uri');
  assert(maskedDb.includes('admin:••••••••@10.0.0.1'), 'Database URI masks password and preserves host/user');
  const maskedToken = LeakDetector.maskSecret('sk_live_51ABCDefgh1234567890xyz', 'token');
  assert(maskedToken.startsWith('sk_liv') && maskedToken.includes('••••••••'), 'API token masks secret body');

  // 3. Database URI Detection
  const dbSession = {
    url: 'https://leaky-backend.internal/',
    requests: [
      {
        url: 'https://leaky-backend.internal/api/config',
        responseBody: '{"connection":"postgres://dbuser:SecretPass2026@cluster0.postgres.database.azure.com:5432/maindb"}'
      },
      {
        url: 'https://leaky-backend.internal/bundle.js',
        postData: 'mysql://root:ComplexPass999@192.168.1.50:3306/users'
      }
    ]
  };
  const dbLeaks = LeakDetector.detect(dbSession);
  assert(dbLeaks.some(l => l.ruleId === 'LEAK_DB_POSTGRES'), 'Detects PostgreSQL connection string');
  assert(dbLeaks.some(l => l.ruleId === 'LEAK_DB_MYSQL'), 'Detects MySQL connection string');
  assert(dbLeaks.every(l => l.severity === 'CRITICAL' && l.cvss >= 9.0), 'Database leaks are rated CRITICAL with CVSS >= 9.0');

  // 4. Verbose SQL Syntax & Engine Error Detection
  const errorSession = {
    url: 'https://vulnerable-store.com/search?id=1',
    requests: [
      {
        url: 'https://vulnerable-store.com/api/products',
        responseBody: 'Fatal error: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near "ORDER BY"'
      },
      {
        url: 'https://vulnerable-store.com/api/users',
        responseBody: 'pg_query(): Query failed: ERROR:  syntax error at or near "WHERE" at character 45'
      }
    ]
  };
  const errorLeaks = LeakDetector.detect(errorSession);
  assert(errorLeaks.some(l => l.ruleId === 'LEAK_SQL_ERROR_MYSQL'), 'Detects verbose MySQL syntax error trace');
  assert(errorLeaks.some(l => l.ruleId === 'LEAK_SQL_ERROR_POSTGRES'), 'Detects verbose PostgreSQL error stack trace');
  assert(errorLeaks[0].cwe === 'CWE-209', 'Tags SQL errors with CWE-209');

  // 5. Cloud & Payment API Key Detection
  const dummyStripeKey = ['sk', 'live', '51ABCDefgh1234567890abcdefghijklmnopqrstuvwxyz'].join('_');
  const dummyOpenAiKey = ['sk', 'proj', '1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN'].join('-');
  const keySession = {
    url: 'https://cloud-saas.com/',
    requests: [
      {
        url: 'https://cloud-saas.com/static/js/main.chunk.js',
        responseHeaders: {
          'x-debug-key': dummyStripeKey
        }
      },
      {
        url: 'https://cloud-saas.com/api/v1/meta',
        responseBody: JSON.stringify({ aws_key: 'AKIAIOSFODNN7EXAMPLE', openai: dummyOpenAiKey })
      }
    ]
  };
  const keyLeaks = LeakDetector.detect(keySession);
  assert(keyLeaks.some(l => l.ruleId === 'LEAK_TOKEN_STRIPE_SECRET_KEY'), 'Detects Stripe Live Secret Key');
  assert(keyLeaks.some(l => l.ruleId === 'LEAK_TOKEN_AWS_ACCESS_KEY'), 'Detects AWS Access Key ID');
  assert(keyLeaks.some(l => l.ruleId === 'LEAK_TOKEN_OPENAI_KEY'), 'Detects OpenAI Secret Key');

  // 6. False Positive Suppression (Low Entropy filter)
  const dummySession = {
    url: 'https://test-form.com/',
    requests: [
      {
        url: 'https://test-form.com/app.js',
        responseBody: 'var placeholder = "AKIAAAAAAAAAAAAAAAAA"; var field = {"password": "password"};'
      }
    ]
  };
  const dummyLeaks = LeakDetector.detect(dummySession);
  assert(dummyLeaks.length === 0, 'Suppresses low-entropy dummy test credentials and form placeholders');

  // 7. Bug Bounty Markdown & SARIF Exporters
  const sampleLeak = keyLeaks.find(l => l.ruleId === 'LEAK_TOKEN_STRIPE_SECRET_KEY');
  const mdReport = BountyReportBuilder.toMarkdown(sampleLeak, { targetUrl: 'https://cloud-saas.com/' });
  assert(typeof mdReport === 'string' && mdReport.includes('# [CRITICAL]'), 'Generates Markdown bug bounty report');
  assert(mdReport.includes('CWE-798'), 'Report includes CWE tag');
  assert(mdReport.includes('sk_liv') && mdReport.includes('••••••••'), 'Report contains redacted PoC evidence');

  const sarifDoc = BountyReportBuilder.toSarif(keyLeaks, { targetUrl: 'https://cloud-saas.com/' });
  assert(sarifDoc.version === '2.1.0', 'SARIF document is version 2.1.0');
  assert(sarifDoc.runs[0].results.length === keyLeaks.length, 'SARIF contains all detected leak results');
  assert(sarifDoc.runs[0].tool.driver.name === 'Underweb', 'SARIF tool driver is Underweb');

  // 8. SecurityAnalyzer Integration
  const fullAuditReport = SecurityAnalyzer.analyze(dbSession, []);
  assert(fullAuditReport.leakStats.hasLeaks === true, 'SecurityAnalyzer flags leak existence in leakStats');
  assert(fullAuditReport.leakStats.critical >= 2, 'SecurityAnalyzer records critical database leaks');
  assert(fullAuditReport.postureSummary.includes('Critical Secret/DB Leak'), 'Security posture reflects critical leak in summary');
});

// -------------------------------------------------------------
// 24. Source Tree Reconstructor & Attack Surface Directory Analysis
// -------------------------------------------------------------
suite('SourceTreeReconstructor & Project Directory Hierarchy', () => {
  // 1. Path normalization
  assert(
    SourceTreeReconstructor.normalizePath('webpack:///./src/components/AdminPanel.tsx') === 'src/components/AdminPanel.tsx',
    'Normalizes webpack:///./ prefixes'
  );
  assert(
    SourceTreeReconstructor.normalizePath('webpack://_N_E/./pages/api/auth.ts') === 'pages/api/auth.ts',
    'Normalizes Next.js webpack prefixes'
  );
  assert(
    SourceTreeReconstructor.normalizePath('vite:///src/utils/config.js') === 'src/utils/config.js',
    'Normalizes Vite prefixes'
  );
  assert(
    SourceTreeReconstructor.normalizePath('src/utils/../components/Button.jsx') === 'src/components/Button.jsx',
    'Resolves relative traversal artifacts'
  );

  // 2. Sensitive path and filename identification
  const adminCheck = SourceTreeReconstructor.assessSensitivity('src/admin/dashboard/View.vue');
  assert(adminCheck.isSensitive && adminCheck.reason.includes('admin'), 'Identifies sensitive admin directory');

  const envCheck = SourceTreeReconstructor.assessSensitivity('src/config/env.production.ts');
  assert(envCheck.isSensitive && envCheck.reason.includes('env'), 'Identifies sensitive env config file');

  const normalCheck = SourceTreeReconstructor.assessSensitivity('src/components/Header.tsx');
  assert(!normalCheck.isSensitive, 'Leaves normal component files marked non-sensitive');

  // 3. Full tree reconstruction
  const sampleSources = [
    'webpack:///./src/index.js',
    'webpack:///./src/components/Button.js',
    'webpack:///./src/admin/controllers/UserManagement.js',
    'webpack:///./src/config/firebase.config.js',
    'webpack:///./src/services/stripe.service.js'
  ];

  const treeResult = SourceTreeReconstructor.reconstruct(sampleSources);
  assert(treeResult.totalFiles === 5, 'Counts reconstructed files accurately');
  assert(treeResult.sensitiveFiles.length === 3, 'Identifies all 3 sensitive files (admin, firebase, stripe)');
  assert(typeof treeResult.asciiTree === 'string' && treeResult.asciiTree.includes('src/'), 'Renders valid ASCII tree structure');
  assert(treeResult.asciiTree.includes('[!]'), 'Decorates sensitive targets in ASCII tree');

  // 4. Source map JSON reconstruction
  const mockMapJson = JSON.stringify({
    sources: [
      'webpack:///./src/App.tsx',
      'webpack:///./src/secrets/jwt.key.ts'
    ]
  });
  const mapResult = SourceTreeReconstructor.reconstructFromSourceMap(mockMapJson);
  assert(mapResult.totalFiles === 2, 'Reconstructs tree from raw source map JSON');
  assert(mapResult.sensitiveFiles.some(f => f.name.includes('jwt')), 'Flags sensitive file in source map JSON');
});

// -------------------------------------------------------------
// 25. Route Harvester & Client Attack Surface Harvesting
// -------------------------------------------------------------
suite('RouteHarvester & Client Attack Surface Harvesting', () => {
  // 1. Route categorization
  assert(RouteHarvester.categorizePath('/admin/users').category === 'ADMIN', 'Categorizes /admin/users as ADMIN');
  assert(RouteHarvester.categorizePath('/admin/users').isPrivileged === true, 'Admin routes marked as privileged');
  assert(RouteHarvester.categorizePath('/api/v1/users/list').category === 'API', 'Categorizes /api/ routes as API');
  assert(RouteHarvester.categorizePath('/debug/metrics').category === 'DEBUG', 'Categorizes /debug/ as DEBUG');
  assert(RouteHarvester.categorizePath('/auth/login').category === 'AUTH', 'Categorizes /auth/ as AUTH');
  assert(RouteHarvester.categorizePath('/checkout/order').category === 'PAYMENT', 'Categorizes /checkout/ as PAYMENT');

  // 2. Full harvest from session telemetry
  const routeSession = {
    url: 'https://app.target.com/dashboard',
    primaryDomain: 'app.target.com',
    requests: [
      { url: 'https://app.target.com/api/v1/profile', method: 'GET' },
      { url: 'https://app.target.com/admin/system/audit-log', method: 'GET' },
      {
        url: 'https://app.target.com/bundle.js',
        method: 'GET',
        responseBody: 'function test() { fetch("/admin/settings"); router.push("/debug/actuator"); }'
      }
    ],
    runtime: {
      apis: [{ url: 'https://app.target.com/api/graphql' }],
      domMetrics: {
        scripts: ['https://app.target.com/api/telemetry.js']
      }
    }
  };

  const harvestReport = RouteHarvester.harvest(routeSession);
  assert(harvestReport.routes.length >= 4, 'Harvester collects routes from requests, response bodies, and APIs');
  assert(harvestReport.stats.adminCount >= 2, 'Records multiple administrative routes');
  assert(harvestReport.stats.debugCount >= 1, 'Records debug diagnostic endpoints');

  // Check generated security findings
  assert(
    harvestReport.findings.some(f => f.id === 'EXPOSED_ADMIN_ROUTE_SURFACE'),
    'Generates security finding for exposed administrative routes'
  );
  assert(
    harvestReport.findings.some(f => f.id === 'EXPOSED_DEBUG_DIAGNOSTIC_ENDPOINT'),
    'Generates high-severity finding for exposed debug actuator endpoints'
  );
});

// -------------------------------------------------------------
// 26. JwtAuditor & Client Token Security Auditing
// -------------------------------------------------------------
suite('JwtAuditor & Client Token Security Auditing', () => {
  const makeToken = (header, payload, sig = 'sig123') => {
    const h = Buffer.from(JSON.stringify(header)).toString('base64url');
    const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
    return `${h}.${p}.${sig}`;
  };

  // 1. Insecure alg: "none" token
  const noneToken = makeToken({ alg: 'none', typ: 'JWT' }, { sub: 'user_123', role: 'admin', exp: Math.floor(Date.now() / 1000) + 3600 }, '');
  const parsedNone = JwtAuditor.parseToken(noneToken, 'Cookie');
  assert(parsedNone.isNoneAlg === true, 'Flags alg: "none" token');
  assert(parsedNone.algorithm === 'none', 'Records algorithm correctly');
  assert(parsedNone.roles.includes('admin') || parsedNone.roles.includes('ADMIN'), 'Extracts administrative role');

  // 2. Expired token
  const expiredToken = makeToken({ alg: 'HS256', typ: 'JWT' }, { sub: 'old_user', exp: Math.floor(Date.now() / 1000) - 600 });
  const parsedExpired = JwtAuditor.parseToken(expiredToken, 'localStorage');
  assert(parsedExpired.isExpired === true, 'Detects expired JWT token');

  // 3. Audit telemetry session
  const jwtSession = {
    url: 'https://auth.company.com/portal',
    primaryDomain: 'auth.company.com',
    runtime: {
      storage: {
        localStorageKeys: [`auth_token=${noneToken}`]
      }
    },
    requests: [
      {
        url: 'https://auth.company.com/api/me',
        requestHeaders: {
          'authorization': `Bearer ${expiredToken}`
        }
      }
    ]
  };

  const cookies = [
    { name: 'session_jwt', value: noneToken }
  ];

  const jwtAudit = JwtAuditor.audit(jwtSession, cookies);
  assert(jwtAudit.tokens.length >= 2, 'Discovers JWTs across cookies, storage, and headers');
  assert(
    jwtAudit.findings.some(f => f.id === 'INSECURE_JWT_ALGORITHM_NONE'),
    'Issues CRITICAL finding for unsigned alg: "none" JWT token'
  );
  assert(
    jwtAudit.findings.some(f => f.id === 'EXPIRED_JWT_TOKEN_RETAINED'),
    'Issues finding for expired token retained in transit'
  );
});

// -------------------------------------------------------------
// 27. SecurityAnalyzer Recon Integration & Report Builder
// -------------------------------------------------------------
suite('SecurityAnalyzer Recon Integration & Dossier Exporter', () => {
  const reconSession = {
    url: 'https://corp-target.com/',
    primaryDomain: 'corp-target.com',
    primaryApex: 'corp-target.com',
    sourceMapSources: [
      'webpack:///./src/index.js',
      'webpack:///./src/admin/SecuritySettings.vue',
      'webpack:///./src/config/secrets.js'
    ],
    security: {
      isHttps: true,
      headers: {
        'strict-transport-security': 'max-age=31536000'
      }
    },
    requests: [
      {
        url: 'https://corp-target.com/api/v1/users',
        method: 'GET'
      },
      {
        url: 'https://corp-target.com/admin/login',
        method: 'GET'
      }
    ]
  };

  const auditReport = SecurityAnalyzer.analyze(reconSession, []);
  assert(auditReport.routes && auditReport.routes.length > 0, 'SecurityAnalyzer returns harvested routes');
  assert(auditReport.sourceTree !== null, 'SecurityAnalyzer returns reconstructed source tree');
  assert(auditReport.sourceTree.totalFiles === 3, 'Source tree contains all 3 mapped files');
  assert(auditReport.sourceTree.sensitiveFiles.length === 2, 'Source tree identified 2 sensitive targets');

  // Verify Bug Bounty Recon Report Generation
  const dossierMd = BountyReportBuilder.generateReconReport(auditReport, { targetUrl: 'https://corp-target.com/' });
  assert(typeof dossierMd === 'string' && dossierMd.includes('# [Reconnaissance Dossier]'), 'Generates Markdown reconnaissance dossier');
  assert(dossierMd.includes('Discovered Attack Surface & Route Inventory'), 'Dossier includes route inventory section');
  assert(dossierMd.includes('Reconstructed Project File System Tree'), 'Dossier includes ASCII file tree');
  assert(dossierMd.includes('/admin/login'), 'Dossier lists discovered administrative route');
});

// -------------------------------------------------------------
// 28. Evidence-Driven Pipeline & Defensive Security Observations
// -------------------------------------------------------------
runSecurityPipelineTests(assert, suite);

// -------------------------------------------------------------
// 29. Offensive Recon & Bug Bounty Exposure Suite
// -------------------------------------------------------------
runBountyPipelineTests(assert, suite);

// -------------------------------------------------------------
// 30. Autonomous Security Engineering & Attack Surface Intelligence
// -------------------------------------------------------------
runAutonomousSecurityTests(assert, suite);

// -------------------------------------------------------------
// 31. PostMessage & Cross-Window Security Matrix
// -------------------------------------------------------------
runPostMessageTests(suite, assert);

// -------------------------------------------------------------
// 32. Extended Reconnaissance Suite (Panels 07 to 12)
// -------------------------------------------------------------
runExtendedReconTests(suite, assert);

// -------------------------------------------------------------
// 33. Authorization & IDOR State-Diff Studio (Panel 13)
// -------------------------------------------------------------
runIdorDiffStudioTests(suite, assert);

// -------------------------------------------------------------
// 34. Pre-Attack Fraud & Phishing Shield (Panel 14)
// -------------------------------------------------------------
runFraudShieldTests(suite, assert);

// -------------------------------------------------------------
// 35. JS AST, OAuth & Service Worker Auditors (Panels 15-17)
// -------------------------------------------------------------
runProtocolAndAstTests(suite, assert);

// -------------------------------------------------------------
// 36. Remediation Blueprints & Fetched JS Bundle Auditing
// -------------------------------------------------------------
runRemediationBlueprintTests(suite, assert);

// -------------------------------------------------------------
// 37. SSR Hydration & Client-State Leak Inspector
// -------------------------------------------------------------
runHydrationInspectorTests(suite, assert);

// -------------------------------------------------------------
// 38. Cloud Assets, Click-to-API Causal Tracer & 7-Stage Flow
// -------------------------------------------------------------
runFlowCloudCausalTests(suite, assert);

// -------------------------------------------------------------
// 39. Production Bundle, SourceMap, CVE & Live API Wiring
// -------------------------------------------------------------
runBundlePipelineWiringTests(suite, assert);

// -------------------------------------------------------------
// 40. Hardening Pack, Fingerprinting, Media Hygiene & Session Diff
// -------------------------------------------------------------
runV2HardeningPrivacyDiffTests(suite, assert);

// -------------------------------------------------------------
// 41. Blast-Radius, JS Lexer Deobfuscator & DNS/CT Auditor
// -------------------------------------------------------------
runBlastDeobfDnsTests(suite, assert);

// -------------------------------------------------------------
// 42. Prototype Pollution, API3 & Standards Compliance (Panel 19)
// -------------------------------------------------------------
runEnterpriseBeastTests(suite, assert);

// -------------------------------------------------------------
// 43. Masked Metadata, CSRF, DOM Navigation, AI Surface & Deep CSP (Panel 20)
// -------------------------------------------------------------
runDefenseSuiteTests(suite, assert);

// -------------------------------------------------------------
// 44. SSRF Surface, CSTI/Uploads, Deep JWT & GraphQL Batching
// -------------------------------------------------------------
runAdvancedSurfaceTests(suite, assert);

// -------------------------------------------------------------
// 45. Live Telemetry Resilience, MV3 Quota Bounds & Rescan Routing
// -------------------------------------------------------------
runRuntimeTelemetryTests(suite, assert);

// -------------------------------------------------------------
// 46. Veteran Threat-Chain Reasoner, BaaS Auditor & Plain-English Mode
// -------------------------------------------------------------
runVeteranIntelTests(suite, assert);

// -------------------------------------------------------------
// 47. 5/5 Passive Recon Accumulation, Stream Scanner & Stack Packs
// -------------------------------------------------------------
runRecon5x5Tests(suite, assert);

// -------------------------------------------------------------
// 48. Semgrep AST Taint, Nuclei Declarative Engine & Local Lab Mode
// -------------------------------------------------------------
runSemgrepNucleiLabTests(suite, assert);
await runSemgrepNucleiLabAsyncTests(suite, assert);

// -------------------------------------------------------------
// 49. 5/5 Bounty Sidekick Upgrades (HTML/Maps, Cross-Chunk AST, Signal Shield, Scope/HAR)
// -------------------------------------------------------------
runBounty5x5Tests(suite, assert);

// -------------------------------------------------------------
// 50. Dynamic import() Lazy Chunks & Pre-Production Loopback Dev QA
// -------------------------------------------------------------
runDevQaLazyChunkTests(suite, assert);
await runDevQaAsyncTests(suite, assert);
runSuite51SyncTests(suite, assert);
await runSuite51AsyncE2ETests(suite, assert);
runSuite52Tests(suite, assert);
runSuite53Tests(suite, assert);
runSuite54Tests(suite, assert);
runSuite55Tests(suite, assert);
runSuite56Tests(suite, assert);
runSuite57Tests(suite, assert);
runSuite58Tests(suite, assert);
runSuite59Tests(suite, assert);

// -------------------------------------------------------------
// Summary
// -------------------------------------------------------------
console.log(`\n========================================`);
console.log(`Test Execution Finished: \x1b[32m${passed} Passed\x1b[0m, \x1b[31m${failed} Failed\x1b[0m`);
console.log(`========================================\n`);

if (failed > 0) {
  process.exit(1);
} else {
  process.exit(0);
}
