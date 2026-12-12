// tests/bundle-pipeline-wiring.test.js
// Automated test suite verifying live telemetry wiring:
// LeakDetector, DomXssAnalyzer, DependencyAuditor, GraphqlHarvester, and SourceTreeReconstructor
// consuming runtime.fetchedScripts, runtime.inlineScripts, runtime.apis, and runtime.sourceMapSources.

import { LeakDetector } from '../src/security/leak-detector.js';
import { DependencyAuditor } from '../src/security/dependency-auditor.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';

export function runBundlePipelineWiringTests(suite, assert) {
  suite('Production Bundle, SourceMap, CVE & Live API Body Pipeline Wiring', () => {
    // 1. LeakDetector scans runtime.fetchedScripts & runtime.inlineScripts
    const leaks = LeakDetector.detect({
      url: 'https://app.target.com/',
      runtime: {
        inlineScripts: [
          `window.__CONFIG = { stripe: "${'sk_' + 'live_'}51H1234567890abcdefghijklmnop" };`
        ],
        fetchedScripts: [
          {
            source: 'https://app.target.com/static/main.js',
            code: 'const db = "postgres://admin:S3cr3tPassw0rd!@db.internal:5432/prod";'
          }
        ]
      }
    });
    assert(leaks.length >= 2, 'LeakDetector detects secrets inside inlineScripts and fetchedScripts');
    assert(leaks.some(l => l.ruleId === 'LEAK_DB_POSTGRES' || l.id.startsWith('LEAK_DB_POSTGRES')), 'Extracts PostgreSQL URI from production JS bundle');

    // 2. DependencyAuditor banner version extraction on Webpack-style bundles
    const extractedDeps = DependencyAuditor.extractVersionsFromScripts([
      {
        source: 'https://app.target.com/assets/chunk-991a.js',
        code: '/*! jQuery v3.4.1 | (c) JS Foundation */ !function(){/*! Lodash v4.17.15 */}();'
      }
    ]);
    assert(extractedDeps.some(d => d.id === 'jquery' && d.version === '3.4.1'), 'Extracts jQuery v3.4.1 from bundle banner');
    assert(extractedDeps.some(d => d.id === 'lodash' && d.version === '4.17.15'), 'Extracts Lodash v4.17.15 from bundle banner');

    const depFindings = DependencyAuditor.audit(extractedDeps);
    assert(depFindings.some(f => f.cve === 'CVE-2020-11022'), 'Maps extracted jQuery v3.4.1 to CVE-2020-11022');
    assert(depFindings.some(f => f.cve === 'CVE-2021-23337'), 'Maps extracted Lodash v4.17.15 to CVE-2021-23337');

    // 3. Full SecurityAnalyzer wiring: DOM XSS on fetchedScripts + GraphQL via runtime.apis + Auto SourceMap Tree
    const secReport = SecurityAnalyzer.analyze({
      url: 'https://app.target.com/',
      primaryDomain: 'app.target.com',
      requests: [
        {
          url: 'https://app.target.com/',
          method: 'GET',
          type: 'main_frame',
          status: 200,
          responseHeaders: { 'content-type': 'text/html' }
        }
      ],
      runtime: {
        fetchedScripts: [
          {
            source: 'https://app.target.com/static/app.js',
            code: '/*! jQuery v3.4.1 */\nconst q = location.search;\ndocument.getElementById("out").innerHTML = q;'
          }
        ],
        apis: [
          {
            type: 'FETCH',
            url: 'https://app.target.com/graphql',
            method: 'POST',
            body: JSON.stringify({ query: 'mutation UpdateRole { updateUserRole(role: "ADMIN") { id } }', operationName: 'UpdateRole' }),
            response: '{"data":{"updateUserRole":{"id":1}}}'
          }
        ],
        sourceMapUrls: ['https://app.target.com/static/app.js.map'],
        sourceMapSources: ['webpack:///./src/admin/secret-panel.tsx', 'webpack:///./.env.local']
      }
    });

    assert(secReport.domXss.flows.length >= 1, 'DomXssAnalyzer extracts source-to-sink flow from fetchedScripts');
    assert(secReport.dependencies.some(d => d.cve === 'CVE-2020-11022'), 'SecurityAnalyzer reports CVE from bundle banner');
    assert(secReport.graphql.stats.totalOperations === 1, 'GraphqlHarvester harvests GraphQL operation from runtime.apis body');
    assert(secReport.sourceTree !== null && secReport.sourceTree.totalFiles >= 2, 'SourceTreeReconstructor automatically builds tree from runtime.sourceMapSources');
    assert(secReport.findings.some(f => f.id === 'EXPOSED_PRODUCTION_SOURCEMAP'), 'SourcemapDetector detects auto-resolved sourceMapUrls');
  });
}
