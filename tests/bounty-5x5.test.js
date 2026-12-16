// tests/bounty-5x5.test.js
// Automated QA Suite 49:
// - Track 1: Rendered documentHtml capture, 128KB API buffer & sourceMapContents hydration
// - Track 2: CrossChunkLinker & Webpack sequence-call / dangerouslySetInnerHTML AST linking
// - Track 3: Signal-First BountyTriageFilter & BountyReportBuilder v1.3.0 version/SARIF sync
// - Track 4: Program ScopeManager, HAR 1.2 Proxy Exporter & Auto Same-Apex Role Correlation

import { TabSession } from '../src/background/session-manager.js';
import { OriginReconAggregator } from '../src/background/origin-recon-aggregator.js';
import { TemplateEngine } from '../src/security/template-engine.js';
import { LeakDetector } from '../src/security/leak-detector.js';
import { CrossChunkLinker } from '../src/security/cross-chunk-linker.js';
import { JsAstEngine } from '../src/security/js-ast-engine.js';
import { JsAstAuditor } from '../src/security/js-ast-auditor.js';
import { DomXssAnalyzer } from '../src/security/dom-xss-analyzer.js';
import { BountyTriageFilter, BOUNTY_TRIAGE_TIERS, BOUNTY_TRIAGE_MODES } from '../src/security/bounty-triage-filter.js';
import { BountyReportBuilder } from '../src/security/bounty-report-builder.js';
import { ScopeManager } from '../src/security/scope-manager.js';
import { HarExporter } from '../src/security/har-exporter.js';
import { IdorDiffStudio } from '../src/security/idor-diff-studio.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';

export function runBounty5x5Tests(suite, assert) {
  // Track 1: HTML Snapshot, 128KB API body & sourceMapContents hydration
  suite('Suite 49a: Rendered documentHtml, SourceMapContents & Quota Bounds', () => {
    const sess = new TabSession(7, 'https://app.target.local/home');
    sess.runtime.documentHtml = '<html><body>' + 'a'.repeat(50000) + '<title>phpinfo()</title>PHP Version 8.2</body></html>';
    const mockStripeKey = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWxYz99112233'].join('_');
    sess.runtime.sourceMapContents = [
      { source: 'src/config/env.ts', code: `export const stripe = "${mockStripeKey}";`, mapUrl: 'https://app.target.local/app.js.map' }
    ];

    const storageSnap = sess.getStorageSnapshot();
    assert(storageSnap.runtime.documentHtml.length <= 16000, 'Compacts documentHtml in MV3 storage snapshot to <= 16KB');
    assert(storageSnap.runtime.sourceMapContents[0].code.length <= 12000, 'Compacts sourceMapContents in MV3 storage snapshot');

    const tplHtmlRes = TemplateEngine.evaluate(sess.getSnapshot(), []);
    assert(tplHtmlRes.matches.some(m => m.templateId === 'phpinfo-debug-page'), 'TemplateEngine evaluates rendered documentHtml snapshot');

    const leakMapRes = LeakDetector.detect(sess.getSnapshot());
    assert(leakMapRes.some(l => l.ruleId === 'LEAK_TOKEN_STRIPE_SECRET_KEY' && l.evidenceSource.includes('SourceMap')), 'LeakDetector scans unminified sourceMapContents');

    // OriginReconAggregator preserves sourceMapContents across same-origin navigation
    const nextSess = new TabSession(7, 'https://app.target.local/checkout');
    OriginReconAggregator.mergeSnapshotIntoSession(nextSess, sess.getSnapshot());
    assert((nextSess.runtime.sourceMapContents || []).length === 1, 'Preserves sourceMapContents across same-origin navigation');
  });

  // Track 2: Cross-Chunk Webpack / Vite Symbol Linking & AST
  suite('Suite 49b: Cross-Chunk Symbol Linker & React/Webpack AST', () => {
    const chunkA = `
      export function readQuery(name) {
        return new URLSearchParams(location.search).get(name);
      }
      export function safeClean(str) {
        return DOMPurify.sanitize(str);
      }
      export function mountUnsafe(targetEl, rawHtml) {
        targetEl.innerHTML = rawHtml;
      }
    `;
    const chunkB = `
      const userBio = (0, helpers.readQuery)("bio");
      (0, helpers.mountUnsafe)(document.getElementById("bio"), userBio);
      const safeBio = (0, helpers.safeClean)(userBio);
      document.getElementById("safe").innerHTML = safeBio;
    `;
    const reactSnippet = `
      const q = location.hash;
      render({ dangerouslySetInnerHTML: { __html: q } });
    `;

    const index = CrossChunkLinker.buildIndex([
      { source: 'chunk-utils.js', code: chunkA },
      { source: 'chunk-page.js', code: chunkB }
    ]);
    assert(index.exportedSanitizers.has('safeClean'), 'CrossChunkLinker indexes exported sanitizer safeClean');
    assert(index.exportedDangerSinks.has('mountUnsafe'), 'CrossChunkLinker indexes exported dangerous sink mountUnsafe');
    assert(index.exportedTaintedSources.has('readQuery'), 'CrossChunkLinker indexes exported taint source reader readQuery');

    const astB = JsAstEngine.analyze(chunkB, 'chunk-page.js', index);
    const crossSinkFlow = astB.taintFlows.find(f => f.sink === 'crossChunk:mountUnsafe');
    const crossSafeFlow = astB.taintFlows.find(f => f.sink === 'innerHTML');
    assert(!!crossSinkFlow && crossSinkFlow.sanitized === false, 'AST links (0, helpers.readQuery) into (0, helpers.mountUnsafe) across chunks');
    assert(!!crossSafeFlow && crossSafeFlow.sanitized === true, 'AST respects cross-chunk safeClean sanitizer on safeBio');

    const domReact = DomXssAnalyzer.analyzeScript(reactSnippet, 'Component.tsx');
    assert(domReact.flows.some(f => f.sink === 'dangerouslySetInnerHTML'), 'AST traces React dangerouslySetInnerHTML.__html taint flow');
  });

  // Track 3: Signal-First Bounty Triage Filter & Report Version Sync
  suite('Suite 49c: Signal-First Triage Filter & Report Version Sync', () => {
    const mixedFindings = [
      { id: 'MISSING_HSTS', category: 'HEADERS', severity: 'LOW', isControlMissing: true, affectedUrl: 'https://app.target.com/' },
      { id: 'REVERSE_TABNABBING_UNSAFE_LINKS', category: 'HEADERS', severity: 'LOW', affectedUrl: 'https://app.target.com/' },
      { id: 'OPEN_REDIRECT_VECTOR_OBSERVED', category: 'XSS', severity: 'MEDIUM', affectedUrl: 'https://app.target.com/auth' },
      { id: 'LEAK_TOKEN_STRIPE_LIVE', category: 'LEAKS', severity: 'CRITICAL', line: 42, column: 9, affectedUrl: 'https://app.target.com/main.js' }
    ];

    const sigRes = BountyTriageFilter.filter(mixedFindings, BOUNTY_TRIAGE_MODES.SIGNAL_FIRST);
    assert(sigRes.stats.tier1Count === 1 && sigRes.stats.tier2Count === 1 && sigRes.stats.tier3Count === 2, 'Accurately classifies Tier 1 leads, Tier 2 manual verify, and Tier 3 OOS noise');
    assert(sigRes.filtered.length === 2 && !sigRes.filtered.some(f => f.id === 'MISSING_HSTS'), 'SIGNAL_FIRST hides Tier 3 hardening noise while retaining Tier 1 and Tier 2');

    const leadsRes = BountyTriageFilter.filter(mixedFindings, BOUNTY_TRIAGE_MODES.LEADS_ONLY);
    assert(leadsRes.filtered.length === 1 && leadsRes.filtered[0].bountyTriage.tier === BOUNTY_TRIAGE_TIERS.TIER_1_SUBMITTABLE_LEAD, 'LEADS_ONLY isolates strictly Tier 1 submittable leads');

    const md = BountyReportBuilder.toMarkdown(mixedFindings[3], { targetUrl: 'https://app.target.com/' });
    const sarif = BountyReportBuilder.toSarif([mixedFindings[3]], { targetUrl: 'https://app.target.com/' });
    assert(md.includes('(v1.3.0)'), 'BountyReportBuilder Markdown reports synced v1.3.0 version');
    assert(sarif.runs[0].tool.driver.version === '1.3.0' && sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine === 42, 'BountyReportBuilder SARIF uses v1.3.0 and finding startLine 42');
  });

  // Track 4: ScopeManager, HarExporter 1.2 & Field-Level Multi-Role Schema Diff + Pipeline
  suite('Suite 49d: Scope Manager, HAR 1.2 Proxy Export & Auto Role Correlation', () => {
    const rawScope = '*.example.com\n-staging.example.com\n!/logout';
    const parsed = ScopeManager.parseRules(rawScope);
    assert(ScopeManager.evaluateUrl('https://api.example.com/v1/users', parsed).inScope === true, 'Wildcard *.example.com includes api.example.com');
    assert(ScopeManager.evaluateUrl('https://staging.example.com/v1/users', parsed).inScope === false, 'Explicit -staging.example.com exclusion overrides wildcard');
    assert(ScopeManager.evaluateUrl('https://api.example.com/logout', parsed).inScope === false, 'Path exclusion !/logout excludes sign-out endpoint');
    assert(ScopeManager.evaluateUrl('https://analytics.google.com/collect', parsed).inScope === false, 'Third-party domain is marked out-of-scope');

    const snapA = {
      id: 1,
      url: 'https://api.example.com/dashboard',
      primaryDomain: 'api.example.com',
      primaryApex: 'example.com',
      startTime: 1000,
      requests: [
        { url: 'https://api.example.com/v1/profile', method: 'GET', status: 200, requestHeaders: { Authorization: 'Bearer secret123', Accept: 'application/json' }, responseHeaders: { 'content-type': 'application/json' } },
        { url: 'https://staging.example.com/v1/debug', method: 'GET', status: 200 },
        { url: 'https://analytics.google.com/hit', method: 'POST', status: 204 }
      ],
      security: { isHttps: true, headers: { 'content-type': 'text/html' } },
      runtime: {
        apis: [
          { url: 'https://api.example.com/v1/profile', method: 'GET', status: 200, response: '{"id":1,"email":"admin@example.com","ssn":"999","role":"admin"}' }
        ],
        inlineScripts: ['export function getTaint() { return location.search; }']
      }
    };
    const snapB = {
      id: 2,
      url: 'https://api.example.com/dashboard',
      primaryDomain: 'api.example.com',
      primaryApex: 'example.com',
      startTime: 2000,
      runtime: {
        apis: [
          { url: 'https://api.example.com/v1/profile', method: 'GET', status: 200, response: '{"id":1,"email":"user@example.com"}' }
        ]
      }
    };

    const har = HarExporter.generate(snapA, { rawScopeRules: rawScope, redactAuthHeaders: true });
    assert(har.log.version === '1.2' && har.log.entries.length === 1, 'HarExporter produces valid HAR 1.2 including strictly in-scope entries');
    const authHeader = har.log.entries[0].request.headers.find(h => h.name === 'Authorization');
    assert(authHeader && authHeader.value === '[REDACTED_BY_UNDERWEB]', 'HarExporter redacts Authorization credentials cleanly');
    assert(har.log.entries[0].response.content.text.includes('"ssn"'), 'HarExporter attaches live captured API response body');

    const autoCorr = IdorDiffStudio.autoCorrelateSameOriginTabs(snapA, [snapA, snapB]);
    assert(autoCorr.peerCount === 1 && autoCorr.totalSharedEndpoints === 1, 'Automatically detects overlapping same-apex API sessions passively');
    const roleResult = autoCorr.comparisons[0].results[0];
    assert(roleResult.keysOnlyInA.includes('ssn') && roleResult.keysOnlyInA.includes('role'), 'Field-level diff flags keys present only in privileged tab (ssn, role)');

    const report = SecurityAnalyzer.analyze(snapA, [], { scopeRules: rawScope });
    assert(report.scopeAudit.inScopeCount === 2 && report.scopeAudit.outOfScopeCount === 2, 'SecurityAnalyzer attaches accurate scopeAudit counts');
    assert(!!report.bountyTriageStats && report.findings.every(f => !!f.bountyTriage), 'SecurityAnalyzer classifies every finding with bountyTriage');
    assert(!report.cliHandoff.urlsTxt.includes('staging.example.com'), 'CliHandoff respects excluded scope rules cleanly');
  });
}
