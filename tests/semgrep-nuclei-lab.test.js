// tests/semgrep-nuclei-lab.test.js
// Automated QA Suite 48:
// - Semgrep-style JS AST Parser & Intraprocedural Taint Engine (multi-hop + per-path sanitizer + SARIF line/col)
// - Nuclei-style Declarative Passive Rule Engine & JSON/YAML Custom Template Parser
// - SecLists Passive Classification, Sink-to-Defense Matrix, Field Guide & CLI Handoff
// - OWASP Juice Shop / WebGoat Localhost Learning & Benchmark Mode + Localhost-Gated Active Check

import { JsAstEngine } from '../src/security/js-ast-engine.js';
import { DomXssAnalyzer } from '../src/security/dom-xss-analyzer.js';
import { DomNavigationAuditor } from '../src/security/dom-navigation-auditor.js';
import { JsAstAuditor } from '../src/security/js-ast-auditor.js';
import { SarifGenerator } from '../src/security/sarif-generator.js';
import { TemplateEngine } from '../src/security/template-engine.js';
import { ReconIntelligencePack } from '../src/security/recon-intelligence-pack.js';
import { LocalLabMode, LAB_APP_TYPES } from '../src/security/local-lab-mode.js';
import { ActiveVerificationInterface } from '../src/security/active-verifier.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';

export function runSemgrepNucleiLabTests(suite, assert) {
  // 1. Semgrep-style AST Multi-hop Taint Tracking & Per-Path Sanitizers
  suite('Suite 48a: Semgrep-Style JS AST Taint & Rule Engine', () => {
    const multiHopCode = [
      '// Safe comment header',
      'function handleProfile() {',
      '  const params = new URLSearchParams(window.location.search);',
      '  const rawName = params.get("name");',
      '  const cleanHtml = DOMPurify.sanitize(rawName);',
      '  document.getElementById("safeBox").innerHTML = cleanHtml;',
      '  const msg = `<b>${rawName}</b>`;',
      '  document.getElementById("rawBox").outerHTML = msg;',
      '}'
    ].join('\n');

    const astRes = JsAstEngine.analyze(multiHopCode, 'https://target.local/profile.js');
    assert(astRes.taintFlows.length === 2, 'AST traces both sanitized and unsanitized multi-hop flows separately');
    const safeFlow = astRes.taintFlows.find(f => f.sink === 'innerHTML');
    const unsafeFlow = astRes.taintFlows.find(f => f.sink === 'outerHTML');
    assert(!!safeFlow && safeFlow.sanitized === true && safeFlow.sinkLine === 6, 'Marks cleanHtml -> innerHTML sanitized at line 6');
    assert(!!unsafeFlow && unsafeFlow.sanitized === false && unsafeFlow.sinkLine === 8, 'Marks template-interpolated rawName -> outerHTML unsanitized at line 8');

    const domRes = DomXssAnalyzer.analyzeScript(multiHopCode, 'https://target.local/profile.js');
    const sarif = SarifGenerator.generate(domRes.findings, { targetUrl: 'https://target.local' });
    const outerSarif = sarif.runs[0].results.find(r => r.ruleId === 'DOM_XSS_OUTERHTML');
    assert(!!outerSarif && outerSarif.locations[0].physicalLocation.region.startLine === 8, 'SARIF exports exact AST sink startLine (8)');

    // Comment ignore vs real hardcoded secret literal check
    const commentVsReal = [
      '// const jwtSecret = "comment_only_not_a_real_secret_1234";',
      'const config = { role: "viewer" };',
      'const apiSecret = "live_client_secret_value_998877";'
    ].join('\n');
    const astAudit = JsAstAuditor.analyze({
      url: 'https://target.local',
      runtime: { inlineScripts: [commentVsReal] }
    });
    assert(astAudit.astRuleHits.some(h => h.ruleId === 'AST_HARDCODED_SENSITIVE_ASSIGN' && h.line === 3), 'AST detects real hardcoded secret at line 3 and ignores comments at line 1');

    // Guarded vs unguarded multi-hop redirect
    const redirectCode = [
      'function doNav() {',
      '  const q = new URLSearchParams(location.search);',
      '  const guarded = q.get("next");',
      '  if (!guarded.startsWith("/")) return;',
      '  location.href = guarded;',
      '}',
      'function doUnsafe() {',
      '  const p = new URLSearchParams(location.search);',
      '  const nextUrl = p.get("dest");',
      '  location.href = nextUrl;',
      '}'
    ].join('\n');
    const navAudit = DomNavigationAuditor.audit({
      url: 'https://target.local',
      runtime: { inlineScripts: [redirectCode] }
    });
    assert(navAudit.redirectVectors.length === 1 && navAudit.redirectVectors[0].line === 10, 'Suppresses early-return guarded redirect and flags unguarded multi-hop redirect at line 10');
  });

  // 2. Nuclei-Style Declarative Passive Rule Engine & JSON/YAML Import
  suite('Suite 48b: Nuclei-Style Declarative Rule Engine', () => {
    const customInput = [
      'id: custom-internal-flag',
      'info:',
      '  name: Custom Debug Flag Exposed',
      '  severity: HIGH',
      '  category: ENDPOINT',
      '  cwe: CWE-489',
      'matchers:',
      '  - type: word',
      '    part: body',
      '    words:',
      '      - "UNDERWEB_DEBUG_ENABLED"'
    ].join('\n');

    const parsedYaml = TemplateEngine.parseCustomTemplates(customInput);
    assert(parsedYaml.errors.length === 0 && parsedYaml.templates.length === 1, 'Parses simplified Nuclei YAML template');

    const parsedJson = TemplateEngine.parseCustomTemplates(JSON.stringify([{
      id: 'active-blocked-rule',
      mode: 'active',
      info: { name: 'Should Not Run Passively', severity: 'HIGH' },
      matchers: [{ type: 'status', status: [200] }]
    }]));
    assert(parsedJson.templates.length === 1 && parsedJson.templates[0].mode === 'active', 'Parses JSON custom template preserving mode flag');

    const telemetrySession = {
      url: 'https://api.example.com/actuator/env',
      security: {
        isHttps: true,
        headers: {
          'access-control-allow-origin': 'null',
          'access-control-allow-credentials': 'true',
          'x-powered-by': 'Express'
        }
      },
      requests: [
        {
          url: 'https://api.example.com/actuator/env',
          statusCode: 200,
          responseHeaders: { 'cache-control': 'public, max-age=300' },
          responseBody: '{"propertySources": [], "debugMarker": "UNDERWEB_DEBUG_ENABLED"}'
        }
      ],
      runtime: { hydrationStates: [] }
    };

    const evalRes = TemplateEngine.evaluate(
      telemetrySession,
      [{ name: '__Host-sess', secure: false, httpOnly: true, sameSite: 'lax', path: '/' }],
      [...parsedYaml.templates, ...parsedJson.templates]
    );
    const hitIds = evalRes.matches.map(m => m.templateId);
    assert(hitIds.includes('cors-null-origin-credentials'), 'Built-in template catches CORS null + credentials');
    assert(hitIds.includes('spring-actuator-exposure'), 'Built-in template catches Spring Boot Actuator exposure');
    assert(hitIds.includes('host-cookie-prefix-violation'), 'Built-in template catches __Host- cookie missing Secure');
    assert(hitIds.includes('authenticated-public-cache'), 'Built-in template catches public caching on /actuator/ API');
    assert(hitIds.includes('custom-internal-flag'), 'Custom YAML template executes against passive telemetry');
    assert(!hitIds.includes('active-blocked-rule') && evalRes.stats.skippedActiveCount === 1, 'BoundaryEnforcer blocks active template during passive evaluation');
  });

  // 3. SecLists Passive Intel, Sink-to-Defense Matrix, Field Guide & CLI Handoff
  suite('Suite 48c: Recon Intelligence Pack (SecLists, Field Guide, Sink Matrix & CLI)', () => {
    const snapshot = {
      url: 'https://app.target.local/dashboard?next=https://evil.example',
      primaryDomain: 'app.target.local',
      primaryApex: 'target.local',
      requests: [
        { url: 'https://app.target.local/.git/config' },
        { url: 'https://app.target.local/api/users/42?redirect=/home' }
      ],
      runtime: {
        apis: [{ url: 'https://app.target.local/graphql', method: 'POST' }],
        bundleArtifacts: [{ routes: ['/admin/users', '/swagger/v1/openapi.json'] }]
      }
    };
    const secIntel = ReconIntelligencePack.classifySecListArtifacts(snapshot, ['super-secret-panel']);
    const buckets = secIntel.hits.map(h => h.bucket);
    assert(buckets.includes('ENV_VCS_SECRETS'), 'Passively classifies .git/config into ENV_VCS_SECRETS');
    assert(buckets.includes('ADMIN_CONSOLE'), 'Passively classifies /admin/users from bundle routes');
    assert(buckets.includes('SENSITIVE_PARAMETER'), 'Passively classifies redirect/next query params');

    const guide = ReconIntelligencePack.lookupFieldGuide({
      id: 'MISSING_CSP',
      category: 'CSP',
      cwe: 'CWE-693',
      affectedUrl: 'https://app.target.local/'
    });
    assert(guide.authorizedVerification.includes('curl -sI') && guide.topic.includes('CSP'), 'FieldGuide generates read-only curl verification & educational mechanism');

    const mockReport = {
      mainUrl: 'https://app.target.local/',
      domXss: { flows: [{ sink: 'innerHTML' }] },
      domNavigation: { redirectVectors: [{ parameter: 'next' }] },
      routes: [{ path: '/admin/users' }],
      endpoints: [{ url: 'https://app.target.local/api/users/42' }],
      findings: []
    };
    const matrix = ReconIntelligencePack.buildSinkDefenseMatrix(mockReport);
    assert(matrix.length >= 2 && matrix.some(m => m.sinkCategory.includes('DOM XSS')), 'SinkDefenseMatrix maps DOM XSS and Open Redirect sinks cleanly');

    const cli = ReconIntelligencePack.generateCliHandoff(snapshot, mockReport);
    assert(cli.urlsTxt.includes('app.target.local') && cli.nucleiCmd.includes('nuclei -l underweb-urls.txt') && cli.semgrepCmd.includes('semgrep scan'), 'Generates ready-to-run CLI handoff artifacts');
  });

  // 4. OWASP Juice Shop / WebGoat Localhost Learning & Benchmark Mode + End-to-End Analyzer Integration
  suite('Suite 48d: Localhost Lab Mode (Juice Shop / WebGoat) & Pipeline Integration', () => {
    const juiceSession = {
      url: 'http://localhost:3000/#/score-board',
      title: 'OWASP Juice Shop',
      primaryDomain: 'localhost',
      primaryApex: 'localhost',
      requests: [
        { url: 'http://localhost:3000/', type: 'main_frame', responseHeaders: { 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' } },
        { url: 'http://localhost:3000/rest/user/whoami', type: 'xmlhttprequest', responseBody: '{"user":{"email":"admin@juice-sh.op"}}' }
      ],
      security: { isHttps: false, headers: { 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' } },
      runtime: {
        apis: [{ url: 'http://localhost:3000/rest/user/whoami', method: 'GET' }],
        inlineScripts: ['const q = location.search; document.getElementById("x").innerHTML = q; const rt = "/#/score-board";'],
        storage: { localStorageKeys: ['token'] },
        tokens: []
      }
    };

    const fullReport = SecurityAnalyzer.analyze(juiceSession, []);
    assert(fullReport.localLabBenchmark.isLocalhost === true, 'Recognizes localhost loopback session as Lab target');
    assert(fullReport.localLabBenchmark.appType === LAB_APP_TYPES.JUICE_SHOP, 'Auto-detects OWASP Juice Shop profile');
    assert(fullReport.localLabBenchmark.detectionRatePercent >= 60, `Achieves high detection rate on local Juice Shop surface (${fullReport.localLabBenchmark.detectionRatePercent}%)`);
    assert(Array.isArray(fullReport.sinkDefenseMatrix) && fullReport.sinkDefenseMatrix.length >= 1, 'Pipeline attaches sinkDefenseMatrix');
    assert(!!fullReport.cliHandoff && typeof fullReport.cliHandoff.nucleiCmd === 'string', 'Pipeline attaches cliHandoff');
    assert(fullReport.findings.every(f => f.fieldGuide && typeof f.fieldGuide.authorizedVerification === 'string'), 'Every standardized finding carries a SecurityFieldGuide entry');

    const externalCheck = LocalLabMode.isLocalhostTarget('https://production-target.com');
    assert(externalCheck === false, 'Does not classify external public origins as localhost lab');
  });
}

export async function runSemgrepNucleiLabAsyncTests(suite, assert) {
  // Async localhost gate test using mock fetch
  const results = [];
  const tpl = {
    id: 'local-challenge-check',
    path: '/api/Challenges',
    matchers: [{ type: 'word', part: 'body', words: ['Score Board'] }]
  };

  const disabledVerifier = new ActiveVerificationInterface({ enabled: false });
  const blockedDisabled = await TemplateEngine.runAuthorizedLocalCheck(tpl, 'http://localhost:3000', disabledVerifier);
  results.push({ ok: blockedDisabled.executed === false, msg: 'Rejects active local template check when disabled by default' });

  const remoteVerifier = new ActiveVerificationInterface({ enabled: true, authorizationToken: 'lab-tok' });
  const blockedRemote = await TemplateEngine.runAuthorizedLocalCheck(tpl, 'https://example.com', remoteVerifier);
  results.push({ ok: blockedRemote.executed === false, msg: 'Blocks active template check against external third-party origin even when enabled' });

  const localPass = await TemplateEngine.runAuthorizedLocalCheck(
    tpl,
    'http://127.0.0.1:3000',
    remoteVerifier,
    async () => ({ status: 200, text: async () => '{"data":[{"name":"Score Board"}]}' })
  );
  results.push({ ok: localPass.executed === true && localPass.matched === true, msg: 'Executes authorized loopback template check and matches response cleanly' });

  suite('Suite 48e: Localhost-Gated Active Check Boundary', () => {
    results.forEach(r => assert(r.ok, r.msg));
  });
}
