// tests/defensive-pro-suite53.test.js
// Automated QA Suite 53:
// - JsAstAuditor: surfacing previously-silent AST taint rules + 5 new static JS/sourceMap checks
// - SarifGenerator: security-severity, help.markdown, codeFlows, partialFingerprints, fixes & buildCiSummary
// - HardeningPackGenerator: Django, Apache, and GitHub Actions CI Gate templates
// - SessionDiffEngine v2: headerRegressions, bugDelta, leakDelta, graphqlDrift, sriRegressions & gateStatus

import { JsAstAuditor } from '../src/security/js-ast-auditor.js';
import { SarifGenerator } from '../src/security/sarif-generator.js';
import { HardeningPackGenerator } from '../src/security/hardening-pack-generator.js';
import { SessionDiffEngine } from '../src/security/session-diff-engine.js';
import { PlainEnglishTranslator } from '../src/security/plain-english-translator.js';
import { RemediationBlueprint } from '../src/security/remediation-blueprint.js';

export function runSuite53Tests(suite, assert) {
  suite('Suite 53a: JsAstAuditor Surfaced Taint Rules & Static Bug Checks', () => {
    const code = [
      'const q = new URLSearchParams(location.search).get("q");',
      'document.getElementById("out").innerHTML = q;',
      'eval(q);',
      'location.href = q;',
      'window.addEventListener("message", (evt) => { console.log(evt.data); });',
      'localStorage.setItem("auth_token", "abc");',
      'const csrfToken = Math.random().toString(36);',
      'const badRe = /^([a-zA-Z]+)+$/;'
    ].join('\n');

    const mapCode = '// TODO: fix auth bypass check before prod\nexport const ok = true;\n';

    const res = JsAstAuditor.analyze({
      url: 'https://app.example.org/test',
      runtime: {
        fetchedScripts: [{ source: 'https://app.example.org/app.js', code }],
        sourceMapContents: [{ source: 'src/auth.ts', code: mapCode }]
      }
    });

    const ids = res.findings.map(f => f.id);
    assert(ids.includes('AST_DOM_XSS_UNSANITIZED'), 'Surfaces AST_DOM_XSS_UNSANITIZED as first-class finding');
    assert(ids.includes('AST_DYNAMIC_EVAL_TAINTED'), 'Surfaces AST_DYNAMIC_EVAL_TAINTED as first-class finding');
    assert(ids.includes('AST_OPEN_REDIRECT_TAINTED'), 'Surfaces AST_OPEN_REDIRECT_TAINTED as first-class finding');
    assert(ids.includes('JS_AST_POSTMESSAGE_MISSING_ORIGIN_CHECK'), 'Detects static postMessage handler missing event.origin check');
    assert(ids.includes('JS_AST_INSECURE_STORAGE_TOKEN'), 'Detects auth/token writes to localStorage');
    assert(ids.includes('JS_AST_INSECURE_RANDOMNESS'), 'Detects Math.random() used for security token/csrf variable');
    assert(ids.includes('JS_AST_REDOS_RISK_REGEX'), 'Detects nested-quantifier ReDoS literal regex');
    assert(ids.includes('JS_AST_SOURCEMAP_INTERNAL_COMMENTS'), 'Detects security TODO/FIXME comments in unminified source maps');
    assert(res.stats.staticBugHitsCount >= 5, 'Reports accurate staticBugHitsCount');

    const domFinding = res.findings.find(f => f.id === 'AST_DOM_XSS_UNSANITIZED');
    assert(domFinding && !!domFinding.taintTrace && domFinding.line >= 1, 'Attaches taintTrace and line coordinate to AST finding');

    assert(PlainEnglishTranslator.translateFinding({ id: 'JS_AST_INSECURE_RANDOMNESS' }).simpleFix.includes('crypto.'), 'PlainEnglishTranslator provides specific Math.random fix');
    assert(RemediationBlueprint.build({ id: 'JS_AST_REDOS_RISK_REGEX', severity: 'MEDIUM' }).exactFix.includes('RE2'), 'RemediationBlueprint provides specific ReDoS fix');
  });

  suite('Suite 53b: CI-Grade SARIF 2.1.0 & Quality Gate Summary', () => {
    const sampleFindings = [
      {
        id: 'AST_DOM_XSS_UNSANITIZED',
        title: 'AST DOM XSS',
        category: 'XSS',
        severity: 'HIGH',
        confidence: 'HIGH',
        cwe: 'CWE-79',
        cvss: 7.4,
        affectedUrl: 'https://app.example.org/app.js',
        parameter: 'innerHTML',
        line: 12,
        column: 4,
        taintTrace: 'location.search -> q -> innerHTML',
        evidence: 'location.search -> innerHTML',
        explanation: 'Untrusted URL input reaches innerHTML.',
        remediation: 'Use textContent or DOMPurify.',
        plainEnglish: { whatIsOpen: 'URL text goes straight into HTML.', hackerAngle: 'Links could run script.' },
        blueprint: { howHackersAbuse: 'Crafted links execute JS.', fixLanguage: 'javascript', exactFix: 'el.textContent = q;', verifyFix: 'Re-scan page.' }
      },
      {
        id: 'JS_AST_SOURCEMAP_INTERNAL_COMMENTS',
        title: 'Source Map Comment',
        category: 'LEAKS',
        severity: 'LOW',
        confidence: 'HIGH',
        cwe: 'CWE-540',
        cvss: 3.1,
        affectedUrl: 'sourcemap:src/auth.ts',
        line: 1
      }
    ];

    const sarif = SarifGenerator.generate(sampleFindings, { targetUrl: 'https://app.example.org' });
    const rule = sarif.runs[0].tool.driver.rules[0];
    const result = sarif.runs[0].results[0];

    assert(rule.properties['security-severity'] === '7.4', 'SARIF rule emits numeric security-severity string');
    assert(rule.properties.tags.includes('external/cwe/cwe-79'), 'SARIF rule includes GitHub CWE tag');
    assert(rule.help.markdown.includes('How an Attacker Could Abuse This:') && rule.help.markdown.includes('el.textContent = q;'), 'SARIF rule embeds Markdown attacker/fix help guide');
    assert(result.partialFingerprints && /^[0-9a-f]{8}$/.test(result.partialFingerprints.primaryLocationLineHash), 'SARIF result emits stable partialFingerprints hash');
    assert(Array.isArray(result.codeFlows) && result.codeFlows[0].threadFlows[0].locations.length === 3, 'SARIF result converts taintTrace into 3-hop codeFlows');
    assert(Array.isArray(result.fixes) && result.fixes.length === 1, 'SARIF result includes remediation fixes entry');

    const failHigh = SarifGenerator.buildCiSummary(sampleFindings, { failOn: 'HIGH' });
    assert(failHigh.passed === false && failHigh.exitCode === 1 && failHigh.blockingFindings.length === 1, 'CI gate fails on HIGH finding when failOn=HIGH');

    const passCrit = SarifGenerator.buildCiSummary(sampleFindings, { failOn: 'CRITICAL' });
    assert(passCrit.passed === true && passCrit.exitCode === 0, 'CI gate passes when no CRITICAL finding exists');
  });

  suite('Suite 53c: HardeningPackGenerator (Django, Apache, GitHub Actions CI Gate)', () => {
    const mockReport = { baseline: { cspActive: false, hstsActive: false } };

    const djangoPack = HardeningPackGenerator.generate(mockReport, [{ name: 'Django' }], 'auto');
    assert(djangoPack.platform === 'Django' && djangoPack.content.includes('SESSION_COOKIE_HTTPONLY = True') && djangoPack.content.includes('DEBUG = False'), 'Auto-detects Django and generates hardened settings.py');

    const apachePack = HardeningPackGenerator.generate(mockReport, [{ name: 'Apache' }], 'auto');
    assert(apachePack.platform === 'Apache' && apachePack.content.includes('Header always set Strict-Transport-Security'), 'Auto-detects Apache and generates .htaccess header rules');

    const ciPack = HardeningPackGenerator.generate(mockReport, [], 'github-actions-ci');
    assert(ciPack.filename === 'underweb-security-gate.yml' && ciPack.content.includes('upload-sarif@v3') && ciPack.content.includes('buildCiSummary'), 'Generates ready-to-use GitHub Actions SARIF CI gate workflow');
  });

  suite('Suite 53d: SessionDiffEngine v2 (Headers, Bugs, GraphQL, SRI & CI Gate Verdict)', () => {
    const baseline = {
      url: 'https://app.example.org',
      primaryDomain: 'app.example.org',
      primaryApex: 'example.org',
      stats: { totalRequests: 4 },
      requests: [
        {
          url: 'https://app.example.org',
          type: 'main_frame',
          status: 200,
          responseHeaders: {
            'strict-transport-security': 'max-age=31536000',
            'x-content-type-options': 'nosniff',
            'x-frame-options': 'DENY',
            'referrer-policy': 'strict-origin-when-cross-origin',
            'content-security-policy': "default-src 'self'; script-src 'self';"
          }
        },
        {
          url: 'https://app.example.org/graphql',
          method: 'POST',
          status: 200,
          postData: JSON.stringify({ operationName: 'GetUser', query: 'query GetUser { user { id } }' })
        }
      ],
      runtime: {
        jsErrors: [],
        resourceErrors: [],
        scripts: [{ src: 'https://cdn.example.net/lib.js', integrity: 'sha384-abc123' }]
      }
    };

    const current = {
      url: 'https://app.example.org',
      primaryDomain: 'app.example.org',
      primaryApex: 'example.org',
      stats: { totalRequests: 5 },
      requests: [
        {
          url: 'https://app.example.org',
          type: 'main_frame',
          status: 200,
          responseHeaders: {
            'x-content-type-options': 'nosniff'
          }
        },
        {
          url: 'https://app.example.org/api/checkout',
          method: 'POST',
          status: 500,
          responseBody: 'Internal error'
        },
        {
          url: 'https://app.example.org/graphql',
          method: 'POST',
          status: 200,
          postData: JSON.stringify({ operationName: 'GetUser', query: 'query GetUser { user { id email } }' })
        }
      ],
      runtime: {
        jsErrors: [{ name: 'TypeError', message: 'Boom', filename: 'app.js', lineno: 10, colno: 2 }],
        resourceErrors: [{ tag: 'script', url: 'https://dead.example.net/a.js', isThirdParty: true }],
        scripts: [{ src: 'https://cdn.example.net/lib.js', integrity: '' }]
      }
    };

    const diff = SessionDiffEngine.compare(current, baseline);
    assert(diff.gateStatus === 'FAIL_REGRESSION', 'Sets gateStatus to FAIL_REGRESSION on dropped headers, 5xx, and dangling script');
    assert(diff.headerRegressions.includes('Content-Security-Policy') && diff.headerRegressions.includes('Strict-Transport-Security'), 'Detects dropped CSP and HSTS security headers');
    assert(diff.bugDelta.http5xxDelta === 1 && diff.bugDelta.jsErrorsDelta === 1 && diff.bugDelta.danglingScriptsDelta === 1, 'Tracks HTTP 5xx, JS crash, and dangling script regression deltas');
    assert(diff.graphqlDrift && diff.graphqlDrift.hasDrift === true, 'Detects GraphQL field drift between baseline and current scans');
  });
}
