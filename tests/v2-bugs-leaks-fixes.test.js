// tests/v2-bugs-leaks-fixes.test.js
// Automated QA Suite 52:
// - RuntimeBugAnalyzer (JS crashes, unhandled rejections, dangling 3P scripts, console leaks, HTTP 4xx/5xx/CORS)
// - LeakDetector v2 (14+ modern cloud/AI/CI/webhook tokens, high-entropy unknown secrets, debug mode, RFC1918 IPs, line/col)
// - SensitiveSchemaProfiler v2 (Rails, Go, Prisma, GraphQL stacktrace, expanded PII/token JSON keys)
// - PlainEnglishTranslator v2, stack-aware RemediationBlueprint v2 (verifyFix + priorityOrder), SeniorChainReasoner v2 (Chains 6-8)
// - OriginReconAggregator bug telemetry preservation & BountyReportBuilder enriched Markdown output

import { RuntimeBugAnalyzer } from '../src/security/runtime-bug-analyzer.js';
import { LeakDetector } from '../src/security/leak-detector.js';
import { SensitiveSchemaProfiler } from '../src/security/sensitive-schema-profiler.js';
import { PlainEnglishTranslator } from '../src/security/plain-english-translator.js';
import { RemediationBlueprint } from '../src/security/remediation-blueprint.js';
import { SeniorChainReasoner } from '../src/security/senior-chain-reasoner.js';
import { BountyReportBuilder } from '../src/security/bounty-report-builder.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';
import { OriginReconAggregator } from '../src/background/origin-recon-aggregator.js';
import { TabSession } from '../src/background/session-manager.js';

export function runSuite52Tests(suite, assert) {
  suite('Suite 52a: RuntimeBugAnalyzer (JS Crashes, Rejections, Broken Scripts & HTTP 4xx/5xx)', () => {
    const snap = {
      url: 'https://app.example.org/checkout',
      requests: [
        { url: 'https://app.example.org/checkout', method: 'GET', status: 200, type: 'main_frame', responseHeaders: { 'content-type': 'text/html' } },
        { url: 'https://app.example.org/api/pay', method: 'POST', status: 500, type: 'xmlhttprequest', responseBody: 'Error: boom at /srv/app/pay.js:42:9' },
        { url: 'https://app.example.org/static/old.js', method: 'GET', status: 404, type: 'script' },
        { url: 'https://blocked.thirdparty.invalid/beacon', method: 'POST', status: 0, type: 'fetch' }
      ],
      runtime: {
        jsErrors: [{ name: 'TypeError', message: 'Cannot read properties of undefined', filename: 'https://app.example.org/main.js', lineno: 88, colno: 12, stack: 'at checkout (/var/app/main.js:88:12)' }],
        unhandledRejections: [{ name: 'TypeError', message: 'Failed to fetch api_key token payload', stack: '', pageUrl: 'https://app.example.org/checkout' }],
        resourceErrors: [{ tag: 'script', url: 'https://dead-cdn.example.net/widget.js', isThirdParty: true }],
        consoleErrors: [{ message: 'Auth failed for Bearer eyJhbGciOi.top.secret', pageUrl: 'https://app.example.org/checkout' }],
        apis: []
      }
    };

    const res = RuntimeBugAnalyzer.analyze(snap);
    assert(res.stats.http5xxCount === 1, 'Detects HTTP 5xx server crash');
    assert(res.stats.http404Count === 1, 'Detects HTTP 404 broken asset/route');
    assert(res.stats.corsFailureCount === 1, 'Detects HTTP status 0 blocked/CORS request');
    assert(res.stats.danglingThirdPartyScriptCount === 1, 'Detects dangling third-party script load failure');
    assert(res.stats.jsErrorCount === 1, 'Detects uncaught JS runtime exception');
    assert(res.stats.rejectionCount === 1, 'Detects unhandled Promise rejection');
    assert(res.stats.consoleSensitiveCount === 1, 'Detects sensitive token/debug mention in console.error');
    assert(res.findings.some(f => f.id === 'HTTP_SERVER_5XX_ERROR' && f.severity === 'HIGH'), 'Elevates HTTP 5xx with internal path leak to HIGH');
    assert(res.findings.some(f => f.id === 'RUNTIME_DANGLING_THIRD_PARTY_SCRIPT' && f.cwe === 'CWE-829'), 'Flags dangling 3P script under CWE-829');
    assert(res.findings.some(f => f.id === 'RUNTIME_CONSOLE_SECRET_OR_DEBUG_LEAK' && !f.evidence.includes('top.secret')), 'Redacts bearer token value inside console.error evidence');

    // OriginReconAggregator carries all 4 runtime bug arrays across same-origin navigation
    const nextSess = new TabSession(9, 'https://app.example.org/receipt');
    OriginReconAggregator.mergeSnapshotIntoSession(nextSess, snap);
    assert(nextSess.runtime.jsErrors.length === 1 && nextSess.runtime.resourceErrors.length === 1 && nextSess.runtime.unhandledRejections.length === 1 && nextSess.runtime.consoleErrors.length === 1, 'OriginReconAggregator preserves runtime bug telemetry across navigation');
  });

  suite('Suite 52b: LeakDetector v2 (Modern Tokens, Entropy Secrets, Debug Mode, RFC1918 & Line/Col)', () => {
    // Construct synthetic token fixtures dynamically to avoid triggering static secret scanners
    const hf = ['hf', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7'].join('_');
    const groq = ['gsk', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4'].join('_');
    const npmTok = ['npm', 'AbCdEf123456GhIjKl789012MnOpQr345678'].join('_');
    const gitlab = ['glpat', 'Ab12Cd34Ef56Gh78Ij90Kl'].join('-');
    const shopify = ['shpat', '0123456789abcdef0123456789abcdef'].join('_');
    const slackHook = ['https://hooks.slack.com/services', 'T01234567', 'B01234567', 'A1b2C3d4E5f6G7h8I9j0K1l2'].join('/');
    const genSecret = ['Qz9x', 'Lm4p', 'Vr8n', 'Wk2t', 'Hs7j', 'Yd3c', 'Bn6f'].join('');
    const fakeJwt = ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'AbCdEf1234567890GhIjKlMnOpQrStUvWxYz'].join('.');

    const code = [
      '// line 1',
      '// line 2',
      `const a = "${hf}";`,
      `const b = "${groq}";`,
      `const c = "${npmTok}";`,
      `const d = "${gitlab}";`,
      `const e = "${shopify}";`,
      `const hook = "${slackHook}";`,
      `const auth = "Bearer ${fakeJwt}";`,
      `const customConfig = { apiKey: "${genSecret}" };`,
      `const placeholder = { apiKey: "your_api_key_placeholder_123456" };`,
      `const uuidVal = { clientSecret: "550e8400-e29b-41d4-a716-446655440000" };`,
      `const env = "NODE_ENV=development";`,
      `const internal = "http://192.168.10.25:8080/internal";`
    ].join('\n');

    const leaks = LeakDetector.detect({
      url: 'https://prod.example.org/app',
      runtime: {
        fetchedScripts: [{ source: 'https://prod.example.org/app.js', code }],
        consoleErrors: [{ message: 'PrismaClientKnownRequestError: invalid relation', pageUrl: 'https://prod.example.org/app' }]
      }
    });

    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_HUGGINGFACE' && l.line === 3), 'Detects Hugging Face token with exact line 3');
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_GROQ' && l.line === 4), 'Detects Groq token with exact line 4');
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_NPM'), 'Detects npm automation token');
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_GITLAB_PAT'), 'Detects GitLab PAT');
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_SHOPIFY'), 'Detects Shopify Admin token');
    assert(leaks.some(l => l.ruleId === 'LEAK_WEBHOOK_SLACK'), 'Detects Slack incoming webhook URL');
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_HARDCODED_BEARER_JWT'), 'Detects hardcoded Bearer JWT');
    assert(!leaks.some(l => l.ruleId === 'LEAK_TOKEN_DISCORD_BOT'), 'Does not false-positive eyJ JWT as Discord Bot token');
    assert(leaks.some(l => l.ruleId === 'LEAK_HIGH_ENTROPY_SECRET' && l.line === 10), 'Detects generic high-entropy apiKey secret at line 10');
    assert(!leaks.some(l => l.ruleId === 'LEAK_HIGH_ENTROPY_SECRET' && l.line === 11), 'Suppresses placeholder apiKey false positive');
    assert(!leaks.some(l => l.ruleId === 'LEAK_HIGH_ENTROPY_SECRET' && l.line === 12), 'Suppresses UUID false positive');
    assert(leaks.some(l => l.ruleId === 'LEAK_DEBUG_MODE_ENABLED'), 'Detects production debug mode flag');
    assert(leaks.some(l => l.ruleId === 'LEAK_INTERNAL_RFC1918_URL'), 'Detects private RFC1918 IP URL in public bundle');
    assert(leaks.some(l => l.ruleId === 'LEAK_FRAMEWORK_DEBUG_PAGE'), 'Detects ORM/framework error inside browser console.error');
  });

  suite('Suite 52c: SensitiveSchemaProfiler v2, Translator v2, Blueprint v2, Chains 6-8 & Report Output', () => {
    const schemaRes = SensitiveSchemaProfiler.profile({
      runtime: {
        apis: [
          {
            url: 'https://api.example.org/me',
            response: JSON.stringify({ id: 1, refresh_token: 'rt_99999999', backup_codes: '123456', extensions: { exception: { stacktrace: ['Error: boom'] } } })
          },
          {
            url: 'https://api.example.org/go',
            response: 'panic: runtime error: invalid memory address\ngoroutine 1 [running]:'
          }
        ]
      }
    });
    assert(schemaRes.excessiveExposures.length === 1, 'Detects expanded API3 sensitive keys (refresh_token, backup_codes)');
    assert(schemaRes.stackTraces.some(s => s.engine === 'Go Runtime'), 'Detects Go panic/goroutine stack trace');
    assert(schemaRes.stackTraces.some(s => s.engine === 'GraphQL Resolver Stack'), 'Detects GraphQL extensions.exception.stacktrace');

    const peGql = PlainEnglishTranslator.translateFinding({ id: 'GRAPHQL_INTROSPECTION_QUERIED', cwe: 'CWE-200' });
    assert(peGql.whatIsOpen.toLowerCase().includes('graphql'), 'PlainEnglishTranslator returns specific GraphQL guidance');

    const pe5xx = PlainEnglishTranslator.translateFinding({ id: 'HTTP_SERVER_5XX_ERROR' });
    assert(pe5xx.hackerAngle.toLowerCase().includes('crash'), 'PlainEnglishTranslator returns specific HTTP 5xx guidance');

    const bpNextCsp = RemediationBlueprint.build(
      { id: 'MISSING_CSP', category: 'CSP', severity: 'HIGH', affectedUrl: 'https://app.example.org' },
      { detectedTechs: [{ name: 'Next.js' }] }
    );
    assert(bpNextCsp.stackHint === 'nextjs' && bpNextCsp.priorityOrder.startsWith('P1') && !!bpNextCsp.verifyFix, 'RemediationBlueprint adapts fix snippet to Next.js with P1 priority and verifyFix');

    const secReport = SecurityAnalyzer.analyze({
      url: 'https://app.example.org',
      primaryDomain: 'app.example.org',
      primaryApex: 'example.org',
      requests: [
        { url: 'https://app.example.org', method: 'GET', status: 200, type: 'main_frame', responseHeaders: { 'content-type': 'text/html' } },
        { url: 'https://cdn.jsdelivr.net/npm/chart.js@2.9.3/dist/Chart.min.js', method: 'GET', status: 200, type: 'script' },
        { url: 'https://app.example.org/api/checkout?callback=http://internal.test', method: 'POST', status: 500, type: 'xmlhttprequest', responseBody: 'at Checkout (/srv/app.js:12:4)' }
      ],
      runtime: {
        sourceMapUrls: ['https://app.example.org/main.js.map'],
        fetchedScripts: [{ source: 'https://app.example.org/main.js', code: 'const url = "http://10.0.1.5:8080/admin";' }],
        jsErrors: [{ name: 'ReferenceError', message: 'foo is not defined', filename: 'https://app.example.org/main.js', lineno: 10, colno: 5 }]
      }
    }, []);

    assert(secReport.runtimeBugs && secReport.runtimeBugs.stats.http5xxCount === 1, 'SecurityAnalyzer attaches Category 42 runtimeBugs report');
    const chainIds = (secReport.veteranChains || []).map(c => c.id);
    assert(chainIds.includes('CHAIN_ERROR_STACK_SOURCEMAP_RECON'), 'SeniorChainReasoner synthesizes Chain 6 (Crashes + Stack/SourceMap)');
    assert(chainIds.includes('CHAIN_OUTDATED_DEP_WEAK_CSP_GADGET'), 'SeniorChainReasoner synthesizes Chain 7 (Outdated Dep + Weak CSP)');
    assert(chainIds.includes('CHAIN_SSRF_AI_INTERNAL_TOPOLOGY'), 'SeniorChainReasoner synthesizes Chain 8 (SSRF/AI + Internal IP Leak)');

    const sampleFinding = secReport.findings.find(f => f.id === 'HTTP_SERVER_5XX_ERROR');
    const md = BountyReportBuilder.toMarkdown(sampleFinding, { targetUrl: 'https://app.example.org' });
    assert(md.includes('How an Attacker Could Abuse This') && md.includes('How to Fix It') && md.includes('Verification Check:'), 'BountyReportBuilder Markdown includes attacker angle, exact fix patch, and verify step');
  });
}
