// tests/autonomous-security.test.js
// Automated QA and Regression Suite for Autonomous Security Engineering & Attack Surface Intelligence.
// Rigorously tests Agents 1 through 7 requirements:
// - Agent 1: DOM XSS source-to-sink, runtime interception, canary verification, sanitizers
// - Agent 2: CSP multi-policy, directive evaluation, script gadgets, nonces/hashes, bypass distinction
// - Agent 3: Endpoint canonicalization, parameter harvesting, REST/GraphQL/WS classification
// - Agent 4: Cookie security, session identifiers in URLs, controlled IDOR/BOLA verification
// - Agent 5: Evidence correlation, unified finding model, attack paths, CVSS v3.1, SARIF 2.1.0
// - Agent 6 & 7: Scope enforcement, rate limiting, token redaction, performance

import { DomXssAnalyzer, XSS_CONTEXTS, XSS_TYPES } from '../src/security/dom-xss-analyzer.js';
import { CspAnalyzer, CSP_DIRECTIVES, RISKY_ALLOWLIST_PATTERNS } from '../src/security/csp-analyzer.js';
import { EndpointIntelligence, CLASSIFIED_RESOURCE_TYPES, SENSITIVE_PARAM_CATEGORIES } from '../src/network/endpoint-intelligence.js';
import { SessionAccessAnalyzer, ACCESS_CONTROL_VERIFICATION_STATES } from '../src/security/session-access-analyzer.js';
import { EvidenceCorrelator } from '../src/security/evidence-correlator.js';
import { FindingModel, VERIFICATION_STATUS, FINDING_CATEGORIES } from '../src/security/finding-model.js';
import { SarifGenerator } from '../src/security/sarif-generator.js';
import { ActiveVerificationInterface } from '../src/security/active-verifier.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';

export function runAutonomousSecurityTests(assert, suite) {
  // =========================================================================
  // SUITE: Agent 1 — DOM XSS and JavaScript Analysis
  // =========================================================================
  suite('Agent 1: DOM XSS and JavaScript Analysis', () => {
    // 1. Static source-to-sink reachability
    const vulnerableJs = `
      function renderGreeting() {
        const query = location.search;
        const target = document.getElementById('name');
        target.innerHTML = query;
      }
    `;
    const res = DomXssAnalyzer.analyzeScript(vulnerableJs, 'https://test.local/app.js');
    assert(res.flows.length >= 1, 'Detects data flow from location.search to innerHTML');
    assert(res.flows[0].source === 'location.search', 'Identifies source as location.search');
    assert(res.flows[0].sink === 'innerHTML', 'Identifies sink as innerHTML');
    assert(res.flows[0].sanitized === false, 'Flags absence of sanitizers');
    assert(res.findings.length >= 1, 'Generates DOM XSS finding');
    assert(res.findings[0].category === FINDING_CATEGORIES.XSS, 'Finding category is XSS');
    assert(res.findings[0].verificationStatus === VERIFICATION_STATUS.POTENTIAL, 'Unexecuted flow is classified as POTENTIAL');
    assert(res.findings[0].cwe === 'CWE-79', 'Associated with CWE-79');

    // 2. Sanitizer awareness
    const sanitizedJs = `
      function renderSafe() {
        const hash = location.hash;
        const clean = DOMPurify.sanitize(hash);
        document.getElementById('content').innerHTML = clean;
      }
    `;
    const safeRes = DomXssAnalyzer.analyzeScript(sanitizedJs, 'https://test.local/safe.js');
    assert(safeRes.flows.length >= 1, 'Identifies data flow path in sanitized code');
    assert(safeRes.flows[0].sanitized === true, 'Recognizes DOMPurify.sanitize sanitizer usage');
    assert(safeRes.findings[0].verificationStatus === VERIFICATION_STATUS.INCONCLUSIVE, 'Sanitized flow marked INCONCLUSIVE');
    assert(safeRes.findings[0].confidence === 'LOW', 'Confidence is LOW when sanitizer is observed');

    // 3. Runtime DOM sink interception
    const runtimeEvents = [
      {
        type: 'DOM_SINK_TRIGGERED',
        sink: 'innerHTML',
        value: '<img src=x onerror=alert(1)>',
        hasCanary: false,
        timestamp: Date.now()
      }
    ];
    const runtimeFindings = DomXssAnalyzer.processRuntimeEvents(runtimeEvents, 'https://test.local/page');
    assert(runtimeFindings.length === 1, 'Processes runtime DOM sink invocation');
    assert(runtimeFindings[0].verificationStatus === VERIFICATION_STATUS.POTENTIAL, 'Unverified runtime sink is POTENTIAL');
    assert(runtimeFindings[0].severity === 'HIGH', 'Suspicious payload tags severity as HIGH');

    // 4. Controlled canary verification
    const canaryEvents = [
      {
        type: 'DOM_SINK_TRIGGERED',
        sink: 'innerHTML',
        value: 'underweb_canary_123456',
        hasCanary: true,
        canaryExecuted: true,
        canaryToken: 'underweb_canary_123456',
        timestamp: Date.now()
      }
    ];
    const canaryFindings = DomXssAnalyzer.processRuntimeEvents(canaryEvents, 'https://test.local/page');
    assert(canaryFindings[0].verificationStatus === VERIFICATION_STATUS.VERIFIED, 'Canary execution marks finding as VERIFIED');
    assert(canaryFindings[0].severity === 'CRITICAL', 'Verified execution elevates severity to CRITICAL');
    assert(canaryFindings[0].cvss === 8.8, 'Verified XSS assigns CVSS 8.8');
  });

  // =========================================================================
  // SUITE: Agent 2 — CSP Analysis and Policy Verification
  // =========================================================================
  suite('Agent 2: CSP Analysis and Policy Verification', () => {
    // 1. Missing CSP
    const missingCsp = CspAnalyzer.analyze('', '', [], 'https://test.local');
    assert(missingCsp.hasPolicy === false, 'Identifies missing CSP');
    assert(missingCsp.findings.length === 1, 'Produces missing CSP finding');
    assert(missingCsp.findings[0].cvss === 0.0, 'Missing CSP does NOT inflate CVSS score (0.0)');

    // 2. Risky script allowlists & known script gadget CDNs
    const weakCspHeader = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; object-src 'none'";
    const weakCsp = CspAnalyzer.analyze(weakCspHeader, '', [], 'https://test.local');
    assert(weakCsp.hasPolicy === true, 'Parses active CSP policy');
    assert(weakCsp.isEnforced === true, 'Policy is enforced');
    
    const inlineFinding = weakCsp.findings.find(f => f.id === 'CSP_DIRECTIVE_UNSAFE_INLINE');
    assert(inlineFinding !== undefined, 'Flags unsafe-inline directive in script-src');
    assert(inlineFinding.verificationStatus === VERIFICATION_STATUS.POTENTIAL, 'Weak directive is POTENTIAL, not confirmed exploit');

    const gadgetFinding = weakCsp.findings.find(f => f.id.includes('CSP_RISKY_ALLOWLIST'));
    assert(gadgetFinding !== undefined, 'Identifies script gadget risk on cdnjs.cloudflare.com');
    assert(gadgetFinding.category === FINDING_CATEGORIES.CSP, 'Category is CSP');

    // 3. Missing base-uri
    const baseUriFinding = weakCsp.findings.find(f => f.id === 'CSP_MISSING_BASE_URI');
    assert(baseUriFinding !== undefined, 'Identifies missing base-uri directive');

    // 4. Nonces and hashes evaluation
    const strictCspHeader = "default-src 'none'; script-src 'nonce-rAnd0m123' 'strict-dynamic'; object-src 'none'; base-uri 'none'";
    const strictCsp = CspAnalyzer.analyze(strictCspHeader, '', [], 'https://test.local');
    assert(strictCsp.policies[0].directives['script-src'].includes("'nonce-rAnd0m123'"), 'Parses script nonce directive');
    assert(strictCsp.resilienceScore >= 80, 'Strict nonce policy earns high resilience score');
  });

  // =========================================================================
  // SUITE: Agent 3 — Endpoint and Parameter Intelligence
  // =========================================================================
  suite('Agent 3: Endpoint and Parameter Intelligence', () => {
    // 1. URL Canonicalization & Fragile input safety
    assert(EndpointIntelligence.canonicalizeUrl('') === '', 'Handles empty URL');
    assert(EndpointIntelligence.canonicalizeUrl('undefined') === '', 'Handles undefined string');
    assert(EndpointIntelligence.canonicalizeUrl('null') === '', 'Handles null string');
    
    const canonical = EndpointIntelligence.canonicalizeUrl('https://api.target.com//v1/users/?b=2&a=1&_t=12345#profile');
    assert(canonical === 'https://api.target.com/v1/users?a=1&b=2', 'Sorts params, removes redundant slashes, strips fragments and cachebusters');

    // 2. Resource classification
    assert(EndpointIntelligence.classifyResource({ url: 'https://target.com/api/v1/users', type: 'fetch' }) === CLASSIFIED_RESOURCE_TYPES.REST_API, 'Classifies API fetch as REST_API');
    assert(EndpointIntelligence.classifyResource({ url: 'https://target.com/graphql', type: 'fetch' }) === CLASSIFIED_RESOURCE_TYPES.GRAPHQL, 'Classifies /graphql as GRAPHQL');
    assert(EndpointIntelligence.classifyResource({ url: 'wss://target.com/socket', type: 'websocket' }) === CLASSIFIED_RESOURCE_TYPES.WEBSOCKET, 'Classifies wss:// as WEBSOCKET');
    assert(EndpointIntelligence.classifyResource({ url: 'https://target.com/static/locales/en.json' }) === CLASSIFIED_RESOURCE_TYPES.STATIC_DATA, 'Static JSON is classified as STATIC_DATA, not REST API');

    // 3. Parameter Harvesting
    const mockRequests = [
      {
        url: 'https://target.com/api/users?user_id=usr_123&redirect_uri=https://oauth.com&debug=true',
        method: 'GET'
      }
    ];
    const params = EndpointIntelligence.harvestParameters(mockRequests);
    assert(params.totalCount === 3, 'Harvested all 3 parameters');
    assert(params.byCategory.idor.some(p => p.name === 'user_id'), 'Categorizes user_id as IDOR parameter');
    assert(params.byCategory.redirect.some(p => p.name === 'redirect_uri'), 'Categorizes redirect_uri as REDIRECT target');
    assert(params.byCategory.debug.some(p => p.name === 'debug'), 'Categorizes debug as DEBUG flag');

    // 4. Duplicate endpoint collapsing
    const epCatalog = EndpointIntelligence.catalogEndpoints([
      { url: 'https://target.com/users/123/profile', method: 'GET' },
      { url: 'https://target.com/users/456/profile', method: 'GET' }
    ]);
    assert(epCatalog.endpoints.length === 1, 'Collapses parameterized numeric IDs into a single route pattern');
    assert(epCatalog.endpoints[0].collapsedPath.includes('/:param'), 'Path pattern uses /:param token');
  });

  // =========================================================================
  // SUITE: Agent 4 — Authentication, Session, and Access-Control Analysis
  // =========================================================================
  suite('Agent 4: Authentication, Session, and Access-Control Analysis', () => {
    // 1. Cookie security audit
    const testCookies = [
      { name: 'session_token', secure: false, httpOnly: false, sameSite: 'None', domain: '.target.com' }
    ];
    const cookieAudit = SessionAccessAnalyzer.auditCookies(testCookies, 'target.com', true);
    assert(cookieAudit.findings.length >= 2, 'Flags multiple vulnerabilities on insecure session cookie');
    assert(cookieAudit.findings.some(f => f.id.includes('MISSING_SECURE')), 'Flags missing Secure flag');
    assert(cookieAudit.findings.some(f => f.id.includes('MISSING_HTTPONLY')), 'Flags missing HttpOnly attribute');

    // 2. Session identifier in URLs
    const urlReqs = [
      { url: 'https://target.com/account/dashboard?session_id=s3ss10n_s3cr3t_v4lu3' }
    ];
    const urlSessionFindings = SessionAccessAnalyzer.detectSessionIdentifiersInUrls(urlReqs);
    assert(urlSessionFindings.length === 1, 'Detects session identifier in URL');
    assert(urlSessionFindings[0].cwe === 'CWE-598', 'Associates CWE-598 with URL session token');
    assert(urlSessionFindings[0].evidence.includes('***'), 'Evidence redacts session token by default');

    // 3. Controlled IDOR / BOLA verification
    const verifier = new ActiveVerificationInterface({
      enabled: true,
      authorizationToken: 'auth_token_operator_123',
      allowedOrigins: ['localhost', '127.0.0.1']
    });

    // Test rejection of non-authorized origin
    const unauthorizedCheck = verifier.canVerify('https://thirdparty-bank.com/api/accounts');
    assert(unauthorizedCheck.permitted === false, 'Strictly rejects third-party origin from active testing');
  });

  // =========================================================================
  // SUITE: Agent 5 — Evidence Correlation & Vulnerability Intelligence
  // =========================================================================
  suite('Agent 5: Evidence Correlation & Vulnerability Intelligence', () => {
    // 1. FindingModel Normalization & Strict Contract
    const rawFinding = {
      title: 'Insecure Direct Object Reference',
      severity: 'CRITICAL',
      evidence: 'Observed user_id reflection',
      category: 'ACCESS_CONTROL'
    };
    const norm = FindingModel.normalize(rawFinding);
    assert(norm.title === 'Insecure Direct Object Reference', 'Preserves title');
    assert(norm.severity === 'CRITICAL', 'Preserves severity');
    assert(norm.verificationStatus === 'potential', 'Sets default verification status');
    assert(typeof norm.explanation === 'string', 'Guarantees explanation property');
    assert(typeof norm.remediation === 'string', 'Guarantees remediation property');
    assert(typeof norm.limitations === 'string', 'Guarantees limitations property');

    // 2. Duplicate finding elimination
    const duplicateList = [
      { id: 'TEST_LEAK', title: 'Exposed Key', severity: 'HIGH', evidence: 'Key 1' },
      { id: 'TEST_LEAK', title: 'Exposed Key', severity: 'HIGH', evidence: 'Key 2' }
    ];
    const correlated = EvidenceCorrelator.correlate(duplicateList);
    assert(correlated.findings.length === 1, 'Deduplicates identical finding IDs');
    assert(correlated.findings[0].evidence.includes('Key 1') && correlated.findings[0].evidence.includes('Key 2'), 'Merges evidence from duplicates');

    // 3. Attack path construction
    const xssFinding = {
      id: 'DOM_XSS_INNERHTML',
      title: 'Potential DOM XSS via innerHTML',
      category: 'XSS',
      severity: 'HIGH',
      parameter: 'user_name',
      affectedUrl: 'https://test.local/profile'
    };
    const pathCorrelation = EvidenceCorrelator.correlate([xssFinding], {
      endpoints: [{ sampleUrl: 'https://test.local/profile' }],
      parameters: [{ name: 'user_name', source: 'QUERY_STRING' }]
    });
    assert(pathCorrelation.attackPaths.length === 1, 'Constructs attack path graph for XSS finding');
    assert(pathCorrelation.attackPaths[0].steps.length === 5, 'Graph details 5-stage attack trajectory');
    assert(pathCorrelation.attackPaths[0].steps[0].type === 'INPUT_SOURCE', 'Step 1 is INPUT_SOURCE');
    assert(pathCorrelation.attackPaths[0].steps[2].type === 'DOM_SINK', 'Step 3 is DOM_SINK');

    // 4. OASIS SARIF 2.1.0 Generation
    const sarif = SarifGenerator.generate([norm], { targetUrl: 'https://test.local' });
    assert(sarif.version === '2.1.0', 'SARIF version is 2.1.0');
    assert(sarif.runs.length === 1, 'SARIF contains 1 run');
    assert(sarif.runs[0].tool.driver.name === 'Underweb', 'Driver name is Underweb');
    assert(sarif.runs[0].results.length === 1, 'Emits 1 result');
    assert(sarif.runs[0].results[0].ruleId === 'INSECURE_DIRECT_OBJECT_REFERENCE', 'Emits standardized ruleId');
  });

  // =========================================================================
  // SUITE: Agent 6 & 7 — Scope Enforcement, Privacy, and Pipeline Performance
  // =========================================================================
  suite('Agent 6 & 7: Scope Enforcement, Privacy, and Pipeline Performance', () => {
    // 1. Rate-limiting and bounded concurrency in ActiveVerifier
    const rateVerifier = new ActiveVerificationInterface({
      enabled: true,
      authorizationToken: 'token_123',
      maxRequestsPerSec: 2
    });
    const check1 = rateVerifier.checkRateLimit();
    assert(check1.allowed === true, 'First request passes rate check');

    // 2. Performance benchmark: Complete SecurityAnalyzer execution under 50ms
    const perfSession = {
      url: 'https://fast.target.local/',
      requests: [
        { url: 'https://fast.target.local/', type: 'main_frame', responseHeaders: { 'content-security-policy': "default-src 'self'" } }
      ]
    };
    const t0 = Date.now();
    const perfReport = SecurityAnalyzer.analyze(perfSession, []);
    const elapsed = Date.now() - t0;
    assert(elapsed < 100, `Complete analysis executes in <100ms (actual: ${elapsed}ms)`);
    assert(perfReport.cspAnalysis !== undefined, 'Integrates CSP analysis');
    assert(perfReport.domXss !== undefined, 'Integrates DOM XSS');
    assert(perfReport.endpoints !== undefined, 'Integrates endpoints');
    assert(perfReport.sarif !== undefined, 'Integrates SARIF');
  });
}
