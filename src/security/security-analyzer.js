// src/security/security-analyzer.js
// Evidence-grounded security posture auditor and defensive vulnerability evaluator.
// Strictly separates Main Document security from subresources and third parties.
// Implements category-weighted scoring (100 pts), avoids double-counting, enforces passive boundaries,
// and adheres strictly to the 7-property finding schema with clear distinctions between missing controls and exploit paths.

import { HeaderAnalyzer } from './header-analyzer.js';
import { MixedContentDetector, MIXED_CONTENT_TYPES } from './mixed-content.js';
import { CorsAnalyzer } from './cors-analyzer.js';
import { CookieAnalyzer } from '../privacy/cookie-analyzer.js';
import { SourcemapDetector } from '../detection/sourcemap-detector.js';
import { LeakDetector } from './leak-detector.js';
import { RouteHarvester } from './route-harvester.js';
import { JwtAuditor } from './jwt-auditor.js';
import { SourceTreeReconstructor } from './source-tree-reconstructor.js';
import { UrlUtils } from '../utils/url-utils.js';
import { DependencyAuditor } from './dependency-auditor.js';
import { BoundaryEnforcer } from './boundary-enforcer.js';
import { FingerprintEngine } from '../detection/fingerprint-engine.js';
import { MediaExposureAnalyzer } from './media-exposure-analyzer.js';
import { ParameterHarvester } from './parameter-harvester.js';
import { BountyReportGenerator } from './bounty-report-generator.js';
import { CspAnalyzer } from './csp-analyzer.js';
import { DomXssAnalyzer } from './dom-xss-analyzer.js';
import { EndpointIntelligence } from '../network/endpoint-intelligence.js';
import { SessionAccessAnalyzer } from './session-access-analyzer.js';
import { EvidenceCorrelator } from './evidence-correlator.js';
import { SarifGenerator } from './sarif-generator.js';
import { PostMessageAnalyzer } from './postmessage-analyzer.js';
import { OpenApiGenerator } from './openapi-generator.js';
import { GraphqlHarvester } from './graphql-harvester.js';
import { SriAuditor } from './sri-auditor.js';
import { WebSocketInspector } from './websocket-inspector.js';
import { StorageTokenAuditor } from './storage-token-auditor.js';
import { IsolationMatrixAuditor } from './isolation-matrix-auditor.js';
import { IdorDiffStudio } from './idor-diff-studio.js';
import { FraudShieldAnalyzer } from './fraud-shield-analyzer.js';
import { JsAstAuditor } from './js-ast-auditor.js';
import { OAuthInspector } from './oauth-inspector.js';
import { ServiceWorkerAuditor } from './serviceworker-auditor.js';
import { HydrationStateInspector } from './hydration-state-inspector.js';
import { CloudAssetHarvester } from './cloud-asset-harvester.js';
import { ClickCausalTracer } from './click-causal-tracer.js';
import { AuditFlowTracker } from './audit-flow-tracker.js';
import { FingerprintingAuditor } from '../privacy/fingerprinting-auditor.js';
import { MediaHygieneAuditor } from './media-hygiene-auditor.js';
import { HardeningPackGenerator } from './hardening-pack-generator.js';
import { BlastRadiusCalculator } from './blast-radius-calculator.js';
import { PrototypePollutionAuditor } from './prototype-pollution-auditor.js';
import { SensitiveSchemaProfiler } from './sensitive-schema-profiler.js';
import { ComplianceMatrix } from './compliance-matrix.js';
import { PageMetadataAuditor } from './page-metadata-auditor.js';
import { CsrfHygieneAuditor } from './csrf-hygiene-auditor.js';
import { DomNavigationAuditor } from './dom-navigation-auditor.js';
import { AiSurfaceAuditor } from './ai-surface-auditor.js';
import { SsrfSinkAuditor } from './ssrf-sink-auditor.js';
import { TemplateUploadAuditor } from './template-upload-auditor.js';
import { BaaSEnvAuditor } from './baas-env-auditor.js';
import { PlainEnglishTranslator } from './plain-english-translator.js';
import { SeniorChainReasoner } from './senior-chain-reasoner.js';
import { TemplateEngine } from './template-engine.js';
import { ReconIntelligencePack } from './recon-intelligence-pack.js';
import { LocalLabMode } from './local-lab-mode.js';
import { CrossChunkLinker } from './cross-chunk-linker.js';
import { BountyTriageFilter } from './bounty-triage-filter.js';
import { ScopeManager } from './scope-manager.js';
import { RemediationBlueprint } from './remediation-blueprint.js';
import { RuntimeBugAnalyzer } from './runtime-bug-analyzer.js';
import { ResponseHygieneAuditor } from './response-hygiene-auditor.js';
import { AuthCacheAuditor } from './auth-cache-auditor.js';
import { WellKnownAuditor } from './well-known-auditor.js';
import { ThirdPartyRiskScorer } from './third-party-risk-scorer.js';
import { BrowserPermissionAuditor } from './browser-permission-auditor.js';
import { LinkIntegrityAuditor } from './link-integrity-auditor.js';
import { ApiResponseHygieneAuditor } from './api-response-hygiene-auditor.js';
import { ContentExposureAuditor } from './content-exposure-auditor.js';
import { FindingDeduplicator } from './finding-deduplicator.js';
import { extractContextSnippet } from './context-snippet.js';
import { FindingModel } from './finding-model.js';

export const SECURITY_STATES = {
  ASSESSED: 'ASSESSED',
  PARTIALLY_ASSESSED: 'PARTIALLY_ASSESSED',
  INSUFFICIENT_EVIDENCE: 'INSUFFICIENT_EVIDENCE'
};

export class SecurityAnalyzer {
  /**
   * Produce comprehensive, evidence-grounded security audit.
   * @param {object} sessionSnapshot
   * @param {Array<object>} [rawCookies=[]]
   * @returns {object} Security Profile
   */
  static analyze(sessionSnapshot, rawCookies = [], options = {}) {
    if (!sessionSnapshot) {
      return this._createInsufficientReport();
    }

    rawCookies = Array.isArray(rawCookies) ? rawCookies : [];
    const customTemplates = options && Array.isArray(options.customTemplates) ? options.customTemplates : [];
    const customSecListWords = options && Array.isArray(options.customSecListWords) ? options.customSecListWords : [];
    const rawScopeRules = options && typeof options.scopeRules === 'string' ? options.scopeRules : '';

    const {
      url = '',
      security = {},
      requests = [],
      primaryDomain = '',
      primaryApex = '',
      runtime = {}
    } = sessionSnapshot;

    // 1. Resolve Main Document URL & Protocol
    let mainUrl = url;
    let mainReq = requests.find(r => r.type === 'main_frame') || null;
    if (!mainUrl && mainReq && mainReq.url) {
      mainUrl = mainReq.url;
    }

    let mainProtocol = '';
    if (mainUrl) {
      try {
        mainProtocol = new URL(mainUrl).protocol;
      } catch {}
    }
    if (!mainProtocol && security.isHttps) {
      mainProtocol = 'https:';
    }

    // Determine HTTPS status of the MAIN DOCUMENT
    const isHttps = mainProtocol === 'https:' || (security.isHttps && mainProtocol !== 'http:');
    const isExplicitHttp = mainProtocol === 'http:';

    // 2. Resolve Main Document Response Headers
    let rawHeaders = security.headers && Object.keys(security.headers).length > 0
      ? security.headers
      : (mainReq && mainReq.responseHeaders ? mainReq.responseHeaders : {});

    const hasMainHeaders = Object.keys(rawHeaders).length > 0;

    // 3. Determine Assessment State
    let state = SECURITY_STATES.ASSESSED;
    if (!mainUrl && (!requests || requests.length === 0)) {
      state = SECURITY_STATES.INSUFFICIENT_EVIDENCE;
      return this._createInsufficientReport();
    } else if (!hasMainHeaders) {
      state = SECURITY_STATES.PARTIALLY_ASSESSED;
    }

    // 4. Run Specialized Analyzers
    const metaTags = runtime.domMetrics?.metaTags || {};
    const headerReport = HeaderAnalyzer.analyze(rawHeaders, isHttps, metaTags);
    const mixedReport = MixedContentDetector.detect(requests, isHttps, primaryDomain);
    const corsReport = CorsAnalyzer.analyze(rawHeaders);
    const cookieReport = CookieAnalyzer.analyze(rawCookies, primaryApex);

    const allFindings = [];

    // -------------------------------------------------------------
    // CATEGORY 1: Transport Security (Max 25 pts)
    // -------------------------------------------------------------
    let transportScore = 25;
    if (isExplicitHttp || (!isHttps && mainUrl)) {
      transportScore = 0;
      allFindings.push({
        id: 'PLAINTEXT_HTTP',
        category: 'TRANSPORT',
        header: 'Transport Security',
        severity: 'CRITICAL',
        confidence: 'HIGH',
        scoreImpact: -25,
        scoreDeduction: 25,
        scoreExplanation: 'Deducted 25 points (entire transport score) for unencrypted plaintext HTTP main document.',
        isMainDocument: true,
        resourceScope: 'MAIN_DOCUMENT',
        isFirstParty: true,
        partyScope: 'FIRST_PARTY',
        affectedUrl: mainUrl || primaryDomain,
        resourceType: 'main_frame',
        title: 'Plaintext Unencrypted HTTP Connection',
        observedValue: 'http://',
        observed: 'http://',
        expectedCondition: 'https:// with TLS 1.3/1.2',
        expected: 'https:// with TLS 1.3/1.2',
        evidence: 'Main document transmitted via plaintext unencrypted HTTP (http://)',
        evidenceSource: 'Main Document URL Protocol',
        explanation: 'The main document was transmitted over plaintext unencrypted HTTP. All requests, cookies, and page content are exposed to eavesdropping and manipulation by on-path adversaries.',
        description: 'The main document was transmitted over plaintext unencrypted HTTP. All requests, cookies, and content are exposed to network eavesdropping and tampering.',
        remediation: 'Enforce HTTPS on all requests by redirecting HTTP traffic (HTTP 301) to HTTPS and provisioning a TLS certificate.',
        limitations: 'Direct observation confirms the unencrypted protocol for this session.',
        findingType: 'CONFIRMED',
        isControlMissing: true,
        isConfirmedExploit: true
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 2: Security Headers (Max 30 pts)
    // -------------------------------------------------------------
    let headersScore = 30;
    if (hasMainHeaders) {
      headerReport.findings.forEach(f => {
        headersScore += f.scoreImpact;
        allFindings.push({
          ...f,
          affectedUrl: mainUrl,
          resourceType: 'main_frame',
          isFirstParty: true
        });
      });
      headersScore = Math.max(0, Math.min(30, headersScore));
    } else {
      // If headers were not captured in this service worker session, we do not deduct points
      headersScore = 30;
    }

    // -------------------------------------------------------------
    // CATEGORY 3: Mixed Content (Max 15 pts)
    // -------------------------------------------------------------
    let mixedScore = 15;
    let activeMixedCount = 0;
    let passiveMixedCount = 0;

    mixedReport.forEach(m => {
      if (m.type === MIXED_CONTENT_TYPES.ACTIVE) {
        activeMixedCount++;
        mixedScore -= 8;
      } else {
        passiveMixedCount++;
        // Diminishing returns on passive mixed content to avoid double-counting
        if (passiveMixedCount === 1) {
          mixedScore -= 2;
        } else if (passiveMixedCount <= 3) {
          mixedScore -= 1;
        }
      }
      allFindings.push({
        ...m,
        category: 'MIXED_CONTENT',
        header: 'Mixed Content',
        isMainDocument: false,
        isFirstParty: m.firstParty,
        affectedUrl: m.url,
        resourceType: m.resourceType,
        observedValue: m.url,
        expectedCondition: 'https://',
        evidenceSource: 'Network Telemetry Subresource'
      });
    });
    mixedScore = Math.max(0, Math.min(15, mixedScore));

    // -------------------------------------------------------------
    // CATEGORY 4: Cookie Security (Max 15 pts)
    // -------------------------------------------------------------
    let cookieScore = 15;
    if (rawCookies && rawCookies.length > 0 && isHttps) {
      const insecureCookies = rawCookies.filter(c => !c.secure);
      if (insecureCookies.length > 0) {
        const deduction = Math.min(10, insecureCookies.length * 3);
        cookieScore -= deduction;
        allFindings.push({
          id: 'INSECURE_COOKIES_MISSING_SECURE',
          category: 'COOKIES',
          header: 'Cookie Hygiene',
          severity: insecureCookies.length > 3 ? 'HIGH' : 'MEDIUM',
          confidence: 'HIGH',
          scoreImpact: -deduction,
          scoreDeduction: deduction,
          scoreExplanation: `Deducted ${deduction} points from Cookie category for ${insecureCookies.length} cookie(s) missing Secure attribute.`,
          isMainDocument: false,
          isFirstParty: true,
          affectedUrl: primaryDomain,
          resourceType: 'cookie',
          title: `${insecureCookies.length} Cookie${insecureCookies.length > 1 ? 's' : ''} Missing Secure Flag on HTTPS`,
          observedValue: insecureCookies.slice(0, 3).map(c => c.name).join(', ') + (insecureCookies.length > 3 ? '...' : ''),
          observed: insecureCookies.slice(0, 3).map(c => c.name).join(', '),
          evidence: `Cookies without Secure flag: ${insecureCookies.map(c => c.name).join(', ')}`,
          expectedCondition: 'Secure; SameSite=Lax (or Strict)',
          expected: 'Secure; SameSite=Lax',
          evidenceSource: 'Browser Cookie Store',
          explanation: 'Cookies without the Secure attribute can be transmitted over plaintext HTTP or during mixed-content interactions.',
          description: 'Cookies missing the Secure flag can be leaked over plaintext HTTP requests or during mixed-content interactions.',
          remediation: 'Set the Secure flag on all cookies issued over HTTPS.',
          limitations: 'Evaluates cookie jar attributes observable in the browser; does not inspect third-party tracking cookies.',
          findingType: 'POTENTIAL',
          isControlMissing: true,
          isConfirmedExploit: false
        });
      }

      // Check sensitive cookies missing HttpOnly
      const sensitiveMissingHttpOnly = rawCookies.filter(c => !c.httpOnly && /token|auth|sess|key/i.test(c.name));
      if (sensitiveMissingHttpOnly.length > 0) {
        cookieScore -= 4;
        allFindings.push({
          id: 'SENSITIVE_COOKIES_MISSING_HTTPONLY',
          category: 'COOKIES',
          header: 'Cookie Hygiene',
          severity: 'MEDIUM',
          confidence: 'HIGH',
          scoreImpact: -4,
          scoreDeduction: 4,
          scoreExplanation: 'Deducted 4 points from Cookie category for sensitive session cookies missing HttpOnly flag.',
          isMainDocument: false,
          isFirstParty: true,
          affectedUrl: primaryDomain,
          resourceType: 'cookie',
          title: 'Sensitive Session/Auth Cookies Accessible via JavaScript (Missing HttpOnly)',
          observedValue: sensitiveMissingHttpOnly.map(c => c.name).join(', '),
          observed: sensitiveMissingHttpOnly.map(c => c.name).join(', '),
          evidence: `Sensitive cookies missing HttpOnly: ${sensitiveMissingHttpOnly.map(c => c.name).join(', ')}`,
          expectedCondition: 'HttpOnly flag set on authentication tokens',
          expected: 'HttpOnly flag set on authentication tokens',
          evidenceSource: 'Browser Cookie Store',
          explanation: 'Session identifiers without the HttpOnly attribute can be read by JavaScript, allowing exfiltration if an XSS vulnerability exists.',
          description: 'Session identifiers without the HttpOnly attribute can be exfiltrated by malicious scripts in the event of an XSS vulnerability.',
          remediation: 'Mark authentication and session cookies with the HttpOnly flag on the server.',
          limitations: 'HttpOnly prevents client-side script access; it does not protect against network interception if Secure is also omitted.',
          findingType: 'POTENTIAL',
          isControlMissing: true,
          isConfirmedExploit: false
        });
      }
    }
    cookieScore = Math.max(0, Math.min(15, cookieScore));

    // -------------------------------------------------------------
    // CATEGORY 5: Origin Isolation & Policy Integrity (Max 15 pts)
    // -------------------------------------------------------------
    let isolationScore = 15;
    if (corsReport.issues && corsReport.issues.length > 0) {
      corsReport.issues.forEach(iss => {
        isolationScore -= 6;
        allFindings.push({
          id: 'INSECURE_CORS_WILDCARD_CREDENTIALS',
          category: 'CORS',
          header: 'CORS Configuration',
          severity: iss.severity,
          confidence: 'HIGH',
          scoreImpact: -6,
          scoreDeduction: 6,
          scoreExplanation: 'Deducted 6 points from Isolation category for insecure wildcard CORS origin with credentials.',
          isMainDocument: true,
          isFirstParty: true,
          affectedUrl: mainUrl,
          resourceType: 'headers',
          title: iss.title,
          observedValue: 'Access-Control-Allow-Origin: * with Credentials',
          observed: 'Access-Control-Allow-Origin: * with Credentials',
          evidence: 'Access-Control-Allow-Origin: * returned alongside Access-Control-Allow-Credentials: true',
          expectedCondition: 'Explicit non-wildcard origin when credentials are supported',
          expected: 'Explicit non-wildcard origin when credentials are supported',
          evidenceSource: 'Main Document Headers',
          explanation: iss.description,
          description: iss.description,
          remediation: 'Never use wildcard (*) for Access-Control-Allow-Origin when allowing credentials. Echo specific trusted origin dynamically.',
          limitations: 'Evaluates HTTP headers on observable responses.',
          findingType: 'CONFIRMED',
          isControlMissing: false,
          isConfirmedExploit: false
        });
      });
    }
    isolationScore = Math.max(0, Math.min(15, isolationScore));

    // -------------------------------------------------------------
    // CATEGORY 6: Code Exposure & Source Maps (Informational)
    // -------------------------------------------------------------
    const sourcemapReqs = [
      ...requests,
      ...((runtime.sourceMapUrls || []).map(u => ({ url: u })))
    ];
    const sourcemapFindings = SourcemapDetector.detect(sourcemapReqs);
    sourcemapFindings.forEach(f => {
      allFindings.push({
        ...f,
        confidence: 'HIGH',
        evidence: f.observed || `${f.count} sourcemap reference(s) found`,
        remediation: 'Disable production source map emission or restrict access via authenticated routes.',
        limitations: 'Source maps assist code review and reverse-engineering, but do not directly compromise security on their own.',
        findingType: 'INFORMATIONAL',
        isControlMissing: false,
        isConfirmedExploit: false,
        scoreDeduction: 0,
        scoreImpact: 0,
        scoreExplanation: 'Informational finding: Source map disclosure does not reduce security posture score.'
      });
    });

    // -------------------------------------------------------------
    // CATEGORY 7: In-Flight Database Leaks, Secrets & Error Traces
    // -------------------------------------------------------------
    const leaks = LeakDetector.detect(sessionSnapshot);
    leaks.forEach(leak => {
      const tagged = BoundaryEnforcer.tagPassiveFinding(leak);
      const deduction = leak.severity === 'CRITICAL' ? 15 : leak.severity === 'HIGH' ? 10 : 5;
      allFindings.push({
        ...tagged,
        category: 'LEAKS',
        header: 'Leaked Credentials & Data',
        isMainDocument: false,
        isFirstParty: true,
        scoreImpact: -deduction,
        scoreDeduction: deduction,
        scoreExplanation: `Deducted ${deduction} points for ${leak.severity} credential/data exposure in client-facing telemetry.`
      });
    });

    const criticalLeaks = leaks.filter(l => l.severity === 'CRITICAL');
    const highLeaks = leaks.filter(l => l.severity === 'HIGH');

    // -------------------------------------------------------------
    // CATEGORY 8: Route & Attack Surface Harvesting
    // -------------------------------------------------------------
    const routeReport = RouteHarvester.harvest(sessionSnapshot);
    routeReport.findings.forEach(f => {
      allFindings.push({
        ...f,
        header: 'Attack Surface',
        isMainDocument: false,
        isFirstParty: true,
        scoreImpact: 0,
        scoreDeduction: 0,
        confidence: 'HIGH',
        evidence: `${f.count || f.routes?.length || 1} route(s) observed in client bundle`,
        remediation: 'Restrict administrative and debugging actuator routes behind authenticated API gateways.',
        limitations: 'Routes were harvested from client-side bundles; active authorization was not tested.',
        findingType: 'INFORMATIONAL',
        isControlMissing: false,
        isConfirmedExploit: false,
        scoreExplanation: 'Informational reconnaissance: Discovered routes do not reduce score unless vulnerabilities exist.'
      });
    });

    // -------------------------------------------------------------
    // CATEGORY 9: Client JWT Token & Cryptographic Auditing
    // -------------------------------------------------------------
    const jwtReport = JwtAuditor.audit(sessionSnapshot, rawCookies);
    jwtReport.findings.forEach(f => {
      const deduction = f.severity === 'CRITICAL' ? 15 : (f.severity === 'HIGH' ? 10 : 2);
      allFindings.push({
        ...f,
        header: 'Authentication & Tokens',
        isMainDocument: false,
        isFirstParty: true,
        confidence: 'HIGH',
        evidence: f.tokenSnippet || f.title,
        remediation: 'Ensure tokens are signed with robust cryptographic algorithms (RS256, ES256, HS256) and expired tokens are discarded.',
        limitations: 'Passively observed in client storage and transit headers.',
        findingType: f.severity === 'CRITICAL' ? 'CONFIRMED' : 'POTENTIAL',
        isControlMissing: f.severity !== 'CRITICAL',
        isConfirmedExploit: f.severity === 'CRITICAL',
        scoreImpact: -deduction,
        scoreDeduction: deduction,
        scoreExplanation: `Deducted ${deduction} points for ${f.severity} JWT token risk.`
      });
    });

    // -------------------------------------------------------------
    // CATEGORY 10: Source Map Project Tree Reconstruction
    // -------------------------------------------------------------
    let sourceTree = null;
    const rawSources = [
      ...(Array.isArray(sessionSnapshot.sourceMapSources) ? sessionSnapshot.sourceMapSources : []),
      ...(Array.isArray(runtime.sourceMapSources) ? runtime.sourceMapSources : [])
    ];
    if (rawSources.length > 0) {
      sourceTree = SourceTreeReconstructor.reconstruct([...new Set(rawSources)]);
    }

    // -------------------------------------------------------------
    // CATEGORY 11: Outdated Client-Side Dependencies
    // -------------------------------------------------------------
    let detectedTechs = [];
    try {
      detectedTechs = FingerprintEngine.detect(sessionSnapshot, rawCookies);
    } catch {}

    const observedScriptUrls = Array.from(new Set([
      ...(Array.isArray(runtime.scripts) ? runtime.scripts.map(s => (typeof s === 'string' ? s : s?.src)) : []),
      ...(Array.isArray(requests)
        ? requests.filter(r => r && (r.type === 'script' || /\.m?js(\?|$)/i.test(r.url || ''))).map(r => r.url)
        : [])
    ].filter(Boolean)));
    const bundleTechs = DependencyAuditor.extractVersionsFromScripts(runtime.fetchedScripts || [], observedScriptUrls);
    const mergedTechsForDeps = [...detectedTechs, ...bundleTechs];
    const dependencyFindings = DependencyAuditor.audit(mergedTechsForDeps);
    let dependencyDeductions = 0;
    dependencyFindings.forEach(df => {
      dependencyDeductions += df.scoreDeduction;
      allFindings.push(df);
    });

    // -------------------------------------------------------------
    // CATEGORY 12: Media & Document Exposures, Presigned Cloud Storage
    // -------------------------------------------------------------
    const mediaReport = MediaExposureAnalyzer.analyze(sessionSnapshot);
    mediaReport.findings.forEach(f => {
      allFindings.push({
        ...f,
        isMainDocument: false,
        isFirstParty: f.partyScope === 'FIRST_PARTY',
        findingType: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'CONFIRMED' : 'POTENTIAL',
        isControlMissing: f.severity !== 'CRITICAL' && f.severity !== 'HIGH',
        isConfirmedExploit: f.severity === 'CRITICAL' || f.severity === 'HIGH'
      });
    });

    // -------------------------------------------------------------
    // CATEGORY 13: Parameter & Attack Surface Harvesting (IDOR/SSRF/Auth/DOM)
    // -------------------------------------------------------------
    const paramReport = ParameterHarvester.harvest(sessionSnapshot);
    paramReport.findings.forEach(f => {
      allFindings.push({
        ...f,
        isMainDocument: false,
        isFirstParty: true,
        findingType: f.severity === 'HIGH' ? 'CONFIRMED' : 'POTENTIAL',
        isControlMissing: f.severity !== 'HIGH',
        isConfirmedExploit: f.severity === 'HIGH'
      });
    });

    // -------------------------------------------------------------
    // CATEGORY 14: Comprehensive CSP Multi-Policy & Bypass Analysis
    // -------------------------------------------------------------
    const rawCsp = security.headers?.['content-security-policy'] || mainReq?.responseHeaders?.['content-security-policy'] || '';
    const reportOnlyCsp = security.headers?.['content-security-policy-report-only'] || mainReq?.responseHeaders?.['content-security-policy-report-only'] || '';
    const metaCsp = runtime.domMetrics?.metaTags?.['content-security-policy'] || [];
    const cspReport = CspAnalyzer.analyze(rawCsp, reportOnlyCsp, metaCsp, mainUrl);
    cspReport.findings.forEach(f => {
      // Do not emit misleading [HIGH] Missing CSP when main document headers were never captured (e.g., pre-existing tab)
      if (f.id === 'CSP_COMPREHENSIVE_MISSING' && !hasMainHeaders) {
        return;
      }
      if (f.id === 'CSP_COMPREHENSIVE_MISSING' && allFindings.some(x => x.header === 'Content-Security-Policy' || x.id === 'MISSING_CSP')) {
        return;
      }
      allFindings.push({
        ...f,
        isMainDocument: true,
        isFirstParty: true,
        scoreDeduction: 0,
        scoreExplanation: 'Evaluated defense-in-depth policy without double-counting header deduction.'
      });
    });

    // -------------------------------------------------------------
    // CATEGORY 15: DOM XSS & JavaScript Data Flow Analysis
    // -------------------------------------------------------------
    const domSinksRuntime = runtime.domSinks || [];
    const domXssFindings = DomXssAnalyzer.processRuntimeEvents(domSinksRuntime, mainUrl);
    const xssFlows = [];
    const discoveredScriptBodies = [
      ...(Array.isArray(sessionSnapshot.scriptContents) ? sessionSnapshot.scriptContents : []),
      ...(Array.isArray(runtime.inlineScripts) ? runtime.inlineScripts.map((c, i) => ({ url: `${mainUrl}#inline-${i + 1}`, content: c })) : []),
      ...(Array.isArray(runtime.fetchedScripts) ? runtime.fetchedScripts.map(fs => ({ url: fs.source || mainUrl, content: fs.code })) : []),
      ...(Array.isArray(runtime.sourceMapContents) ? runtime.sourceMapContents.map(sm => ({ url: `sourcemap:${sm.source || mainUrl}`, content: sm.code })) : [])
    ];
    const crossChunkDomIdx = CrossChunkLinker.buildIndex(discoveredScriptBodies.map(d => ({ source: d.url, code: d.content })));
    discoveredScriptBodies.forEach(sc => {
      if (sc && sc.content) {
        const res = DomXssAnalyzer.analyzeScript(sc.content, sc.url || mainUrl, crossChunkDomIdx);
        xssFlows.push(...res.flows);
        res.findings.forEach(f => domXssFindings.push(f));
      }
    });
    domXssFindings.forEach(f => {
      allFindings.push({
        ...f,
        isMainDocument: false,
        isFirstParty: true,
        scoreDeduction: f.verificationStatus === 'verified' ? 10 : 0,
        scoreExplanation: f.verificationStatus === 'verified' ? 'Verified script execution deducted 10 points.' : 'Potential finding without deduction.'
      });
    });

    // -------------------------------------------------------------
    // CATEGORY 16: Endpoint Intelligence & Canonicalization
    // -------------------------------------------------------------
    const endpointReport = EndpointIntelligence.discover(requests, mainUrl);

    // -------------------------------------------------------------
    // CATEGORY 17: Session Lifecycle & URL Token Analysis
    // -------------------------------------------------------------
    const sessionCookieAudit = SessionAccessAnalyzer.auditCookies(rawCookies, primaryDomain, isHttps);
    sessionCookieAudit.findings.forEach(f => {
      allFindings.push({
        ...f,
        isMainDocument: false,
        isFirstParty: true,
        scoreDeduction: 0,
        scoreExplanation: 'Session security attribute evaluated.'
      });
    });

    const urlSessionFindings = SessionAccessAnalyzer.detectSessionIdentifiersInUrls(requests);
    urlSessionFindings.forEach(f => {
      allFindings.push({
        ...f,
        isMainDocument: false,
        isFirstParty: true,
        scoreDeduction: 5,
        scoreExplanation: 'Deducted 5 points for sensitive session identifier in URL.'
      });
    });

    // -------------------------------------------------------------
    // CATEGORY 18: PostMessage & Cross-Window Security Audit
    // -------------------------------------------------------------
    const postMessageReport = PostMessageAnalyzer.analyze(sessionSnapshot);
    if (Array.isArray(postMessageReport.findings)) {
      postMessageReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: true,
          isFirstParty: true,
          scoreDeduction: f.severity === 'CRITICAL' ? 15 : (f.severity === 'HIGH' ? 8 : (f.severity === 'MEDIUM' ? 3 : 0)),
          scoreExplanation: `PostMessage security finding: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 19: Subresource Integrity (SRI) & Supply Chain Audit
    // -------------------------------------------------------------
    const sriReport = SriAuditor.audit(sessionSnapshot);
    if (Array.isArray(sriReport.findings)) {
      sriReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: false,
          scoreDeduction: 2,
          scoreExplanation: `Missing SRI on third-party script: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 20: WebSocket & Live Stream Security Inspector
    // -------------------------------------------------------------
    const wsReport = WebSocketInspector.inspect(sessionSnapshot);
    if (Array.isArray(wsReport.findings)) {
      wsReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: 10,
          scoreExplanation: `Plaintext WebSocket transport: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 21: Client-Side Storage & Token Integrity Auditor
    // -------------------------------------------------------------
    const storageTokenReport = StorageTokenAuditor.audit(sessionSnapshot, rawCookies);
    if (Array.isArray(storageTokenReport.findings)) {
      storageTokenReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: true,
          isFirstParty: true,
          scoreDeduction: f.severity === 'CRITICAL' ? 15 : (f.severity === 'HIGH' ? 8 : 2),
          scoreExplanation: `Storage/Token security finding: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 22: Origin Isolation & CORS Defense Matrix
    // -------------------------------------------------------------
    const isolationReport = IsolationMatrixAuditor.audit(sessionSnapshot);
    if (Array.isArray(isolationReport.findings)) {
      isolationReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: true,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 8 : 2,
          scoreExplanation: `Isolation finding: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 23: Authorization & IDOR Differential Analysis Studio
    // -------------------------------------------------------------
    const idorReport = IdorDiffStudio.analyze(sessionSnapshot);
    if (Array.isArray(idorReport.findings)) {
      idorReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 8 : (f.severity === 'MEDIUM' ? 3 : 0),
          scoreExplanation: `Authorization/IDOR finding: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 24: Pre-Attack Fraud & Phishing Shield
    // -------------------------------------------------------------
    const fraudReport = FraudShieldAnalyzer.analyze(sessionSnapshot);
    if (Array.isArray(fraudReport.findings)) {
      fraudReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: true,
          isFirstParty: true,
          scoreDeduction: f.severity === 'CRITICAL' ? 20 : (f.severity === 'HIGH' ? 10 : 3),
          scoreExplanation: `Fraud Shield alert: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 25: JS AST Deobfuscation & Hidden Surface Audit
    // -------------------------------------------------------------
    const jsAstReport = JsAstAuditor.analyze(sessionSnapshot);
    if (Array.isArray(jsAstReport.findings)) {
      jsAstReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: true,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 8 : (f.severity === 'MEDIUM' ? 3 : 0),
          scoreExplanation: `JS AST finding: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 26: OAuth 2.0 / OIDC State-Machine Inspector
    // -------------------------------------------------------------
    const oauthReport = OAuthInspector.inspect(sessionSnapshot);
    if (Array.isArray(oauthReport.findings)) {
      oauthReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 8 : 3,
          scoreExplanation: `OAuth/OIDC finding: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 27: Service Worker & Cache Discrepancy Auditor
    // -------------------------------------------------------------
    const swCacheReport = ServiceWorkerAuditor.audit(sessionSnapshot);
    if (Array.isArray(swCacheReport.findings)) {
      swCacheReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 8 : 2,
          scoreExplanation: `Service Worker / Cache finding: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 28: SSR Hydration & Client-State Leak Inspector
    // -------------------------------------------------------------
    const hydrationReport = HydrationStateInspector.inspect(sessionSnapshot);
    if (Array.isArray(hydrationReport.findings)) {
      hydrationReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: true,
          isFirstParty: true,
          scoreDeduction: f.severity === 'CRITICAL' ? 15 : (f.severity === 'HIGH' ? 8 : 3),
          scoreExplanation: `SSR Hydration leak: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 29: Cloud Bucket, Subdomain & Webhook Harvester
    // -------------------------------------------------------------
    const cloudReport = CloudAssetHarvester.harvest(sessionSnapshot);
    if (Array.isArray(cloudReport.findings)) {
      cloudReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 8 : 0,
          scoreExplanation: `Cloud asset discovery: ${f.title}`
        });
      });
    }

    const clickCausalReport = ClickCausalTracer.trace(sessionSnapshot, idorReport);

    // -------------------------------------------------------------
    // CATEGORY 30: Covert Browser Fingerprinting Auditor
    // -------------------------------------------------------------
    const fingerprintingReport = FingerprintingAuditor.audit(sessionSnapshot);
    if (Array.isArray(fingerprintingReport.findings)) {
      fingerprintingReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: false,
          scoreDeduction: 0,
          scoreExplanation: `Privacy fingerprinting signal: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 31: Defensive Media-Delivery & Paywall Hygiene (Redacted)
    // -------------------------------------------------------------
    const mediaHygieneReport = MediaHygieneAuditor.audit(sessionSnapshot);
    if (Array.isArray(mediaHygieneReport.findings)) {
      mediaHygieneReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 6 : 2,
          scoreExplanation: `Media-delivery hygiene: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 32: Client-Side Prototype Pollution Auditor (CWE-1321)
    // -------------------------------------------------------------
    const protoReport = PrototypePollutionAuditor.audit(sessionSnapshot);
    if (Array.isArray(protoReport.findings)) {
      protoReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: true,
          isFirstParty: true,
          scoreDeduction: f.severity === 'CRITICAL' ? 15 : (f.severity === 'HIGH' ? 8 : 3),
          scoreExplanation: `Prototype pollution risk: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 33: OWASP API3 Excessive Data & Stack Trace Profiler
    // -------------------------------------------------------------
    const schemaProfilerReport = SensitiveSchemaProfiler.profile(sessionSnapshot);
    if (Array.isArray(schemaProfilerReport.findings)) {
      schemaProfilerReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'CRITICAL' ? 15 : 5,
          scoreExplanation: `API schema exposure: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 34: Masked Page Metadata & HTML Comment Hygiene
    // -------------------------------------------------------------
    const pageMetadataReport = PageMetadataAuditor.audit(sessionSnapshot);
    if (Array.isArray(pageMetadataReport.findings)) {
      pageMetadataReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: true,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 8 : 3,
          scoreExplanation: `Metadata exposure: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 35: CSRF & State-Changing Request Hygiene (CWE-352)
    // -------------------------------------------------------------
    const csrfReport = CsrfHygieneAuditor.audit(sessionSnapshot, rawCookies);
    if (Array.isArray(csrfReport.findings)) {
      csrfReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: true,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 10 : 5,
          scoreExplanation: `CSRF hygiene: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 36: Open Redirect, Tabnabbing & DOM Clobbering
    // -------------------------------------------------------------
    const domNavReport = DomNavigationAuditor.audit(sessionSnapshot);
    if (Array.isArray(domNavReport.findings)) {
      domNavReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: true,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 8 : (f.severity === 'MEDIUM' ? 4 : 1),
          scoreExplanation: `DOM/navigation risk: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 37: Client-Side AI / LLM Prompt & Output Surface
    // -------------------------------------------------------------
    const aiSurfaceReport = AiSurfaceAuditor.audit(sessionSnapshot);
    if (Array.isArray(aiSurfaceReport.findings)) {
      aiSurfaceReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 8 : 4,
          scoreExplanation: `AI integration surface: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 38: SSRF & Internal URL Parameter Surface (CWE-918)
    // -------------------------------------------------------------
    const ssrfReport = SsrfSinkAuditor.audit(sessionSnapshot);
    if (Array.isArray(ssrfReport.findings)) {
      ssrfReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'CRITICAL' ? 15 : (f.severity === 'HIGH' ? 10 : 4),
          scoreExplanation: `SSRF surface: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 39: Client Template Injection & Upload Hygiene
    // -------------------------------------------------------------
    const templateUploadReport = TemplateUploadAuditor.audit(sessionSnapshot);
    if (Array.isArray(templateUploadReport.findings)) {
      templateUploadReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: true,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 8 : 3,
          scoreExplanation: `Template/Upload hygiene: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 40: Cloud BaaS & Public Env Secret Auditor (Supabase/Firebase/etc.)
    // -------------------------------------------------------------
    const baasReport = BaaSEnvAuditor.audit(sessionSnapshot, headerReport);
    if (Array.isArray(baasReport.findings)) {
      baasReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'CRITICAL' ? 15 : 4,
          scoreExplanation: `BaaS / Env exposure: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 41: Nuclei-Style Declarative Passive Templates & SecLists Intel
    // -------------------------------------------------------------
    const templateReport = TemplateEngine.evaluate(sessionSnapshot, rawCookies, customTemplates);
    if (Array.isArray(templateReport.findings)) {
      templateReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'CRITICAL' ? 10 : (f.severity === 'HIGH' ? 5 : 0),
          scoreExplanation: `Declarative rule match (${f.templateId}): ${f.title}`
        });
      });
    }
    const secListIntel = ReconIntelligencePack.classifySecListArtifacts(sessionSnapshot, customSecListWords);

    // -------------------------------------------------------------
    // CATEGORY 42: Live Runtime Bugs, Crashes, Broken Assets & HTTP Errors
    // -------------------------------------------------------------
    const runtimeBugReport = RuntimeBugAnalyzer.analyze(sessionSnapshot);
    if (Array.isArray(runtimeBugReport.findings)) {
      runtimeBugReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: !f.affectedUrl || f.id !== 'RUNTIME_DANGLING_THIRD_PARTY_SCRIPT',
          scoreDeduction: f.id === 'HTTP_SERVER_5XX_ERROR' ? 3 : (f.id === 'RUNTIME_DANGLING_THIRD_PARTY_SCRIPT' ? 4 : 0),
          scoreExplanation: `Runtime / HTTP diagnostics: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 43: Modern Response, Banner & Download Hygiene Audit
    // -------------------------------------------------------------
    const responseHygieneReport = ResponseHygieneAuditor.analyze(sessionSnapshot, rawHeaders);
    if (Array.isArray(responseHygieneReport.findings)) {
      responseHygieneReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: f.id === 'HYGIENE_PERMISSIONS_POLICY_WILDCARD',
          isFirstParty: true,
          scoreDeduction: 0,
          scoreExplanation: `Response hygiene: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 44: Auth, Cache-Control, Redirect & Cookie Prefix Hygiene
    // -------------------------------------------------------------
    const authCacheReport = AuthCacheAuditor.analyze(sessionSnapshot, rawHeaders);
    if (Array.isArray(authCacheReport.findings)) {
      authCacheReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 4 : (f.severity === 'MEDIUM' ? 2 : 0),
          scoreExplanation: `Auth/cache hygiene: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 45: Well-Known, robots.txt & PWA Manifest Hygiene
    // -------------------------------------------------------------
    const wellKnownReport = WellKnownAuditor.analyze(sessionSnapshot);
    if (Array.isArray(wellKnownReport.findings)) {
      wellKnownReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: 0,
          scoreExplanation: `Discovery/policy hygiene: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 46: Third-Party Vendor Blast-Radius Risk Scorer
    // -------------------------------------------------------------
    const thirdPartyRiskReport = ThirdPartyRiskScorer.analyze(sessionSnapshot, typeof sriReport !== 'undefined' ? sriReport : {});
    if (Array.isArray(thirdPartyRiskReport.findings)) {
      thirdPartyRiskReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: false,
          scoreDeduction: f.severity === 'HIGH' ? 4 : 0,
          scoreExplanation: `Third-party vendor risk: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 47: Sensitive Browser API & Permissions-Policy Auditor
    // -------------------------------------------------------------
    const browserPermReport = BrowserPermissionAuditor.analyze(sessionSnapshot, rawHeaders);
    if (Array.isArray(browserPermReport.findings)) {
      browserPermReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: 0,
          scoreExplanation: `Browser permission API hygiene: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 48: HTML Link, Base-Tag, Form-Action & Preload Integrity
    // -------------------------------------------------------------
    const linkIntegrityReport = LinkIntegrityAuditor.analyze(sessionSnapshot);
    if (Array.isArray(linkIntegrityReport.findings)) {
      linkIntegrityReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'HIGH' ? 4 : 0,
          scoreExplanation: `HTML link/form integrity: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 49: REST/JSON API Response, Method & JSONP Hygiene
    // -------------------------------------------------------------
    const apiHygieneReport = ApiResponseHygieneAuditor.analyze(sessionSnapshot);
    if (Array.isArray(apiHygieneReport.findings)) {
      apiHygieneReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: f.severity === 'MEDIUM' ? 2 : 0,
          scoreExplanation: `API response hygiene: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // CATEGORY 50: Public Content, Debug Flags & JSON-LD Exposure
    // -------------------------------------------------------------
    const contentExposureReport = ContentExposureAuditor.analyze(sessionSnapshot);
    if (Array.isArray(contentExposureReport.findings)) {
      contentExposureReport.findings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: 0,
          scoreExplanation: `Content exposure hygiene: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // API REVERSE-ENGINEERING & GRAPHQL HARVESTING + SECURITY AUDIT
    // -------------------------------------------------------------
    const openApiReport = OpenApiGenerator.generate(sessionSnapshot);
    const graphqlRequests = [
      ...requests,
      ...((runtime.apis || []).map(a => ({ ...a, postData: a.postData || a.body })))
    ];
    const graphqlReport = GraphqlHarvester.harvest(graphqlRequests);
    graphqlReport.sdl = GraphqlHarvester.generateSdl(graphqlReport, sessionSnapshot);
    const graphqlSecFindings = GraphqlHarvester.auditSecurity(graphqlReport, mainUrl);
    if (Array.isArray(graphqlSecFindings)) {
      graphqlReport.securityFindings = graphqlSecFindings;
      graphqlSecFindings.forEach(f => {
        allFindings.push({
          ...f,
          isMainDocument: false,
          isFirstParty: true,
          scoreDeduction: 4,
          scoreExplanation: `GraphQL exposure: ${f.title}`
        });
      });
    }

    // -------------------------------------------------------------
    // TOTAL SCORE & GRADE RESOLUTION (Documented Scoring Model)
    // -------------------------------------------------------------
    // Total is calculated strictly from observed categories without arbitrary defaults.
    // Base 100 points distributed across Transport (25), Headers (30), Mixed Content (15),
    // Cookies (15), Isolation (15), with bounded dependency deductions (max 10).
    const rawCategoryTotal = transportScore + headersScore + mixedScore + cookieScore + isolationScore;
    const boundedDependencyPenalty = Math.min(10, dependencyDeductions);
    const totalScore = Math.max(0, Math.round(rawCategoryTotal - boundedDependencyPenalty));
    let boundedScore = Math.max(0, Math.min(100, totalScore));

    const baselineSummary = {
      isHttps,
      cspActive: !!(headerReport && headerReport.csp && (headerReport.csp.present || headerReport.csp.raw)),
      hstsActive: !!(headerReport && headerReport.hsts && (headerReport.hsts.present || headerReport.hsts.raw)),
      clickjackingProtected: !!(headerReport && headerReport.clickjacking && headerReport.clickjacking.protected),
      nosniffActive: !!(headerReport && ((headerReport.xcto && headerReport.xcto.present) || (headerReport.xContentTypeOptions && headerReport.xContentTypeOptions.raw))),
      referrerPolicyActive: (headerReport && headerReport.referrerPolicy && (headerReport.referrerPolicy.policy || headerReport.referrerPolicy.raw)) || null
    };

    // Consistency guard: never award Grade A when headers were observed and CSP is absent
    if (state === SECURITY_STATES.ASSESSED && hasMainHeaders && !baselineSummary.cspActive && boundedScore >= 85) {
      boundedScore = 84;
    }

    let grade = 'F';
    if (state === SECURITY_STATES.PARTIALLY_ASSESSED) grade = 'N/A';
    else if (boundedScore >= 85) grade = 'A';
    else if (boundedScore >= 70) grade = 'B';
    else if (boundedScore >= 50) grade = 'C';
    else if (boundedScore >= 30) grade = 'D';
    else grade = 'F';

    // Meaningful, evidence-driven posture summary
    let postureSummary = 'Security Posture: Excellent';
    if (criticalLeaks.length > 0) {
      postureSummary = `Security Posture: Critical Risk (${criticalLeaks.length} Critical Secret/DB Leak${criticalLeaks.length > 1 ? 's' : ''})`;
    } else if (state === SECURITY_STATES.PARTIALLY_ASSESSED) {
      postureSummary = 'Security Posture: Partially Assessed (Awaiting Document Headers)';
    } else if (grade === 'A') {
      postureSummary = 'Security Posture: Excellent (Defense-in-depth active)';
    } else if (grade === 'B') {
      postureSummary = 'Security Posture: Good (Solid baseline with minor recommendations)';
    } else if (grade === 'C') {
      postureSummary = 'Security Posture: Moderate Risk (Key defensive headers absent)';
    } else if (grade === 'D') {
      postureSummary = 'Security Posture: High Risk (Significant defensive omissions or active mixed content)';
    } else {
      postureSummary = 'Security Posture: Critical Risk (Insecure plaintext transport or critical defects)';
    }

    const categorySummary = {
      transportScore,
      headerScore: headersScore,
      mixedContentScore: mixedScore,
      cookieScore,
      isolationScore,
      dependencyScore: Math.max(0, 10 - boundedDependencyPenalty),
      totalDeductions: 100 - boundedScore
    };

    // Standardized finding formatting conforming strictly to the 7-property contract:
    // title, severity, evidence, confidence, explanation, remediation, limitations.
    const parsedScopeRules = ScopeManager.parseRules(rawScopeRules);
    const scopeAudit = ScopeManager.evaluateSession(sessionSnapshot, rawScopeRules);
    const scriptBodyByUrl = new Map();
    if (Array.isArray(discoveredScriptBodies)) {
      discoveredScriptBodies.forEach(sc => {
        if (sc && sc.url && sc.content && !scriptBodyByUrl.has(sc.url)) {
          scriptBodyByUrl.set(sc.url, String(sc.content));
        }
      });
    }

    const rawStandardizedFindings = allFindings.map(f => {
      const sev = f.severity || 'LOW';
      const id = f.id || f.header || (f.title ? f.title.replace(/\s+/g, '_').toUpperCase() : 'SECURITY_FINDING');
      const deduction = f.scoreDeduction !== undefined ? f.scoreDeduction : Math.abs(f.scoreImpact || 0);
      const observed = f.observed !== undefined ? f.observed : (f.observedValue || f.evidence || 'Observed telemetry');
      const expected = f.expected !== undefined ? f.expected : (f.expectedCondition || 'Secure baseline configuration');
      const explanation = f.explanation || f.description || 'Observed defensive security finding.';
      const remediation = f.remediation || 'Review configuration and implement defensive controls.';
      const limitations = f.limitations || 'Passive observation evaluates client-visible artifacts; does not verify active exploitability.';
      const confidence = f.confidence || (sev === 'CRITICAL' || sev === 'HIGH' ? 'HIGH' : 'MEDIUM');
      const findingType = f.findingType || (sev === 'CRITICAL' ? 'CONFIRMED' : 'POTENTIAL');
      const isControlMissing = f.isControlMissing !== undefined ? f.isControlMissing : (f.category === 'HEADERS' || f.category === 'COOKIES');
      const isConfirmedExploit = f.isConfirmedExploit !== undefined ? f.isConfirmedExploit : (f.category === 'LEAKS' || id === 'PLAINTEXT_HTTP');
      const targetCheckUrl = f.affectedUrl && String(f.affectedUrl).startsWith('http') ? f.affectedUrl : mainUrl;
      const scopeVerdict = ScopeManager.evaluateUrl(targetCheckUrl, parsedScopeRules, primaryApex || primaryDomain);
      const lineNum = f.line || f.startLine || 1;
      const colNum = f.column || f.startColumn || 1;
      const matchedSource = scriptBodyByUrl.get(f.affectedUrl) || (f.source && scriptBodyByUrl.get(f.source)) || '';
      const codeSnippet = (matchedSource && (f.category === 'XSS' || f.category === 'LEAKS' || String(id).startsWith('AST_') || String(id).startsWith('JS_AST_')))
        ? extractContextSnippet(matchedSource, lineNum, colNum, 2, 140)
        : '';
      const normalizedItem = {
        ...f,
        id,
        title: f.title || id,
        severity: sev,
        evidence: f.evidence || observed,
        observed,
        expected,
        confidence,
        explanation,
        description: explanation,
        remediation,
        limitations,
        findingType,
        isControlMissing,
        isConfirmedExploit,
        inScope: scopeVerdict.inScope,
        scopeReason: scopeVerdict.reason,
        scoreDeduction: deduction,
        scoreExplanation: f.scoreExplanation || `Deducted ${deduction} points from security posture score for ${f.title || id}.`,
        resourceScope: f.resourceScope || (f.isMainDocument ? 'MAIN_DOCUMENT' : 'SUBRESOURCE'),
        partyScope: f.partyScope || (f.isFirstParty ? 'FIRST_PARTY' : 'THIRD_PARTY'),
        line: lineNum,
        column: colNum,
        ...(codeSnippet ? { codeSnippet } : {}),
        blueprint: RemediationBlueprint.build({ ...f, id, category: f.category, cwe: f.cwe, severity: sev, explanation, remediation, line: lineNum, column: colNum, affectedUrl: f.affectedUrl || mainUrl }, { detectedTechs }),
        plainEnglish: PlainEnglishTranslator.translateFinding({ ...f, id, category: f.category, cwe: f.cwe, explanation, remediation }),
        fieldGuide: ReconIntelligencePack.lookupFieldGuide({ ...f, id, category: f.category, cwe: f.cwe, affectedUrl: f.affectedUrl || mainUrl })
      };
      normalizedItem.bountyTriage = BountyTriageFilter.classifyFinding(normalizedItem);
      return normalizedItem;
    });

    // Smart deduplication collapses repeated identical findings (e.g. 53x postMessage wildcard -> 1 with occurrences: 53)
    const dedupResult = FindingDeduplicator.deduplicate(rawStandardizedFindings);
    const standardizedFindings = dedupResult.findings;

    const bountyTriageStats = BountyTriageFilter.filter(standardizedFindings, 'ALL').stats;

    const confirmedFindings = standardizedFindings.filter(f => f.findingType === 'CONFIRMED' || f.isConfirmedExploit);
    const potentialFindings = standardizedFindings.filter(f => f.findingType === 'POTENTIAL' || f.isControlMissing);
    const informationalFindings = standardizedFindings.filter(f => f.severity === 'INFO' || f.findingType === 'INFORMATIONAL');

    // -------------------------------------------------------------
    // EVIDENCE CORRELATION & ATTACK PATH GRAPH
    // -------------------------------------------------------------
    const correlationReport = EvidenceCorrelator.correlate(standardizedFindings, {
      endpoints: endpointReport.endpoints,
      parameters: paramReport.parameters,
      csp: cspReport
    });

    // -------------------------------------------------------------
    // SARIF 2.1.0 COMPLIANT EXPORT
    // -------------------------------------------------------------
    const sarifReport = SarifGenerator.generate(standardizedFindings, { targetUrl: mainUrl });

    const resultReport = {
      state,
      assessmentState: state,
      score: boundedScore,
      scoreDisplay: `${boundedScore} / 100`,
      grade,
      isHttps,
      mainUrl,
      mainProtocol,
      postureSummary,
      summary: categorySummary,
      baseline: baselineSummary,
      disclaimer: 'Underweb performs passive defensive security analysis. Passive observations identify missing controls and exposed configurations; they do not equate to a complete penetration test.',
      categories: {
        transport: { score: transportScore, max: 25, status: isHttps ? 'PASS' : 'FAIL' },
        headers: { score: headersScore, max: 30, status: hasMainHeaders ? (headersScore >= 20 ? 'PASS' : 'WARN') : 'AWAITING_TELEMETRY' },
        mixedContent: { score: mixedScore, max: 15, status: activeMixedCount === 0 && passiveMixedCount === 0 ? 'PASS' : 'WARN', activeCount: activeMixedCount, passiveCount: passiveMixedCount },
        cookies: { score: cookieScore, max: 15, status: cookieScore >= 12 ? 'PASS' : 'WARN', totalCookies: rawCookies.length },
        isolation: { score: isolationScore, max: 15, status: isolationScore >= 12 ? 'PASS' : 'WARN' }
      },
      headers: headerReport,
      mixedContent: mixedReport,
      cors: corsReport,
      cookies: cookieReport,
      leaks,
      leakStats: {
        total: leaks.length,
        critical: criticalLeaks.length,
        high: highLeaks.length,
        hasLeaks: leaks.length > 0
      },
      routes: routeReport.routes,
      routeStats: routeReport.stats,
      tokens: jwtReport.tokens,
      sourceTree,
      dependencies: dependencyFindings,
      mediaExposure: mediaReport,
      exposedDocuments: mediaReport.exposedDocuments,
      presignedUrls: mediaReport.presignedUrls,
      parameters: paramReport.parameters,
      parameterMatrix: paramReport.matrix,
      parameterStats: paramReport.stats,
      domSinks: paramReport.domSinks,
      cspAnalysis: cspReport,
      domXss: { flows: xssFlows, findings: domXssFindings },
      postMessage: postMessageReport,
      openApi: openApiReport,
      graphql: graphqlReport,
      sri: sriReport,
      websocketInspector: wsReport,
      storageAudit: storageTokenReport,
      isolationMatrix: isolationReport,
      idorStudio: idorReport,
      fraudShield: fraudReport,
      jsAstAudit: jsAstReport,
      oauthAudit: oauthReport,
      swCacheAudit: swCacheReport,
      hydrationAudit: hydrationReport,
      cloudAssets: cloudReport,
      clickCausalChains: clickCausalReport,
      fingerprinting: fingerprintingReport,
      mediaHygiene: mediaHygieneReport,
      prototypePollution: protoReport,
      schemaProfiler: schemaProfilerReport,
      pageMetadata: pageMetadataReport,
      csrfAudit: csrfReport,
      domNavigation: domNavReport,
      aiSurface: aiSurfaceReport,
      ssrfSurface: ssrfReport,
      templateUpload: templateUploadReport,
      baasSurface: baasReport,
      templateAudit: templateReport,
      secListIntel,
      scopeAudit,
      bountyTriageStats,
      cspViolations: Array.isArray(runtime.cspViolations) ? runtime.cspViolations : [],
      runtimeBugs: runtimeBugReport,
      responseHygiene: responseHygieneReport,
      authCache: authCacheReport,
      wellKnown: wellKnownReport,
      thirdPartyRisk: thirdPartyRiskReport,
      browserPermissions: browserPermReport,
      linkIntegrity: linkIntegrityReport,
      apiHygiene: apiHygieneReport,
      contentExposure: contentExposureReport,
      rawFindingsCount: dedupResult.rawCount,
      collapsedDuplicatesCount: dedupResult.collapsedCount,
      bundleArtifactsCount: Array.isArray(runtime.bundleArtifacts) ? runtime.bundleArtifacts.length : 0,
      endpoints: endpointReport.endpoints,
      endpointStats: endpointReport.stats,
      sessionAnalysis: { cookies: sessionCookieAudit, urlSessionFindings },
      correlated: correlationReport,
      attackPaths: correlationReport.attackPaths,
      sarif: sarifReport,
      findings: standardizedFindings,
      findingStats: {
        confirmedCount: confirmedFindings.length,
        potentialCount: potentialFindings.length,
        infoCount: informationalFindings.length,
        unknownCount: 0
      },
      totalFindings: standardizedFindings.length
    };
    resultReport.auditFlow = AuditFlowTracker.evaluate(resultReport);
    resultReport.hardeningPack = HardeningPackGenerator.generate(resultReport, detectedTechs);
    resultReport.blastRadius = BlastRadiusCalculator.calculate(resultReport, sessionSnapshot, rawCookies);
    resultReport.compliance = ComplianceMatrix.evaluate(resultReport);
    resultReport.veteranChains = SeniorChainReasoner.synthesize(resultReport, sessionSnapshot, rawCookies);
    resultReport.sinkDefenseMatrix = ReconIntelligencePack.buildSinkDefenseMatrix(resultReport);
    resultReport.cliHandoff = ReconIntelligencePack.generateCliHandoff(sessionSnapshot, resultReport, rawScopeRules);
    resultReport.localLabBenchmark = LocalLabMode.evaluateLabBenchmark(sessionSnapshot, resultReport);
    return resultReport;
  }

  static _createInsufficientReport() {
    return {
      state: SECURITY_STATES.INSUFFICIENT_EVIDENCE,
      assessmentState: SECURITY_STATES.INSUFFICIENT_EVIDENCE,
      score: null,
      scoreDisplay: 'Not enough data',
      grade: 'N/A',
      isHttps: false,
      mainUrl: '',
      mainProtocol: '',
      postureSummary: 'Security Posture: Not enough data (Insufficient Telemetry)',
      disclaimer: 'Passive observation requires observed network telemetry and response headers. No telemetry has been recorded yet.',
      summary: {
        transportScore: 0,
        headerScore: 0,
        mixedContentScore: 0,
        cookieScore: 0,
        isolationScore: 0,
        totalDeductions: 0
      },
      baseline: {
        isHttps: false,
        cspActive: false,
        hstsActive: false,
        clickjackingProtected: false,
        nosniffActive: false,
        referrerPolicyActive: null
      },
      categories: {
        transport: { score: 0, max: 25, status: 'UNKNOWN' },
        headers: { score: 0, max: 30, status: 'UNKNOWN' },
        mixedContent: { score: 0, max: 15, status: 'UNKNOWN', activeCount: 0, passiveCount: 0 },
        cookies: { score: 0, max: 15, status: 'UNKNOWN', totalCookies: 0 },
        isolation: { score: 0, max: 15, status: 'UNKNOWN' }
      },
      headers: { hasObservedHeaders: false, findings: [] },
      mixedContent: [],
      cors: { issues: [] },
      cookies: { issues: [] },
      leaks: [],
      leakStats: { total: 0, critical: 0, high: 0, hasLeaks: false },
      routes: [],
      routeStats: { total: 0, adminCount: 0, authCount: 0, paymentCount: 0, debugCount: 0, apiCount: 0, publicCount: 0 },
      tokens: [],
      sourceTree: null,
      dependencies: [],
      mediaExposure: { exposedDocuments: [], presignedUrls: [], findings: [], stats: { totalDocuments: 0, totalPresigned: 0, longLivedCount: 0, expiredCount: 0 } },
      exposedDocuments: [],
      presignedUrls: [],
      parameters: [],
      parameterMatrix: {},
      parameterStats: { total: 0, idorCount: 0, ssrfCount: 0, authCount: 0, debugCount: 0, domSinkCount: 0 },
      domSinks: [],
      cspAnalysis: { hasPolicy: false, isEnforced: false, policyCount: 0, policies: [], findings: [], resilienceScore: 0 },
      domXss: { flows: [], findings: [] },
      postMessage: { findings: [], listeners: [], dispatches: [], iframes: [], stats: { listenersCount: 0, dispatchesCount: 0, wildcardCount: 0, iframesCount: 0 } },
      openApi: { spec: { paths: {} }, yaml: '', stats: { endpointCount: 0, operationCount: 0, host: '-' } },
      graphql: {
        operations: [],
        endpoints: [],
        stats: { totalOperations: 0, queryCount: 0, mutationCount: 0 },
        sdl: { sdl: '', typeCount: 0, fieldCount: 0, rootTypes: { Query: 0, Mutation: 0, Subscription: 0 }, endpoints: [] }
      },
      sri: { auditedResources: [], findings: [], stats: { total: 0, thirdPartyCount: 0, missingSriThirdPartyCount: 0 } },
      websocketInspector: { sockets: [], findings: [], stats: { total: 0, encryptedCount: 0, unencryptedCount: 0 } },
      storageAudit: { tokens: [], storageKeys: [], findings: [] },
      isolationMatrix: { isolation: {}, corsPolicies: [], findings: [] },
      idorStudio: { candidateEndpoints: [], stats: { totalCandidates: 0, mutatingCount: 0, sequentialIdCount: 0, highRiskCount: 0 }, findings: [], diffMatrix: [] },
      fraudShield: { riskLevel: 'SAFE', riskScore: 0, alerts: [], findings: [], stats: { alertsCount: 0, formsInspected: 0 } },
      jsAstAudit: { obfuscationHits: [], hiddenRoutes: [], lazyChunks: [], featureFlags: [], decodedStrings: [], taintFlows: [], astRuleHits: [], crossChunkSummary: { scriptsIndexed: 0, sanitizersCount: 0, sinksCount: 0, sourcesCount: 0, linkedSymbols: [] }, findings: [], stats: { scriptsAudited: 0, obfuscationCount: 0, hiddenRoutesCount: 0, lazyChunksCount: 0, featureFlagsCount: 0, taintFlowsCount: 0, astRuleHitsCount: 0, crossChunkLinkedCount: 0 } },
      oauthAudit: { flows: [], findings: [], stats: { flowsObserved: 0, missingPkceCount: 0, missingStateCount: 0, implicitLeakCount: 0 } },
      swCacheAudit: { serviceWorkers: [], cacheDiscrepancies: [], findings: [], stats: { serviceWorkersCount: 0, cacheDiscrepanciesCount: 0, cacheDeceptionRiskCount: 0 } },
      hydrationAudit: { leakedPaths: [], findings: [], stats: { storesInspected: 0, totalLeaks: 0 } },
      cloudAssets: { cloudBuckets: [], subdomains: [], webhooks: [], findings: [], stats: { bucketsCount: 0, subdomainsCount: 0, webhooksCount: 0 } },
      clickCausalChains: { chains: [], stats: { interactionsCount: 0, causalChainsCount: 0, correlatedApisCount: 0 } },
      fingerprinting: { riskLevel: 'NONE', score: 0, vectorsDetected: [], callCount: 0, findings: [] },
      mediaHygiene: { hygieneIssues: [], findings: [], stats: { issuesCount: 0, cacheExposureCount: 0, hotlinkRiskCount: 0, longTtlCount: 0, clientEntitlementCount: 0 } },
      prototypePollution: { urlVectors: [], mergeSinks: [], pollutedKeys: [], findings: [], stats: { urlVectorsCount: 0, mergeSinksCount: 0, pollutedKeysCount: 0 } },
      schemaProfiler: { excessiveExposures: [], stackTraces: [], graphqlHints: [], findings: [], stats: { responsesInspected: 0, excessiveExposureCount: 0, stackTraceCount: 0, graphqlHintsCount: 0 } },
      pageMetadata: { publicAttribution: [], commentLeaks: [], adminMetadataLeaks: [], findings: [], stats: { publicAuthorsCount: 0, commentLeaksCount: 0, adminExposureCount: 0 } },
      csrfAudit: { vulnerableForms: [], unprotectedMutations: [], weakSessionCookies: [], findings: [], stats: { formsAudited: 0, vulnerableFormsCount: 0, unprotectedMutationsCount: 0, weakSessionCookiesCount: 0 } },
      domNavigation: { tabnabbingLinks: [], clobberCandidates: [], redirectVectors: [], findings: [], stats: { tabnabbingCount: 0, clobberCount: 0, redirectVectorsCount: 0 } },
      aiSurface: { directProviderCalls: [], exposedPrompts: [], unsanitizedSinks: [], findings: [], stats: { directCallsCount: 0, exposedPromptsCount: 0, unsanitizedSinksCount: 0 } },
      ssrfSurface: { internalTargets: [], proxySurfaces: [], findings: [], stats: { internalTargetsCount: 0, proxySurfacesCount: 0 } },
      templateUpload: { templateSinks: [], cstiSurfaces: [], uploadRisks: [], findings: [], stats: { templateSinksCount: 0, cstiSurfacesCount: 0, uploadRisksCount: 0 } },
      baasSurface: { backends: [], privilegedLeaks: [], findings: [], stats: { backendsCount: 0, privilegedLeaksCount: 0 } },
      templateAudit: { matches: [], findings: [], stats: { templatesEvaluated: 0, builtinCount: 0, customCount: 0, matchedCount: 0, skippedActiveCount: 0 } },
      secListIntel: { hits: [], stats: { candidatesScanned: 0, hitsCount: 0, customWordsCount: 0 } },
      scopeAudit: { hasExplicitRules: false, defaultApex: '', inScopeCount: 0, outOfScopeCount: 0, inScopeUrls: [], outOfScopeUrls: [] },
      bountyTriageStats: { total: 0, tier1Count: 0, tier2Count: 0, tier3Count: 0 },
      sinkDefenseMatrix: [],
      cliHandoff: { domain: '-', urlsTxt: '', routesTxt: '', nucleiCmd: '', semgrepCmd: '', curlAuditCmd: '', stats: { urlsCount: 0, routesCount: 0 } },
      localLabBenchmark: { isLocalhost: false, appType: 'GENERIC_LOCALHOST', appLabel: 'Not Assessed', detectedCount: 0, totalChecks: 0, detectionRatePercent: 0, challenges: [] },
      cspViolations: [],
      runtimeBugs: {
        jsErrors: [], unhandledRejections: [], resourceErrors: [], consoleErrors: [], httpErrors: [], findings: [],
        stats: { totalBugs: 0, jsErrorCount: 0, rejectionCount: 0, brokenResourceCount: 0, danglingThirdPartyScriptCount: 0, consoleErrorCount: 0, consoleSensitiveCount: 0, http5xxCount: 0, http404Count: 0, httpAuthCount: 0, http429Count: 0, corsFailureCount: 0 }
      },
      responseHygiene: {
        wildcardPermissions: [], versionBanners: [], timingWildcards: [], unindexedSensitive: [], logoutNoClear: [], inlineSvgs: [], unsafeDownloads: [], findings: [],
        stats: { wildcardPermissionsCount: 0, versionBannersCount: 0, timingWildcardsCount: 0, unindexedSensitiveCount: 0, logoutNoClearCount: 0, inlineSvgsCount: 0, unsafeDownloadsCount: 0 }
      },
      authCache: {
        cacheableSensitive: [], corsMissingVaryOrigin: [], unsafeRedirects: [], basicAuthChallenges: [], cookiePrefixViolations: [], missingVaryCookie: [], findings: [],
        stats: { cacheableSensitiveCount: 0, corsMissingVaryOriginCount: 0, unsafeRedirectsCount: 0, basicAuthChallengesCount: 0, cookiePrefixViolationsCount: 0, missingVaryCookieCount: 0 }
      },
      wellKnown: {
        securityTxt: { observed: false, hasContact: false, expired: false, expiresAt: null },
        robotsSensitivePaths: [], manifestIssues: [], findings: [],
        stats: { securityTxtObserved: false, robotsSensitiveCount: 0, manifestIssuesCount: 0 }
      },
      thirdPartyRisk: {
        vendors: [], highestRiskVendor: null, findings: [],
        stats: { totalVendors: 0, highRiskCount: 0, mediumRiskCount: 0, lowRiskCount: 0 }
      },
      browserPermissions: {
        detectedApis: [], unrestrictedApis: [], findings: [],
        stats: { detectedCount: 0, unrestrictedCount: 0 }
      },
      linkIntegrity: {
        httpFormActions: [], externalBaseTags: [], insecureLinks: [], tabnabbingAnchors: [], javascriptUris: [], findings: [],
        stats: { httpFormActionsCount: 0, externalBaseTagsCount: 0, insecureLinksCount: 0, tabnabbingAnchorsCount: 0, javascriptUrisCount: 0 }
      },
      apiHygiene: {
        unboundedCollections: [], verboseErrorKeys: [], riskyMethods: [], jsonpEndpoints: [], findings: [],
        stats: { unboundedCollectionsCount: 0, verboseErrorKeysCount: 0, riskyMethodsCount: 0, jsonpEndpointsCount: 0 }
      },
      contentExposure: {
        emailCount: 0, maskedEmails: [], debugParams: [], commentHints: [], jsonLdPii: [], findings: [],
        stats: { emailCount: 0, debugParamsCount: 0, commentHintsCount: 0, jsonLdPiiCount: 0 }
      },
      rawFindingsCount: 0,
      collapsedDuplicatesCount: 0,
      bundleArtifactsCount: 0,
      veteranChains: [],
      hardeningPack: { platform: 'Nginx', filename: 'underweb-security-headers.conf', language: 'nginx', missingControls: [], content: '' },
      blastRadius: { blastScore: 0, riskTier: 'CONTAINED', cspWeakOrMissing: false, counts: { exposedCookies: 0, exposedStorageSecrets: 0, readableJwtsCount: 0, exposedHydrationSecrets: 0, exposedHydrationPii: 0, reachableMutations: 0 }, impactBullets: [] },
      compliance: { controls: [], passCount: 0, failCount: 0, compliancePercent: 0 },
      auditFlow: { stages: [], stats: { totalStages: 7, weakStagesCount: 0, cleanStagesCount: 7 } },
      endpoints: [],
      endpointStats: { total: 0, restCount: 0, graphqlCount: 0, websocketCount: 0, staticCount: 0 },
      sessionAnalysis: { cookies: { findings: [], stats: {} }, urlSessionFindings: [] },
      correlated: { findings: [], deduplicatedCount: 0, attackPaths: [] },
      attackPaths: [],
      sarif: { $schema: '', version: '2.1.0', runs: [] },
      findings: [],
      findingStats: { confirmedCount: 0, potentialCount: 0, infoCount: 0, unknownCount: 0 },
      totalFindings: 0
    };
  }
}
