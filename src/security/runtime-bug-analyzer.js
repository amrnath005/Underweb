// src/security/runtime-bug-analyzer.js
// Passive Runtime Bug, Error, Broken-Asset & Failed-HTTP Diagnostics Engine.
// Inspects uncaught JS exceptions, unhandled Promise rejections, broken DOM resource loads
// (including dangling third-party script hygiene), console.error leaks, and HTTP 4xx/5xx/CORS failures.
// Zero network probing or mutation — purely analyzes captured session telemetry.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

const CONSOLE_SENSITIVE_RE = /\b(api[_-]?key|secret|token|bearer\s+[a-z0-9._-]+|password|passwd|authorization|private[_-]?key|connection\s+string|sk_live_|ghp_|aiza|akia)\b/i;
const STACK_PATH_RE = /(?:\/(?:home|var|srv|app|Users|opt|etc)\/[^\s):]+|[A-Z]:\\[^\s):]+|at\s+[^\s]+\s+\([^)]+:\d+:\d+\))/i;

export class RuntimeBugAnalyzer {
  /**
   * Analyze live client runtime errors, broken resources, console leaks, and HTTP 4xx/5xx failures.
   * @param {object} [sessionSnapshot={}]
   * @returns {object} { jsErrors, unhandledRejections, resourceErrors, consoleErrors, httpErrors, findings, stats }
   */
  static analyze(sessionSnapshot = {}) {
    const rt = (sessionSnapshot && sessionSnapshot.runtime) || {};
    const requests = Array.isArray(sessionSnapshot && sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const apis = Array.isArray(rt.apis) ? rt.apis : [];
    const mainUrl = (sessionSnapshot && sessionSnapshot.url) || '';

    const jsErrors = Array.isArray(rt.jsErrors) ? rt.jsErrors.filter(Boolean) : [];
    const unhandledRejections = Array.isArray(rt.unhandledRejections) ? rt.unhandledRejections.filter(Boolean) : [];
    const resourceErrors = Array.isArray(rt.resourceErrors) ? rt.resourceErrors.filter(Boolean) : [];
    const consoleErrors = Array.isArray(rt.consoleErrors) ? rt.consoleErrors.filter(Boolean) : [];

    const httpErrors = [];
    const seenHttp = new Set();
    const recordHttp = (entry) => {
      const url = String(entry.url || '');
      const status = Number(entry.status);
      if (!url || !Number.isFinite(status)) return;
      if (status !== 0 && status < 400) return;
      const key = `${entry.method || 'GET'}:${status}:${url.split('?')[0]}`;
      if (seenHttp.has(key)) return;
      seenHttp.add(key);
      httpErrors.push({
        method: String(entry.method || 'GET').toUpperCase(),
        status,
        url,
        type: entry.type || 'fetch',
        snippet: String(entry.body || entry.response || '').slice(0, 180).replace(/\s+/g, ' ').trim()
      });
    };

    for (const r of requests) {
      if (r && r.url && (r.status >= 400 || r.status === 0)) {
        recordHttp({ url: r.url, method: r.method, status: r.status, type: r.type, body: r.responseBody });
      }
    }
    for (const a of apis) {
      if (a && a.url && (a.status >= 400 || a.status === 0)) {
        recordHttp({ url: a.url, method: a.method, status: a.status, type: 'api', body: a.response });
      }
    }

    const http5xx = httpErrors.filter(e => e.status >= 500);
    const http404 = httpErrors.filter(e => e.status === 404);
    const httpAuth = httpErrors.filter(e => e.status === 401 || e.status === 403);
    const http429 = httpErrors.filter(e => e.status === 429);
    const corsFailures = httpErrors.filter(e => e.status === 0);

    const brokenScripts = resourceErrors.filter(e => e.tag === 'script' || e.tag === 'link');
    const danglingThirdPartyScripts = resourceErrors.filter(e => e.tag === 'script' && e.isThirdParty);
    const sensitiveConsoleLogs = consoleErrors.filter(e => CONSOLE_SENSITIVE_RE.test(e.message || '') || STACK_PATH_RE.test(e.message || ''));

    const findings = [];

    // 1. HTTP 5xx Server Crashes
    if (http5xx.length > 0) {
      const sample = http5xx[0];
      const hasStackLeak = http5xx.some(e => STACK_PATH_RE.test(e.snippet));
      findings.push(FindingModel.normalize({
        id: 'HTTP_SERVER_5XX_ERROR',
        title: `Server Crash / HTTP ${sample.status} Error Observed (${http5xx.length} endpoint${http5xx.length === 1 ? '' : 's'})`,
        category: FINDING_CATEGORIES.ENDPOINT,
        severity: hasStackLeak ? SEVERITY_LEVELS.HIGH : SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: sample.url,
        parameter: `${sample.method} ${sample.status}`,
        evidence: http5xx.slice(0, 4).map(e => `${e.status} ${e.method} ${e.url}${e.snippet ? ` — "${e.snippet.slice(0, 80)}"` : ''}`).join(' | '),
        explanation: hasStackLeak
          ? `Server returned HTTP ${sample.status} along with internal error/path details in the response body (CWE-209 / CWE-755).`
          : `Application triggered ${http5xx.length} server-side error response(s) (HTTP 5xx), indicating unhandled backend exceptions or unstable dependencies (CWE-755).`,
        impact: 'Unhandled 5xx crashes disrupt availability and frequently disclose database errors, framework stack traces, or hidden logic clues when triggered during normal or malformed requests.',
        remediation: 'Add centralized error-handling middleware that logs full stack traces server-side with a correlation ID and returns generic JSON error responses (no stack traces or SQL text) to browsers.',
        limitations: 'Observed passively from HTTP responses during normal page browsing; does not actively send malformed fuzz inputs.',
        cwe: hasStackLeak ? 'CWE-209' : 'CWE-755',
        cvss: hasStackLeak ? 6.5 : 4.3,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    // 2. Dangling / Failed Third-Party Script Loads (Supply Chain / Takeover Hygiene)
    if (danglingThirdPartyScripts.length > 0) {
      const sample = danglingThirdPartyScripts[0];
      findings.push(FindingModel.normalize({
        id: 'RUNTIME_DANGLING_THIRD_PARTY_SCRIPT',
        title: `Broken Third-Party <script> Failed to Load (${danglingThirdPartyScripts.length})`,
        category: FINDING_CATEGORIES.DEPENDENCY,
        severity: SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: sample.url,
        parameter: '<script src>',
        evidence: danglingThirdPartyScripts.slice(0, 4).map(s => s.url).join(' | '),
        explanation: `A third-party JavaScript resource failed to load (${sample.url}). Broken external script references can indicate dead CDNs, misconfigured domains, or abandoned vendor hosts (CWE-829).`,
        impact: 'If an external domain referenced inside <script src> expires or is unclaimed, an attacker can register it and serve arbitrary JavaScript with full access to every visitor’s session (supply-chain takeover).',
        remediation: 'Remove dead <script> tags immediately, self-host critical dependencies, or verify ownership and enforce Subresource Integrity (SRI) hashes plus strict Content-Security-Policy.',
        limitations: 'Browser load failure can also happen due to ad-blockers, VPNs, or temporary CDN outages; manually check DNS/HTTP status of the host before remediation.',
        cwe: 'CWE-829',
        cvss: 7.4,
        findingType: 'POTENTIAL',
        isControlMissing: true
      }));
    }

    // 3. Uncaught JavaScript Runtime Exceptions
    if (jsErrors.length > 0) {
      const sample = jsErrors[0];
      const hasStackLeak = jsErrors.some(e => STACK_PATH_RE.test(e.stack || ''));
      findings.push(FindingModel.normalize({
        id: 'RUNTIME_JS_EXCEPTION',
        title: `Uncaught JavaScript Exception (${jsErrors.length} error${jsErrors.length === 1 ? '' : 's'}): ${sample.name || 'Error'}`,
        category: FINDING_CATEGORIES.ENDPOINT,
        severity: hasStackLeak ? SEVERITY_LEVELS.MEDIUM : SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: sample.filename || mainUrl,
        parameter: `${sample.name || 'Error'} (line ${sample.lineno || 0}:${sample.colno || 0})`,
        evidence: jsErrors.slice(0, 3).map(e => `${e.name || 'Error'}: ${e.message} [${e.filename || 'inline'}:${e.lineno || 0}:${e.colno || 0}]`).join(' | '),
        explanation: `Runtime client-side JavaScript threw ${jsErrors.length} uncaught exception(s). Exceptions reveal internal bundle structure, function names, and broken logic paths (CWE-755).`,
        impact: 'Crashed client logic can break UI security checks, skip client-side validation/consent gates, leave sensitive state stuck in memory, and expose internal code details via stack traces.',
        remediation: 'Wrap async/UI boundaries in proper try/catch and React/Vue Error Boundaries, fix null/undefined checks at the reported file and line, and monitor production errors via Sentry or server logs without printing raw stacks to users.',
        limitations: 'Captured passively from window error events; minified bundle positions map to original code when source maps are available locally.',
        cwe: 'CWE-755',
        cvss: hasStackLeak ? 4.3 : 3.1,
        line: Number(sample.lineno || 1),
        column: Number(sample.colno || 1),
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    // 4. Unhandled Promise Rejections
    if (unhandledRejections.length > 0) {
      const sample = unhandledRejections[0];
      const hasSensitive = unhandledRejections.some(e => CONSOLE_SENSITIVE_RE.test(`${e.message} ${e.stack}`) || STACK_PATH_RE.test(e.stack || ''));
      findings.push(FindingModel.normalize({
        id: 'RUNTIME_UNHANDLED_REJECTION',
        title: `Unhandled Async Promise Rejection (${unhandledRejections.length})`,
        category: FINDING_CATEGORIES.ENDPOINT,
        severity: hasSensitive ? SEVERITY_LEVELS.MEDIUM : SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: sample.pageUrl || mainUrl,
        parameter: sample.name || 'PromiseRejection',
        evidence: unhandledRejections.slice(0, 3).map(e => `${e.name || 'Rejection'}: ${e.message}`).join(' | '),
        explanation: `An asynchronous fetch/Promise failed without a .catch() or try/catch handler (${sample.message}).`,
        impact: 'Unhandled rejections leave the app in half-updated error states, may leak internal API routes or rejection payloads in DevTools, and silently break auth refresh or payment flows.',
        remediation: 'Add try/catch around all await calls and .catch() handlers on Promises, verify error objects are sanitized before displaying, and log telemetry server-side.',
        limitations: 'Captured passively from window unhandledrejection events during page execution.',
        cwe: 'CWE-755',
        cvss: hasSensitive ? 4.8 : 2.7,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    // 5. Console.error Secret / Stack / Debug Leak
    if (sensitiveConsoleLogs.length > 0) {
      const sample = sensitiveConsoleLogs[0];
      // Redact obvious secret-looking tokens before putting into evidence
      const safeSample = String(sample.message || '')
        .replace(/(Bearer\s+)[A-Za-z0-9._-]+/gi, '$1[REDACTED]')
        .replace(/(sk_live_|ghp_|AIza|AKIA)[A-Za-z0-9_-]{8,}/g, '$1[REDACTED]');
      findings.push(FindingModel.normalize({
        id: 'RUNTIME_CONSOLE_SECRET_OR_DEBUG_LEAK',
        title: `Sensitive Detail or Stack Path Logged to Browser console.error (${sensitiveConsoleLogs.length})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: sample.pageUrl || mainUrl,
        parameter: 'console.error',
        evidence: safeSample.slice(0, 180),
        explanation: 'Production code writes error details referencing credentials, tokens, or internal filesystem paths directly to browser console.error.',
        impact: 'Anyone opening DevTools (or malicious browser extensions reading console output) can inspect leaked API keys, bearer headers, internal file layout, and debug context.',
        remediation: 'Strip debug console.error/console.log calls in production builds (e.g., bundler drop_console or structured logger), never log tokens/headers, and route diagnostics to protected server telemetry.',
        limitations: 'Observed in runtime console.error arguments; token values are redacted automatically.',
        cwe: 'CWE-532',
        cvss: 5.3,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    // 6. Broken First-Party Assets / 404 API Routes
    const brokenFirstParty = http404.concat(resourceErrors.filter(e => !e.isThirdParty).map(e => ({
      method: 'GET', status: 404, url: e.url, type: e.tag
    })));
    if (brokenFirstParty.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'RUNTIME_BROKEN_ASSETS_404',
        title: `Broken Routes / Missing Assets (HTTP 404, ${brokenFirstParty.length} observed)`,
        category: FINDING_CATEGORIES.ENDPOINT,
        severity: SEVERITY_LEVELS.INFO,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: brokenFirstParty[0].url,
        parameter: 'HTTP 404',
        evidence: brokenFirstParty.slice(0, 4).map(e => `${e.url} (${e.type || 'resource'})`).join(' | '),
        explanation: `The page requested ${brokenFirstParty.length} resource(s) or API path(s) that returned 404 or failed to load, signaling stale frontend routes or broken deploys.`,
        impact: 'Broken assets degrade user trust, reveal legacy API route names or removed filenames, and can indicate partial deployments where old and new bundle versions mismatch.',
        remediation: 'Update stale links/imports, clean up obsolete API calls in frontend builds, and verify deployment cache invalidation.',
        limitations: 'Includes any 404 observed during normal browsing; optional resources like favicons may appear harmlessly.',
        cwe: 'CWE-200',
        cvss: 0,
        findingType: 'INFORMATIONAL',
        isControlMissing: false
      }));
    }

    // 7. Auth (401/403) / CORS-Blocked Network Failures (status 0)
    if (corsFailures.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'RUNTIME_NETWORK_CORS_FAILURE',
        title: `Blocked / Failed Cross-Origin Network Request (${corsFailures.length})`,
        category: FINDING_CATEGORIES.CORS,
        severity: SEVERITY_LEVELS.INFO,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: corsFailures[0].url,
        parameter: 'status=0',
        evidence: corsFailures.slice(0, 4).map(e => `${e.method} ${e.url}`).join(' | '),
        explanation: `Observed ${corsFailures.length} request(s) aborted with HTTP status 0 (commonly CORS policy mismatch, CSP connect-src block, DNS failure, or aborted fetch).`,
        impact: 'Broken CORS/connect-src configuration causes silent feature outages and may push developers toward overly permissive fixes like Access-Control-Allow-Origin: *.',
        remediation: 'Check DevTools Network/Console for the exact block reason and configure an explicit origin allowlist rather than wildcards.',
        limitations: 'Browser status 0 can also be triggered by user navigation cancellation or privacy extensions.',
        cwe: 'CWE-346',
        cvss: 0,
        findingType: 'INFORMATIONAL',
        isControlMissing: false
      }));
    }

    return {
      jsErrors,
      unhandledRejections,
      resourceErrors,
      consoleErrors,
      httpErrors,
      findings,
      stats: {
        totalBugs: jsErrors.length + unhandledRejections.length + brokenScripts.length + http5xx.length + sensitiveConsoleLogs.length,
        jsErrorCount: jsErrors.length,
        rejectionCount: unhandledRejections.length,
        brokenResourceCount: resourceErrors.length,
        danglingThirdPartyScriptCount: danglingThirdPartyScripts.length,
        consoleErrorCount: consoleErrors.length,
        consoleSensitiveCount: sensitiveConsoleLogs.length,
        http5xxCount: http5xx.length,
        http404Count: http404.length,
        httpAuthCount: httpAuth.length,
        http429Count: http429.length,
        corsFailureCount: corsFailures.length
      }
    };
  }
}
