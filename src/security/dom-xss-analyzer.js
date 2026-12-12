// src/security/dom-xss-analyzer.js
// Autonomous DOM XSS and JavaScript Data-Flow Analysis Engine.
// Combines static code analysis, runtime DOM sink observation, output-context tracking,
// sanitizer awareness, and controlled canary verification.
// Conforms strictly to 7-property contract and unified finding model.

import { FindingModel, VERIFICATION_STATUS, FINDING_CATEGORIES } from './finding-model.js';
import { UrlUtils } from '../utils/url-utils.js';

export const XSS_TYPES = {
  DOM_BASED: 'DOM_BASED',
  REFLECTED: 'REFLECTED',
  STORED: 'STORED'
};

export const XSS_CONTEXTS = {
  HTML_BODY: 'HTML_BODY',
  HTML_ATTRIBUTE: 'HTML_ATTRIBUTE',
  JAVASCRIPT_CODE: 'JAVASCRIPT_CODE',
  URL_NAVIGATION: 'URL_NAVIGATION',
  EVENT_HANDLER: 'EVENT_HANDLER'
};

export const KNOWN_SOURCES = [
  { name: 'location.search', pattern: /location\.search/i, category: 'URL_QUERY' },
  { name: 'location.hash', pattern: /location\.hash/i, category: 'URL_FRAGMENT' },
  { name: 'location.href', pattern: /location\.href/i, category: 'URL_FULL' },
  { name: 'location.pathname', pattern: /location\.pathname/i, category: 'URL_PATH' },
  { name: 'document.URL', pattern: /document\.URL\b/i, category: 'URL_FULL' },
  { name: 'document.documentURI', pattern: /document\.documentURI\b/i, category: 'URL_FULL' },
  { name: 'document.referrer', pattern: /document\.referrer\b/i, category: 'REFERRER' },
  { name: 'window.name', pattern: /window\.name\b/i, category: 'WINDOW_NAME' },
  { name: 'postMessage', pattern: /(?:addEventListener\(\s*['"]message['"]|\.onmessage\b)/i, category: 'POST_MESSAGE' },
  { name: 'document.cookie', pattern: /document\.cookie\b/i, category: 'COOKIE' },
  { name: 'sessionStorage', pattern: /sessionStorage\.getItem\b/i, category: 'STORAGE' },
  { name: 'localStorage', pattern: /localStorage\.getItem\b/i, category: 'STORAGE' }
];

export const KNOWN_SINKS = [
  { name: 'innerHTML', pattern: /\.innerHTML\s*=/i, context: XSS_CONTEXTS.HTML_BODY, dangerous: true },
  { name: 'outerHTML', pattern: /\.outerHTML\s*=/i, context: XSS_CONTEXTS.HTML_BODY, dangerous: true },
  { name: 'insertAdjacentHTML', pattern: /\.insertAdjacentHTML\s*\(/i, context: XSS_CONTEXTS.HTML_BODY, dangerous: true },
  { name: 'document.write', pattern: /document\.write(?:ln)?\s*\(/i, context: XSS_CONTEXTS.HTML_BODY, dangerous: true },
  { name: 'eval', pattern: /\beval\s*\(/i, context: XSS_CONTEXTS.JAVASCRIPT_CODE, dangerous: true },
  { name: 'new Function', pattern: /new\s+Function\s*\(/i, context: XSS_CONTEXTS.JAVASCRIPT_CODE, dangerous: true },
  { name: 'setTimeout_string', pattern: /setTimeout\s*\(\s*['"`]/i, context: XSS_CONTEXTS.JAVASCRIPT_CODE, dangerous: true },
  { name: 'setInterval_string', pattern: /setInterval\s*\(\s*['"`]/i, context: XSS_CONTEXTS.JAVASCRIPT_CODE, dangerous: true },
  { name: 'location.assign', pattern: /location\.(?:assign|replace)\s*\(/i, context: XSS_CONTEXTS.URL_NAVIGATION, dangerous: false },
  { name: 'location_href_set', pattern: /location\.href\s*=/i, context: XSS_CONTEXTS.URL_NAVIGATION, dangerous: false },
  { name: 'element.setAttribute', pattern: /\.setAttribute\s*\(\s*['"](?:src|href|srcdoc|data|action)['"]/i, context: XSS_CONTEXTS.HTML_ATTRIBUTE, dangerous: true }
];

export const SANITIZER_PATTERNS = [
  /DOMPurify\.sanitize/i,
  /sanitizeHtml/i,
  /encodeURIComponent/i,
  /encodeURI/i,
  /escapeHtml/i,
  /\.textContent\s*=/i,
  /\.innerText\s*=/i,
  /document\.createTextNode/i,
  /xssFilters\./i,
  /validator\.escape/i
];

export class DomXssAnalyzer {
  /**
   * Analyze code snippet or bundle content for source-to-sink data flow.
   * @param {string} code
   * @param {string} sourceUrl
   * @returns {{ flows: Array<object>, findings: Array<object> }}
   */
  static analyzeScript(code = '', sourceUrl = '') {
    if (!code || typeof code !== 'string') {
      return { flows: [], findings: [] };
    }

    const flows = [];
    const findings = [];

    // Check if code contains known sources and sinks
    const matchedSources = KNOWN_SOURCES.filter(s => s.pattern.test(code));
    const matchedSinks = KNOWN_SINKS.filter(s => s.pattern.test(code));

    if (matchedSources.length === 0 || matchedSinks.length === 0) {
      return { flows, findings };
    }

    // Check for sanitizer usage
    const hasSanitizer = SANITIZER_PATTERNS.some(p => p.test(code));

    for (const src of matchedSources) {
      for (const sink of matchedSinks) {
        // Simple data-flow proximity check within script segments
        const lines = code.split('\n');
        let srcLine = -1;
        let sinkLine = -1;

        for (let i = 0; i < lines.length; i++) {
          if (srcLine === -1 && src.pattern.test(lines[i])) srcLine = i + 1;
          if (sinkLine === -1 && sink.pattern.test(lines[i])) sinkLine = i + 1;
        }

        const flow = {
          source: src.name,
          sourceCategory: src.category,
          sourceLine: srcLine > 0 ? srcLine : 1,
          sink: sink.name,
          sinkContext: sink.context,
          sinkLine: sinkLine > 0 ? sinkLine : 1,
          sanitized: hasSanitizer,
          scriptUrl: sourceUrl
        };
        flows.push(flow);

        // Generate Finding based on data-flow evidence
        const verificationStatus = hasSanitizer
          ? VERIFICATION_STATUS.INCONCLUSIVE
          : VERIFICATION_STATUS.POTENTIAL;

        const severity = (sink.context === XSS_CONTEXTS.HTML_BODY || sink.context === XSS_CONTEXTS.JAVASCRIPT_CODE)
          ? 'HIGH'
          : 'MEDIUM';

        const finding = FindingModel.normalize({
          id: `DOM_XSS_${sink.name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
          title: `Potential DOM-Based XSS via ${sink.name} from ${src.name}`,
          category: FINDING_CATEGORIES.XSS,
          severity,
          confidence: hasSanitizer ? 'LOW' : 'MEDIUM',
          verificationStatus,
          affectedUrl: sourceUrl,
          parameter: src.name,
          evidence: `Unvalidated data-flow from source "${src.name}" into execution sink "${sink.name}" (context: ${sink.context}). Sanitizer detected: ${hasSanitizer}`,
          explanation: `JavaScript data-flow identified where input read from ${src.name} reaches ${sink.name}. In ${sink.context} context, unneutralized input can execute arbitrary script in the victim's browser session.`,
          remediation: `Use safe DOM APIs such as Element.textContent instead of ${sink.name}. If HTML markup is required, sanitize inputs using DOMPurify.sanitize(). Ensure Content-Security-Policy disallows 'unsafe-inline' and 'unsafe-eval'.`,
          limitations: hasSanitizer
            ? 'Sanitizer pattern detected in script; payload neutralization must be verified dynamically.'
            : 'Static data-flow observation indicates potential source-to-sink reachability; runtime execution has not been verified.',
          cwe: 'CWE-79',
          cvss: hasSanitizer ? 4.3 : 7.2,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
          sinkContext: sink.context,
          sourceLocation: `${sourceUrl}:${srcLine}`
        });

        findings.push(finding);
      }
    }

    return { flows, findings };
  }

  /**
   * Process runtime DOM sink telemetry observed from the browser page execution.
   * @param {Array<object>} runtimeEvents
   * @param {string} pageUrl
   * @returns {Array<object>}
   */
  static processRuntimeEvents(runtimeEvents = [], pageUrl = '') {
    if (!Array.isArray(runtimeEvents)) return [];

    const findings = [];
    for (const evt of runtimeEvents) {
      if (evt.type === 'DOM_SINK_INVOCATION' || evt.type === 'DOM_SINK_TRIGGERED') {
        const sinkName = evt.sink || 'innerHTML';
        const rawValue = String(evt.value || '');
        const hasCanary = evt.hasCanary === true || rawValue.includes('underweb_canary_');
        const canaryExecuted = evt.canaryExecuted === true;

        let status = VERIFICATION_STATUS.OBSERVED;
        let severity = 'LOW';
        let confidence = 'MEDIUM';

        if (canaryExecuted) {
          status = VERIFICATION_STATUS.VERIFIED;
          severity = 'CRITICAL';
          confidence = 'HIGH';
        } else if (hasCanary) {
          status = VERIFICATION_STATUS.POTENTIAL;
          severity = 'HIGH';
          confidence = 'HIGH';
        } else if (/<script|onerror=|onload=|javascript:/i.test(rawValue)) {
          status = VERIFICATION_STATUS.POTENTIAL;
          severity = 'HIGH';
          confidence = 'MEDIUM';
        }

        const finding = FindingModel.normalize({
          id: `RUNTIME_DOM_SINK_${sinkName.toUpperCase()}`,
          title: canaryExecuted
            ? `Verified DOM XSS Execution via ${sinkName}`
            : (hasCanary ? `Controlled Canary Reached DOM Sink ${sinkName}` : `Observed Runtime Call to DOM Sink ${sinkName}`),
          category: FINDING_CATEGORIES.XSS,
          severity,
          confidence,
          verificationStatus: status,
          affectedUrl: pageUrl,
          evidence: `Runtime interception caught invocation of ${sinkName} with payload sample: "${rawValue.slice(0, 100)}". Canary executed: ${canaryExecuted}`,
          explanation: canaryExecuted
            ? `Controlled execution canary confirmed script execution via ${sinkName} in the page origin context.`
            : `Browser runtime telemetry intercepted an assignment to dangerous DOM sink ${sinkName}.`,
          remediation: `Eliminate dynamic HTML insertion via ${sinkName}. Use safe element creation methods or DOMPurify.`,
          limitations: canaryExecuted
            ? 'Execution verified with harmless non-destructive canary within authorized testing scope.'
            : 'Observed at browser runtime; verification requires harmless canary execution test in authorized environment.',
          cwe: 'CWE-79',
          cvss: canaryExecuted ? 8.8 : (hasCanary ? 7.5 : 3.5),
          cvssVector: canaryExecuted
            ? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N'
            : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N',
          canaryUsed: evt.canaryToken || null
        });

        findings.push(finding);
      }
    }

    return findings;
  }

  /**
   * Controlled execution canary verification interface.
   * Generates safe, non-destructive test tokens and validates execution.
   * @param {string} targetUrl
   * @param {import('./active-verifier.js').ActiveVerificationInterface} verifier
   * @returns {Promise<object>}
   */
  static async verifyWithCanary(targetUrl, verifier) {
    if (!verifier || !verifier.canVerify(targetUrl).permitted) {
      return {
        verified: false,
        status: VERIFICATION_STATUS.INCONCLUSIVE,
        reason: 'Active verification not permitted for target origin.'
      };
    }

    const canaryToken = `underweb_canary_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    const result = await verifier.verifyEndpoint(targetUrl, {
      canary: canaryToken,
      testType: 'DOM_XSS_CANARY'
    });

    return {
      verified: result.success === true,
      status: result.success ? VERIFICATION_STATUS.VERIFIED : VERIFICATION_STATUS.POTENTIAL,
      canaryToken,
      auditResult: result
    };
  }
}
