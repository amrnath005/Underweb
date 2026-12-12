// src/security/postmessage-analyzer.js
// Audits Cross-Window PostMessage communication and listener hygiene.
// Identifies:
// 1. Missing or flawed origin checks on message event listeners (broken regexes, .includes() traps, lack of checks).
// 2. Dangerous DOM sink usage from untrusted message payloads (innerHTML, eval, location.href, document.write).
// 3. Outbound postMessage calls dispatching sensitive data with wildcard '*' targetOrigin.
// 4. Iframe sandbox posture and permission combinations (missing sandbox, allow-scripts + allow-same-origin).
// Strictly conforms to Underweb's 7-property contract, CVSS v3.1 scoring, and CWE standards.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

export const RISK_LEVELS = {
  CRITICAL: 'CRITICAL',
  HIGH: 'HIGH',
  MEDIUM: 'MEDIUM',
  LOW: 'LOW',
  SAFE: 'SAFE'
};

export class PostMessageAnalyzer {
  /**
   * Audit postMessage listeners, outbound dispatches, and iframe security configurations.
   * @param {object} sessionSnapshot
   * @returns {object} Analysis result { findings, listeners, dispatches, iframes, summary }
   */
  static analyze(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://unknown.target/';
    const runtime = sessionSnapshot.runtime || {};
    const messageListeners = Array.isArray(runtime.messageListeners) ? runtime.messageListeners : [];
    const postMessages = Array.isArray(runtime.postMessages) ? runtime.postMessages : [];
    const domMetrics = runtime.domMetrics || {};
    const iframes = Array.isArray(domMetrics.iframes) ? domMetrics.iframes : [];

    const auditedListeners = [];
    const auditedDispatches = [];
    const auditedIframes = [];

    // =========================================================================
    // 1. Audit Message Event Listeners (Inbound Receiver Hygiene)
    // =========================================================================
    for (let i = 0; i < messageListeners.length; i++) {
      const listener = messageListeners[i];
      const snippet = listener.handlerSnippet || '';
      const audit = this.evaluateListenerSecurity(snippet, listener);

      auditedListeners.push({
        id: `LISTENER_${i + 1}`,
        snippet: snippet.slice(0, 160),
        hasOriginCheck: audit.hasOriginCheck,
        originCheckType: audit.originCheckType,
        risk: audit.risk,
        flaws: audit.flaws,
        taintedSinks: audit.taintedSinks
      });

      // Finding: Missing Origin Check
      if (!audit.hasOriginCheck) {
        findings.push(FindingModel.normalize({
          id: `POSTMESSAGE_MISSING_ORIGIN_CHECK_${i + 1}`,
          title: 'Missing Origin Verification in Message Listener',
          category: FINDING_CATEGORIES.POSTMESSAGE,
          severity: audit.taintedSinks.length > 0 ? SEVERITY_LEVELS.HIGH : SEVERITY_LEVELS.MEDIUM,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: targetUrl,
          evidence: `Window message listener handler does not inspect event.origin:\n${snippet.slice(0, 140)}...`,
          explanation: 'The window.addEventListener("message", ...) handler processes incoming messages from any origin without validating event.origin. Malicious third-party origins or embedded iframes can post arbitrary messages to trigger unauthorized client actions or state changes.',
          remediation: 'Always verify event.origin explicitly against an allowlist before processing message data: if (event.origin !== "https://trusted.example.com") return;',
          limitations: 'Static inspection of handler source. If origin validation is delegated to a separate helper function not captured in the snippet, this finding may be a potential risk rather than a confirmed exploit.',
          cwe: 'CWE-345',
          cvss: audit.taintedSinks.length > 0 ? 7.4 : 5.3,
          cvssVector: audit.taintedSinks.length > 0 ? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N'
        }));
      }

      // Finding: Flawed / Bypassable Regex Origin Validation
      for (const flaw of audit.flaws) {
        findings.push(FindingModel.normalize({
          id: `POSTMESSAGE_FLAWED_ORIGIN_VALIDATION_${flaw.code}_${i + 1}`,
          title: `Flawed Origin Validation in Message Listener (${flaw.title})`,
          category: FINDING_CATEGORIES.POSTMESSAGE,
          severity: SEVERITY_LEVELS.HIGH,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: targetUrl,
          evidence: `Vulnerable origin validation pattern detected: "${flaw.patternSnippet}". ${flaw.description}`,
          explanation: `The message event handler attempts to validate event.origin, but uses a flawed matching mechanism. ${flaw.explanation}`,
          remediation: flaw.remediation,
          limitations: 'Demonstrates regex or string comparison weakness in the observed snippet; requires an attacker to register the matching bypass domain.',
          cwe: 'CWE-20',
          cvss: 7.1,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N'
        }));
      }

      // Finding: Direct Tainted Sink in Message Listener
      if (audit.taintedSinks.length > 0 && !audit.hasOriginCheck) {
        for (const sink of audit.taintedSinks) {
          findings.push(FindingModel.normalize({
            id: `POSTMESSAGE_TAINTED_SINK_${sink.toUpperCase()}_${i + 1}`,
            title: `Untrusted PostMessage Data Flows to DOM Sink (${sink})`,
            category: FINDING_CATEGORIES.XSS,
            severity: SEVERITY_LEVELS.CRITICAL,
            confidence: CONFIDENCE_LEVELS.HIGH,
            verificationStatus: VERIFICATION_STATUS.POTENTIAL,
            affectedUrl: targetUrl,
            evidence: `Untrusted postMessage payload flows into dangerous sink "${sink}" without origin verification in handler.`,
            explanation: `Incoming message event data is passed directly into a dangerous DOM or execution sink (${sink}). Because event.origin is not verified, an external attacker embedding or opening this window can achieve arbitrary DOM XSS or script execution.`,
            remediation: `Implement strict event.origin validation and sanitize data before passing to ${sink}. Use safe APIs such as textContent instead of innerHTML.`,
            limitations: 'Static taint indication in observed handler snippet.',
            cwe: 'CWE-79',
            cvss: 8.8,
            cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N'
          }));
        }
      }
    }

    // =========================================================================
    // 2. Audit Outbound PostMessage Dispatches (Sender Hygiene)
    // =========================================================================
    for (let i = 0; i < postMessages.length; i++) {
      const dispatch = postMessages[i];
      const isWildcard = dispatch.isWildcard || dispatch.targetOrigin === '*';
      const preview = dispatch.payloadPreview || '';
      const containsSensitive = /token|auth|key|secret|password|bearer|session/i.test(preview);

      auditedDispatches.push({
        id: `DISPATCH_${i + 1}`,
        targetOrigin: dispatch.targetOrigin,
        isWildcard,
        containsSensitiveData: containsSensitive,
        preview: preview.slice(0, 100),
        timestamp: dispatch.timestamp
      });

      if (isWildcard && containsSensitive) {
        findings.push(FindingModel.normalize({
          id: `POSTMESSAGE_SENSITIVE_DATA_WILDCARD_${i + 1}`,
          title: 'Sensitive Data Transmitted via Wildcard postMessage',
          category: FINDING_CATEGORIES.POSTMESSAGE,
          severity: SEVERITY_LEVELS.HIGH,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: targetUrl,
          evidence: `window.postMessage dispatched with targetOrigin: "*" containing sensitive fields: ${preview.slice(0, 100)}`,
          explanation: 'When dispatching postMessage with targetOrigin set to "*", any window or iframe (including malicious third-party frames) can intercept the message. Broadcasting tokens or credentials over wildcard postMessage exposes them to interception.',
          remediation: 'Always designate the exact expected recipient origin as the targetOrigin parameter: window.postMessage(data, "https://recipient.example.com"). Never use "*".',
          limitations: 'Detected through runtime postMessage parameter interception.',
          cwe: 'CWE-200',
          cvss: 6.5,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N'
        }));
      } else if (isWildcard) {
        findings.push(FindingModel.normalize({
          id: `POSTMESSAGE_WILDCARD_TARGET_ORIGIN_${i + 1}`,
          title: 'Wildcard targetOrigin in Outbound postMessage',
          category: FINDING_CATEGORIES.POSTMESSAGE,
          severity: SEVERITY_LEVELS.LOW,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.OBSERVED,
          affectedUrl: targetUrl,
          evidence: `Outbound postMessage used targetOrigin "*": ${preview.slice(0, 80)}`,
          explanation: 'Using targetOrigin "*" broadcasts messages to any window currently hosting or listening to the target. While acceptable for non-sensitive public broadcasts, explicit origins should be specified.',
          remediation: 'Specify the exact destination origin instead of "*".',
          limitations: 'Informational hygiene observation. No sensitive data leaked in observed preview.',
          cwe: 'CWE-345',
          cvss: 0.0
        }));
      }
    }

    // =========================================================================
    // 3. Audit Iframe Sandboxing & Origin Isolation
    // =========================================================================
    for (let i = 0; i < iframes.length; i++) {
      const iframe = iframes[i];
      const src = iframe.src || 'about:blank';
      const sandbox = iframe.sandbox;
      const hasSandbox = iframe.hasSandbox;

      let isRisky = false;
      let reason = 'Properly isolated or default';

      if (!hasSandbox) {
        isRisky = true;
        reason = 'No sandbox attribute specified';
      } else if (typeof sandbox === 'string') {
        const flags = sandbox.toLowerCase().split(/\s+/);
        const hasScripts = flags.includes('allow-scripts');
        const hasSameOrigin = flags.includes('allow-same-origin');
        if (hasScripts && hasSameOrigin) {
          isRisky = true;
          reason = 'Dangerous combination: allow-scripts and allow-same-origin together allow sandbox escape';
        }
      }

      auditedIframes.push({
        id: `IFRAME_${i + 1}`,
        src: src.slice(0, 100),
        hasSandbox,
        sandboxFlags: sandbox || 'None',
        isRisky,
        reason
      });

      if (isRisky && reason.includes('Dangerous combination')) {
        findings.push(FindingModel.normalize({
          id: `IFRAME_SANDBOX_ESCAPE_COMBINATION_${i + 1}`,
          title: 'Dangerous Iframe Sandbox Configuration (Escape Risk)',
          category: FINDING_CATEGORIES.POSTMESSAGE,
          severity: SEVERITY_LEVELS.MEDIUM,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.OBSERVED,
          affectedUrl: targetUrl,
          evidence: `Iframe (${src.slice(0, 80)}) specifies both allow-scripts and allow-same-origin in sandbox attribute: "${sandbox}"`,
          explanation: 'Specifying both "allow-scripts" and "allow-same-origin" on a sandboxed iframe allows the framed document to remove its own sandbox restrictions and execute scripts within the parent context, neutralizing the sandbox.',
          remediation: 'Do not use allow-scripts and allow-same-origin together. If both are necessary, host the framed content on a separate unique origin.',
          limitations: 'Observed DOM iframe attribute.',
          cwe: 'CWE-250',
          cvss: 5.3,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N'
        }));
      }
    }

    return {
      hasMessageActivity: messageListeners.length > 0 || postMessages.length > 0 || iframes.length > 0,
      listenerCount: messageListeners.length,
      dispatchCount: postMessages.length,
      iframeCount: iframes.length,
      listeners: auditedListeners,
      dispatches: auditedDispatches,
      iframes: auditedIframes,
      findings
    };
  }

  /**
   * Evaluate listener function snippet for origin checks, regex flaws, and dangerous sinks.
   * @param {string} snippet
   * @param {object} listener
   * @returns {object} { hasOriginCheck, originCheckType, risk, flaws, taintedSinks }
   */
  static evaluateListenerSecurity(snippet = '', listener = {}) {
    const flaws = [];
    const taintedSinks = [];
    const hasOriginInSnippet = /event\.origin|\.origin\b/i.test(snippet);
    const hasOriginCheck = listener.hasOriginCheck || hasOriginInSnippet;

    let originCheckType = 'NONE';

    if (hasOriginCheck) {
      // 1. Insecure comparison with null or empty
      if (/\.origin\s*===?\s*(['"]null['"]|null)/i.test(snippet)) {
        flaws.push({
          code: 'NULL_ORIGIN_TRUST',
          title: 'Trusting null Origin',
          patternSnippet: 'event.origin === "null"',
          description: 'The handler accepts messages where event.origin is null (e.g. data: URLs, sandboxed iframes).',
          explanation: 'An attacker can easily send messages with a null origin using sandboxed iframes or data URLs.',
          remediation: 'Never accept origin === "null". Explicitly validate against trusted HTTPS origins.'
        });
      }

      // 2. Loose string matching: .includes(), .indexOf(), .search()
      if (/\.origin\s*\.\s*includes\s*\(/i.test(snippet) || /\.origin\s*\.\s*indexOf\s*\(/i.test(snippet)) {
        flaws.push({
          code: 'LOOSE_STRING_INCLUDES',
          title: 'Loose Substring Origin Matching',
          patternSnippet: '.origin.includes(...) or .indexOf(...)',
          description: 'Uses .includes() or .indexOf() on event.origin without anchoring domain boundaries.',
          explanation: 'For example, event.origin.includes("example.com") will match "attacker-example.com" or "example.com.evil.com".',
          remediation: 'Use exact equality check (event.origin === "https://trusted.example.com") or properly anchored regex.'
        });
      }

      // 3. Loose regex matching: Missing start/end anchors or unescaped dots
      const regexMatch = snippet.match(/\/([^/]+)\/\.test\s*\([^)]*origin/i) || snippet.match(/\.match\s*\(\s*\/([^/]+)\//i);
      if (regexMatch) {
        const regexBody = regexMatch[1];
        originCheckType = 'REGEX';
        if (!regexBody.startsWith('^') || !regexBody.endsWith('$')) {
          flaws.push({
            code: 'UNANCHORED_REGEX',
            title: 'Unanchored Regular Expression',
            patternSnippet: `/${regexBody}/`,
            description: 'Regular expression lacks start (^) or end ($) boundary anchors.',
            explanation: `An unanchored regex such as /${regexBody}/ allows arbitrary prefixes or suffixes, matching malicious domains like evil-${regexBody}.`,
            remediation: `Anchor the regex pattern with ^ and $ (e.g., /^https:\\/\\/([a-z0-9-]+\\.)?example\\.com$/).`
          });
        }
        if (/[a-zA-Z0-9]\.[a-zA-Z0-9]/.test(regexBody) && !/[a-zA-Z0-9]\\\.[a-zA-Z0-9]/.test(regexBody)) {
          flaws.push({
            code: 'UNESCAPED_DOT_REGEX',
            title: 'Unescaped Dot in Domain Regex',
            patternSnippet: `/${regexBody}/`,
            description: 'Domain dot in regular expression is unescaped, acting as wildcard character.',
            explanation: 'An unescaped dot matches any character. For instance, example.com matches exampleXcom.',
            remediation: 'Escape all literal dots with a backslash: example\\.com.'
          });
        }
      } else if (/\.origin\s*===?\s*['"]https?:\/\//i.test(snippet)) {
        originCheckType = 'STRICT_EQUALS';
      } else {
        originCheckType = 'CUSTOM_CHECK';
      }
    }

    // Check for dangerous DOM sinks receiving message data
    const sinks = ['innerHTML', 'outerHTML', 'document.write', 'eval', 'location.href', 'location.assign', 'location.replace'];
    for (const sink of sinks) {
      const sinkRegex = new RegExp(`\\b${sink.replace('.', '\\.')}\\s*=\\s*.*(event\\.data|data\\b|e\\.data)`, 'i');
      if (sinkRegex.test(snippet) || (snippet.includes(sink) && (snippet.includes('event.data') || snippet.includes('e.data')))) {
        taintedSinks.push(sink);
      }
    }

    let risk = RISK_LEVELS.SAFE;
    if (taintedSinks.length > 0 && !hasOriginCheck) {
      risk = RISK_LEVELS.CRITICAL;
    } else if (flaws.length > 0) {
      risk = RISK_LEVELS.HIGH;
    } else if (!hasOriginCheck) {
      risk = RISK_LEVELS.MEDIUM;
    }

    return {
      hasOriginCheck,
      originCheckType,
      risk,
      flaws,
      taintedSinks
    };
  }
}
