// tests/postmessage-analyzer.test.js
// Automated test suite for PostMessage & Cross-Window Security Analyzer.

import { PostMessageAnalyzer, RISK_LEVELS } from '../src/security/postmessage-analyzer.js';
import { FINDING_CATEGORIES } from '../src/security/finding-model.js';

export function runPostMessageTests(suite, assert) {
  suite('PostMessage & Cross-Window Security Matrix', () => {
    // 1. Missing Origin Verification
    const sessionMissingOrigin = {
      url: 'https://test.local/app',
      runtime: {
        messageListeners: [
          {
            handlerSnippet: 'function(e) { document.getElementById("status").textContent = e.data.status; }',
            hasOriginCheck: false
          }
        ]
      }
    };
    const res1 = PostMessageAnalyzer.analyze(sessionMissingOrigin);
    assert(res1.hasMessageActivity === true, 'Flags message activity when listeners exist');
    assert(res1.listenerCount === 1, 'Records 1 listener');
    assert(res1.listeners[0].hasOriginCheck === false, 'Detects missing origin check');
    assert(res1.listeners[0].risk === RISK_LEVELS.MEDIUM, 'Assigns MEDIUM risk for missing origin check without sink');
    const finding1 = res1.findings.find(f => f.id.includes('POSTMESSAGE_MISSING_ORIGIN_CHECK'));
    assert(finding1 !== undefined, 'Emits missing origin check finding');
    assert(finding1.category === FINDING_CATEGORIES.POSTMESSAGE, 'Finding category is PostMessage Security');
    assert(finding1.cwe === 'CWE-345', 'Maps finding to CWE-345');

    // 2. Tainted DOM Sink from Untrusted Message Data
    const sessionTaintedSink = {
      url: 'https://test.local/app',
      runtime: {
        messageListeners: [
          {
            handlerSnippet: 'function(e) { document.getElementById("out").innerHTML = e.data.htmlContent; }',
            hasOriginCheck: false
          }
        ]
      }
    };
    const res2 = PostMessageAnalyzer.analyze(sessionTaintedSink);
    assert(res2.listeners[0].taintedSinks.includes('innerHTML'), 'Detects tainted innerHTML sink');
    assert(res2.listeners[0].risk === RISK_LEVELS.CRITICAL, 'Elevates risk to CRITICAL when untrusted message flows to innerHTML');
    const xssFinding = res2.findings.find(f => f.id.includes('POSTMESSAGE_TAINTED_SINK_INNERHTML'));
    assert(xssFinding !== undefined, 'Emits DOM XSS finding from tainted postMessage payload');
    assert(xssFinding.severity === 'CRITICAL', 'Severity is CRITICAL');
    assert(xssFinding.cwe === 'CWE-79', 'Maps to CWE-79');
    assert(xssFinding.cvss === 8.8, 'Assigns CVSS 8.8 to untrusted postMessage DOM XSS');

    // 3. Flawed Origin Checks: .includes() Trap
    const sessionLooseIncludes = {
      url: 'https://test.local/app',
      runtime: {
        messageListeners: [
          {
            handlerSnippet: 'window.addEventListener("message", (event) => { if (!event.origin.includes("trusted.com")) return; handleData(event.data); });',
            hasOriginCheck: true
          }
        ]
      }
    };
    const res3 = PostMessageAnalyzer.analyze(sessionLooseIncludes);
    assert(res3.listeners[0].flaws.some(fl => fl.code === 'LOOSE_STRING_INCLUDES'), 'Detects .includes() loose origin check flaw');
    const flawFinding = res3.findings.find(f => f.id.includes('LOOSE_STRING_INCLUDES'));
    assert(flawFinding !== undefined, 'Emits finding for loose substring origin validation');
    assert(flawFinding.cwe === 'CWE-20', 'Maps to CWE-20');

    // 4. Flawed Origin Checks: Unanchored & Unescaped Dot Domain Regex
    const sessionBadRegex = {
      url: 'https://test.local/app',
      runtime: {
        messageListeners: [
          {
            handlerSnippet: 'function(e) { if (/api.target.com/.test(e.origin)) { process(e.data); } }',
            hasOriginCheck: true
          }
        ]
      }
    };
    const res4 = PostMessageAnalyzer.analyze(sessionBadRegex);
    assert(res4.listeners[0].flaws.some(fl => fl.code === 'UNANCHORED_REGEX'), 'Flags unanchored regex without ^ or $');
    assert(res4.listeners[0].flaws.some(fl => fl.code === 'UNESCAPED_DOT_REGEX'), 'Flags unescaped dot acting as regex wildcard');

    // 5. Outbound postMessage with Wildcard & Sensitive Credentials
    const sessionWildcardSensitive = {
      url: 'https://test.local/app',
      runtime: {
        postMessages: [
          {
            targetOrigin: '*',
            isWildcard: true,
            payloadPreview: JSON.stringify({ action: 'AUTH_SUCCESS', token: 'eyJhGciOiJIUzI1Ni...' })
          }
        ]
      }
    };
    const res5 = PostMessageAnalyzer.analyze(sessionWildcardSensitive);
    assert(res5.dispatches[0].isWildcard === true, 'Identifies wildcard targetOrigin');
    assert(res5.dispatches[0].containsSensitiveData === true, 'Identifies sensitive token in payload');
    const leakFinding = res5.findings.find(f => f.id.includes('POSTMESSAGE_SENSITIVE_DATA_WILDCARD'));
    assert(leakFinding !== undefined, 'Emits finding for sensitive token over wildcard postMessage');
    assert(leakFinding.severity === 'HIGH', 'Severity is HIGH');
    assert(leakFinding.cwe === 'CWE-200', 'Maps to CWE-200');

    // 6. Iframe Sandbox Escape Posture Audit
    const sessionIframe = {
      url: 'https://test.local/app',
      runtime: {
        domMetrics: {
          iframes: [
            {
              src: 'https://thirdparty.com/frame',
              hasSandbox: true,
              sandbox: 'allow-scripts allow-same-origin allow-forms'
            }
          ]
        }
      }
    };
    const res6 = PostMessageAnalyzer.analyze(sessionIframe);
    assert(res6.iframes[0].isRisky === true, 'Flags dangerous iframe sandbox combination');
    assert(res6.iframes[0].reason.includes('allow-scripts and allow-same-origin'), 'Identifies sandbox escape vector');
    const escapeFinding = res6.findings.find(f => f.id.includes('IFRAME_SANDBOX_ESCAPE_COMBINATION'));
    assert(escapeFinding !== undefined, 'Emits finding for dangerous iframe sandbox configuration');
    assert(escapeFinding.cwe === 'CWE-250', 'Maps to CWE-250');
  });
}
