// src/security/prototype-pollution-auditor.js
// Client-Side Prototype Pollution & Script Gadget Auditor (CWE-1321).
// Inspects URL query/fragment keys, JS bundle deep-merge / unguarded property assignments,
// and passive Object.prototype enumeration telemetry.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

const URL_PROTO_REGEX = /(?:__proto__|constructor\s*(?:\[|\.)\s*prototype|prototype\s*\[)/i;
const UNGUARDED_MERGE_REGEX = /(?:function\s+(?:deepMerge|mergeDeep|extend|assignDeep)|Object\.assign\s*\(\s*\{\}\s*,\s*JSON\.parse|for\s*\(\s*(?:let|var|const)\s+\w+\s+in\s+[^)]+\)\s*\{[^}]{0,120}\[\s*\w+\s*\]\s*=)/i;
const PROTO_GUARD_REGEX = /__proto__|hasOwnProperty\.call|Object\.hasOwn|prototype/i;

export class PrototypePollutionAuditor {
  /**
   * Audit session URL, JS bundles, and runtime prototype state for CWE-1321 exposure.
   * @param {object} sessionSnapshot
   * @returns {object} { urlVectors, mergeSinks, pollutedKeys, findings, stats }
   */
  static audit(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || '';
    const runtime = sessionSnapshot.runtime || {};
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];

    const urlVectors = [];
    const mergeSinks = [];
    const pollutedKeys = Array.isArray(runtime.prototypePollutedKeys) ? runtime.prototypePollutedKeys : [];

    // 1. Inspect URL & request parameters for __proto__ / constructor.prototype patterns
    const urlsToCheck = [targetUrl, ...requests.map(r => r && r.url).filter(Boolean)];
    const seenUrls = new Set();
    for (const rawUrl of urlsToCheck) {
      if (!rawUrl || seenUrls.has(rawUrl)) continue;
      let decoded = rawUrl;
      try { decoded = decodeURIComponent(rawUrl); } catch {}
      if (URL_PROTO_REGEX.test(decoded)) {
        seenUrls.add(rawUrl);
        urlVectors.push(rawUrl);
      }
    }

    // 2. Inspect inline & fetched JS bundles for unguarded recursive merge patterns
    const scriptSources = [
      ...(Array.isArray(runtime.inlineScripts) ? runtime.inlineScripts.map((c, i) => ({ source: `inline-${i + 1}`, code: c })) : []),
      ...(Array.isArray(runtime.fetchedScripts) ? runtime.fetchedScripts : [])
    ];

    for (const sc of scriptSources) {
      if (!sc || typeof sc.code !== 'string') continue;
      const m = sc.code.match(UNGUARDED_MERGE_REGEX);
      if (m) {
        const ctxSlice = sc.code.slice(Math.max(0, m.index - 40), Math.min(sc.code.length, m.index + 240));
        const hasGuard = /__proto__|hasOwnProperty|Object\.hasOwn/.test(ctxSlice);
        if (!hasGuard) {
          mergeSinks.push({
            source: sc.source || 'bundle.js',
            snippet: m[0].slice(0, 100).replace(/\s+/g, ' ')
          });
        }
      }
    }

    // 3. Emit Findings
    if (pollutedKeys.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'PROTO_POLLUTION_RUNTIME_CANARY',
        title: `Active Object.prototype Pollution Detected (${pollutedKeys.slice(0, 3).join(', ')})`,
        category: FINDING_CATEGORIES.XSS,
        severity: SEVERITY_LEVELS.CRITICAL,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.VERIFIED,
        affectedUrl: targetUrl,
        parameter: pollutedKeys[0],
        evidence: `Object.prototype contains unexpected enumerable property keys: ${pollutedKeys.join(', ')}.`,
        explanation: 'Unexpected properties on Object.prototype propagate into almost every JavaScript object lookup, enabling DOM XSS via script gadgets and logic bypasses (CWE-1321).',
        remediation: 'Sanitize recursive merge helpers against "__proto__", "constructor", and "prototype" keys, or use Object.create(null) / Map for untrusted dictionaries.',
        limitations: 'Passive runtime enumeration of Object.prototype.',
        cwe: 'CWE-1321',
        cvss: 8.1
      }));
    }

    if (urlVectors.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'PROTO_POLLUTION_URL_VECTOR',
        title: `Prototype Pollution Vector Observed in URL Parameters (${urlVectors.length})`,
        category: FINDING_CATEGORIES.XSS,
        severity: SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: urlVectors[0],
        parameter: '__proto__/constructor.prototype',
        evidence: `URL contains prototype key traversal pattern: ${urlVectors[0].slice(0, 120)}`,
        explanation: 'Passing "__proto__" or "constructor.prototype" in query/hash parameters can pollute Object.prototype if client query-string parsers recursively merge keys.',
        remediation: 'Reject or strip "__proto__", "constructor", and "prototype" keys in query-string and JSON merge utilities.',
        limitations: 'Observed in URL string; requires vulnerable parser in page code.',
        cwe: 'CWE-1321',
        cvss: 6.5
      }));
    }

    if (mergeSinks.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'PROTO_POLLUTION_UNGUARDED_MERGE',
        title: `Unguarded Recursive Object Merge / Assignment Pattern in JS (${mergeSinks.length})`,
        category: FINDING_CATEGORIES.XSS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.POTENTIAL,
        affectedUrl: targetUrl,
        parameter: mergeSinks[0].source,
        evidence: `Detected unguarded merge pattern in ${mergeSinks[0].source}: "${mergeSinks[0].snippet}"`,
        explanation: 'Custom merge/extend helpers or JSON.parse merges without __proto__/hasOwnProperty guards are common client-side prototype pollution sinks.',
        remediation: 'Block "__proto__", "constructor", and "prototype" keys in object-merging helpers and prefer Object.hasOwn().',
        limitations: 'Static pattern detection on client JavaScript code.',
        cwe: 'CWE-1321',
        cvss: 5.3
      }));
    }

    return {
      urlVectors,
      mergeSinks,
      pollutedKeys,
      findings,
      stats: {
        urlVectorsCount: urlVectors.length,
        mergeSinksCount: mergeSinks.length,
        pollutedKeysCount: pollutedKeys.length
      }
    };
  }
}
