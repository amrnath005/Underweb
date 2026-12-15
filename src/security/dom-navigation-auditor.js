// src/security/dom-navigation-auditor.js
// DOM Clobbering, Open Redirect & Reverse Tabnabbing Hygiene Auditor (CWE-601 / CWE-79 / CWE-1022).
// Passively detects off-origin redirect parameter values, unguarded target="_blank" external links,
// and DOM element id/name collisions capable of shadowing JavaScript globals.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { JsAstEngine } from './js-ast-engine.js';

const REDIRECT_PARAM_REGEX = /^(?:redirect|redirect_?uri|redirect_?url|next|return_?to|return|dest|destination|continue|goto|url|target)$/i;
const JS_REDIRECT_SINK_REGEX = /(?:location\.href\s*=|location\.(?:assign|replace)\s*\(|window\.open\s*\()[^;\n]{0,120}(?:location\.search|URLSearchParams|getParam)/i;

export class DomNavigationAuditor {
  /**
   * Passively audit open-redirect parameter flows, reverse tabnabbing links, and DOM clobbering candidates.
   * @param {object} sessionSnapshot
   * @returns {object} { tabnabbingLinks, clobberCandidates, redirectVectors, findings, stats }
   */
  static audit(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const domMetrics = runtime.domMetrics || {};
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];

    let pageOrigin = '';
    try { pageOrigin = new URL(targetUrl).origin; } catch {}

    // 1. Reverse Tabnabbing links (target="_blank" missing rel="noopener")
    const tabnabbingLinks = Array.isArray(domMetrics.unsafeTargetBlankSamples)
      ? domMetrics.unsafeTargetBlankSamples.slice(0, 20)
      : [];
    const tabnabbingCount = Math.max(tabnabbingLinks.length, domMetrics.unsafeTargetBlankCount || 0);

    // 2. DOM Clobbering candidates (duplicate id/name collisions or global property names)
    const clobberCandidates = Array.isArray(domMetrics.clobberCandidates)
      ? domMetrics.clobberCandidates.slice(0, 20)
      : [];

    // 3. Off-Origin Redirect Parameters & Dynamic JS Redirect Sinks (CWE-601)
    const redirectVectors = [];
    const seenRedirects = new Set();
    const urlsToInspect = [targetUrl, ...requests.map(r => r && r.url).filter(Boolean)];

    for (const rawUrl of urlsToInspect) {
      let parsed;
      try { parsed = new URL(rawUrl); } catch { continue; }
      for (const [param, val] of parsed.searchParams.entries()) {
        if (!REDIRECT_PARAM_REGEX.test(param) || !val) continue;
        const trimmedVal = val.trim();
        const isProtocolRelative = trimmedVal.startsWith('//') && !trimmedVal.startsWith('///');
        const isExternalHttp = /^https?:\/\//i.test(trimmedVal);
        const isDangerousScheme = /^\s*(?:javascript|data):/i.test(trimmedVal);

        let isOffOrigin = isProtocolRelative || isDangerousScheme;
        if (isExternalHttp && pageOrigin) {
          try {
            isOffOrigin = new URL(trimmedVal).origin !== pageOrigin;
          } catch {}
        }

        if (isOffOrigin && !seenRedirects.has(`${param}:${trimmedVal}`)) {
          seenRedirects.add(`${param}:${trimmedVal}`);
          redirectVectors.push({
            sourceUrl: parsed.origin + parsed.pathname,
            parameter: param,
            destination: trimmedVal.slice(0, 120),
            schemeRisk: isDangerousScheme ? 'DANGEROUS_SCHEME' : 'EXTERNAL_ORIGIN'
          });
        }
      }
    }

    const scriptSources = [
      ...(Array.isArray(runtime.inlineScripts) ? runtime.inlineScripts.map((c, i) => ({ source: `inline-${i + 1}`, code: c })) : []),
      ...(Array.isArray(runtime.fetchedScripts) ? runtime.fetchedScripts : [])
    ];
    for (const sc of scriptSources) {
      if (!sc || typeof sc.code !== 'string') continue;

      // 3a. Multi-hop AST navigation taint analysis (supports guard suppression across variables)
      const astNav = JsAstEngine.analyze(sc.code, sc.source || 'bundle.js');
      const unguardedAstNav = astNav.taintFlows.filter(f => f.sinkContext === 'URL_NAVIGATION' && !f.sanitized && !f.urlGuarded);
      const anyAstNav = astNav.taintFlows.filter(f => f.sinkContext === 'URL_NAVIGATION');

      if (unguardedAstNav.length > 0) {
        unguardedAstNav.slice(0, 5).forEach(f => {
          redirectVectors.push({
            sourceUrl: sc.source || 'bundle.js',
            parameter: f.source || 'client_navigation_sink',
            destination: `${f.trace.join(' -> ')} (line ${f.sinkLine}:${f.sinkCol})`,
            schemeRisk: 'CLIENT_JS_REDIRECT',
            line: f.sinkLine,
            column: f.sinkCol
          });
        });
        continue;
      }

      // If AST specifically saw guarded URL_NAVIGATION flows and zero unguarded flows, skip regex fallback
      if (anyAstNav.length > 0 && unguardedAstNav.length === 0) {
        continue;
      }

      // 3b. Regex fallback for inline single-line expressions
      const m = sc.code.match(JS_REDIRECT_SINK_REGEX);
      if (m) {
        const slice = sc.code.slice(Math.max(0, m.index - 80), Math.min(sc.code.length, m.index + 240));
        const hasGuard = /startsWith\s*\(\s*['"]\/['"]\)|!.*\.startsWith\s*\(\s*['"]\/\/['"]\)|ALLOWED_|ALLOWLIST|encodeURIComponent\s*\(|new\s+URL\s*\([^)]+\)\.origin\s*===/.test(slice);
        if (!hasGuard) {
          const line = sc.code.slice(0, m.index).split('\n').length;
          redirectVectors.push({
            sourceUrl: sc.source || 'bundle.js',
            parameter: 'client_navigation_sink',
            destination: m[0].slice(0, 100).replace(/\s+/g, ' '),
            schemeRisk: 'CLIENT_JS_REDIRECT',
            line,
            column: 1
          });
        }
      }
    }

    if (redirectVectors.length > 0) {
      const sample = redirectVectors[0];
      findings.push(FindingModel.normalize({
        id: 'OPEN_REDIRECT_VECTOR_OBSERVED',
        title: `Off-Origin Redirect Parameter or Client Navigation Sink Observed (${redirectVectors.length})`,
        category: FINDING_CATEGORIES.XSS,
        severity: sample.schemeRisk === 'DANGEROUS_SCHEME' ? SEVERITY_LEVELS.HIGH : SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: sample.sourceUrl || targetUrl,
        parameter: sample.parameter,
        line: sample.line || 1,
        column: sample.column || 1,
        evidence: `Redirect vector "${sample.parameter}" references off-origin or dynamic target: "${sample.destination}".`,
        explanation: 'Unvalidated redirect parameters allow attackers to bounce trusted domain links onto phishing pages, leak OAuth codes/tokens via Referer/redirect tricks, or reach javascript: sinks (CWE-601).',
        remediation: 'Restrict redirects to relative same-origin paths (starting with single "/" and not "//") or validate destinations against an explicit hostname allowlist.',
        limitations: 'Passive URL/code telemetry; does not actively follow or test server 302 redirect behavior.',
        cwe: 'CWE-601',
        cvss: sample.schemeRisk === 'DANGEROUS_SCHEME' ? 6.1 : 4.7
      }));
    }

    if (clobberCandidates.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'DOM_CLOBBERING_CANDIDATE',
        title: `DOM Clobbering Attribute Collision Candidates Detected (${clobberCandidates.length})`,
        category: FINDING_CATEGORIES.XSS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: clobberCandidates[0].name || clobberCandidates[0].id || 'dom_attribute',
        evidence: `DOM elements collide on "${clobberCandidates[0].identifier}" (${clobberCandidates[0].reason}).`,
        explanation: 'Duplicate id/name HTML attributes or elements named after global JavaScript objects (e.g., config, security, DOMPurify) can overwrite window/document lookups in legacy scripts (CWE-79).',
        remediation: 'Namespace DOM id attributes consistently, read config from explicit ES modules instead of window.* lookups, and configure strict HTML sanitizer attribute filtering.',
        limitations: 'Identifies structural DOM attribute collisions; impact depends on scripts reading the shadowed global property.',
        cwe: 'CWE-79',
        cvss: 4.3
      }));
    }

    if (tabnabbingCount > 0) {
      findings.push(FindingModel.normalize({
        id: 'REVERSE_TABNABBING_UNSAFE_LINKS',
        title: `External Links with target="_blank" Missing rel="noopener" (${tabnabbingCount})`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: 'a[target="_blank"]',
        evidence: `Observed ${tabnabbingCount} external link(s) opening new tabs without rel="noopener" (sample: ${tabnabbingLinks[0] || 'external link'}).`,
        explanation: 'Older browsers and misconfigured COOP headers allow opened third-party tabs without rel="noopener" to access window.opener and redirect the parent tab silently (CWE-1022).',
        remediation: 'Add rel="noopener noreferrer" on all external target="_blank" links and enforce Cross-Origin-Opener-Policy: same-origin.',
        limitations: 'Modern Chromium defaults new target="_blank" links to implicit noopener, though explicit rel attributes remain security best practice.',
        cwe: 'CWE-1022',
        cvss: 3.1
      }));
    }

    return {
      tabnabbingLinks,
      clobberCandidates,
      redirectVectors,
      findings,
      stats: {
        tabnabbingCount,
        clobberCount: clobberCandidates.length,
        redirectVectorsCount: redirectVectors.length
      }
    };
  }
}
