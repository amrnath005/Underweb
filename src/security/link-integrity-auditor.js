// src/security/link-integrity-auditor.js
// Passive HTML Link, Base-Tag, Form-Action & Preload Integrity Auditor (Category 48).
// Inspects already-observed HTML response bodies and DOM telemetry for:
// 1. Cleartext http:// form actions on HTTPS pages
// 2. External or cleartext <base href> tags that hijack relative URL resolution
// 3. Cleartext http:// canonical/preload/prefetch link declarations on HTTPS pages
// 4. target="_blank" anchors missing rel="noopener"/"noreferrer"
// 5. Inline javascript: URIs in href/action attributes

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

function getOrigin(url) {
  try {
    return new URL(url).origin.toLowerCase();
  } catch {
    return '';
  }
}

export class LinkIntegrityAuditor {
  /**
   * Audit HTML link, base-tag, form-action, and URI hygiene passively from captured HTML bodies.
   * @param {object} [sessionSnapshot={}]
   * @returns {object} { httpFormActions, externalBaseTags, insecureLinks, tabnabbingAnchors, javascriptUris, findings, stats }
   */
  static analyze(sessionSnapshot = {}) {
    const mainUrl = String(sessionSnapshot?.url || '');
    const isHttps = mainUrl.startsWith('https://') || Boolean(sessionSnapshot?.security?.isHttps);
    const mainOrigin = getOrigin(mainUrl);
    const requests = Array.isArray(sessionSnapshot?.requests) ? sessionSnapshot.requests : [];
    const findings = [];

    const httpFormActions = [];
    const externalBaseTags = [];
    const insecureLinks = [];
    const tabnabbingAnchors = [];
    const javascriptUris = [];

    const htmlBodies = [];
    for (const r of requests) {
      if (!r || !r.url) continue;
      const ct = String(r.responseHeaders?.['content-type'] || '').toLowerCase();
      const body = typeof r.responseBody === 'string' ? r.responseBody : '';
      if (body && (r.type === 'main_frame' || ct.includes('text/html'))) {
        htmlBodies.push({ url: r.url, body });
      }
    }
    if (typeof sessionSnapshot?.runtime?.html === 'string' && sessionSnapshot.runtime.html) {
      htmlBodies.push({ url: mainUrl, body: sessionSnapshot.runtime.html });
    }

    for (const { url, body } of htmlBodies) {
      // 1. <form ... action="http://..."> on HTTPS page
      if (isHttps) {
        for (const m of body.matchAll(/<form\b[^>]*\baction\s*=\s*["']?(http:\/\/[^"'\s>]+)/gi)) {
          if (!httpFormActions.includes(m[1])) httpFormActions.push(m[1]);
        }
      }

      // 2. <base href="..."> pointing to external origin or cleartext http://
      for (const m of body.matchAll(/<base\b[^>]*\bhref\s*=\s*["']([^"']+)["']/gi)) {
        const href = m[1].trim();
        const lower = href.toLowerCase();
        const baseOrigin = getOrigin(href);
        if ((isHttps && lower.startsWith('http://')) || (baseOrigin && mainOrigin && baseOrigin !== mainOrigin)) {
          if (!externalBaseTags.includes(href)) externalBaseTags.push(href);
        }
      }

      // 3. <link rel="canonical|preload|prefetch|alternate" href="http://...">
      if (isHttps) {
        for (const m of body.matchAll(/<link\b[^>]*>/gi)) {
          const tag = m[0];
          if (!/\brel\s*=\s*["']?(?:canonical|preload|prefetch|alternate|stylesheet)/i.test(tag)) continue;
          const hrefMatch = tag.match(/\bhref\s*=\s*["']?(http:\/\/[^"'\s>]+)/i);
          if (hrefMatch && !insecureLinks.includes(hrefMatch[1])) {
            insecureLinks.push(hrefMatch[1]);
          }
        }
      }

      // 4. <a ... target="_blank"> missing rel="noopener" or rel="noreferrer"
      for (const m of body.matchAll(/<a\b[^>]*\btarget\s*=\s*["']?_blank["']?[^>]*>/gi)) {
        const tag = m[0];
        const relMatch = tag.match(/\brel\s*=\s*["']([^"']+)["']/i);
        const rel = relMatch ? relMatch[1].toLowerCase() : '';
        if (!rel.includes('noopener') && !rel.includes('noreferrer')) {
          const hrefMatch = tag.match(/\bhref\s*=\s*["']([^"']+)["']/i);
          const href = hrefMatch ? hrefMatch[1] : '(anchor)';
          if (tabnabbingAnchors.length < 20 && !tabnabbingAnchors.includes(href)) {
            tabnabbingAnchors.push(href);
          }
        }
      }

      // 5. Inline javascript: URI in href or form action
      for (const m of body.matchAll(/\b(?:href|action)\s*=\s*["']\s*(javascript:[^"']{0,120})["']/gi)) {
        const jsUri = m[1].trim();
        if (javascriptUris.length < 20 && !javascriptUris.includes(jsUri)) {
          javascriptUris.push(jsUri);
        }
      }
    }

    if (httpFormActions.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'LINK_EXTERNAL_HTTP_FORM_ACTION',
        title: `HTTPS Page Submits Form Over Cleartext HTTP (${httpFormActions.length})`,
        category: FINDING_CATEGORIES.TRANSPORT,
        severity: SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: httpFormActions[0],
        parameter: 'form[action]',
        evidence: httpFormActions.slice(0, 3).join(' | '),
        explanation: 'Submitting form data from an HTTPS page to an `http://` action exposes submitted credentials or PII to network interception.',
        remediation: 'Change all `<form action>` URLs to HTTPS (`https://...`) or same-origin relative paths and enforce CSP `form-action \'self\'`.',
        limitations: 'Assessed statically from observed HTML bodies.',
        cwe: 'CWE-319',
        cvss: 7.4,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    if (externalBaseTags.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'LINK_BASE_TAG_EXTERNAL_ORIGIN',
        title: `External or Insecure <base href> Tag Observed (${externalBaseTags.length})`,
        category: FINDING_CATEGORIES.XSS,
        severity: SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: externalBaseTags[0],
        parameter: 'base[href]',
        evidence: externalBaseTags.slice(0, 3).join(' | '),
        explanation: 'A `<base href>` pointing to another origin or `http://` redirects every relative script, stylesheet, and form URL on the page to that host.',
        remediation: 'Remove external `<base>` tags and add `base-uri \'self\'` (or `\'none\'`) to Content-Security-Policy.',
        limitations: 'Assessed statically from captured HTML bodies.',
        cwe: 'CWE-116',
        cvss: 6.8,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    if (insecureLinks.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'LINK_MIXED_CANONICAL_OR_PRELOAD',
        title: `Cleartext HTTP Canonical / Preload / Stylesheet Link on HTTPS Page (${insecureLinks.length})`,
        category: FINDING_CATEGORIES.MIXED_CONTENT,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: insecureLinks[0],
        parameter: 'link[href]',
        evidence: insecureLinks.slice(0, 3).join(' | '),
        explanation: 'Declaring `http://` URLs inside canonical, preload, prefetch, or stylesheet `<link>` tags weakens HTTPS consistency and may trigger browser mixed-content blocking.',
        remediation: 'Upgrade all `<link href>` targets to `https://` or relative paths.',
        limitations: 'Observed in captured HTML response bodies.',
        cwe: 'CWE-319',
        cvss: 3.1,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    if (tabnabbingAnchors.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'LINK_TABNABBING_MISSING_REL',
        title: `target="_blank" Anchor(s) Missing rel="noopener noreferrer" (${tabnabbingAnchors.length})`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: SEVERITY_LEVELS.INFO,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: tabnabbingAnchors[0].startsWith('http') ? tabnabbingAnchors[0] : mainUrl,
        parameter: 'a[target=_blank]',
        evidence: tabnabbingAnchors.slice(0, 4).join(' | '),
        explanation: 'Older browsers without implicit `noopener` expose `window.opener` to newly opened tabs; adding `rel="noopener noreferrer"` also prevents Referer leaks.',
        remediation: 'Add `rel="noopener noreferrer"` to external `target="_blank"` links.',
        limitations: 'Modern browsers implicitly set `noopener`, though explicit `rel="noopener noreferrer"` remains best practice.',
        cwe: 'CWE-1022',
        cvss: 0.0,
        findingType: 'INFORMATIONAL',
        isControlMissing: true
      }));
    }

    if (javascriptUris.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'LINK_JAVASCRIPT_URI_HREF',
        title: `Inline javascript: URI Found in HTML Link or Form (${javascriptUris.length})`,
        category: FINDING_CATEGORIES.XSS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: mainUrl,
        parameter: 'href/action',
        evidence: javascriptUris.slice(0, 3).join(' | '),
        explanation: 'Inline `javascript:` URIs mix markup with script execution, violate strict CSP policies, and increase DOM XSS risk when combined with templated data.',
        remediation: 'Replace `javascript:` links with `<button type="button">` elements and `addEventListener("click", ...)` handlers.',
        limitations: 'Static HTML scan; confirm whether URI values are constant or user-influenced.',
        cwe: 'CWE-79',
        cvss: 4.8,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    return {
      httpFormActions,
      externalBaseTags,
      insecureLinks,
      tabnabbingAnchors,
      javascriptUris,
      findings,
      stats: {
        httpFormActionsCount: httpFormActions.length,
        externalBaseTagsCount: externalBaseTags.length,
        insecureLinksCount: insecureLinks.length,
        tabnabbingAnchorsCount: tabnabbingAnchors.length,
        javascriptUrisCount: javascriptUris.length
      }
    };
  }
}
