// src/security/response-hygiene-auditor.js
// Passive HTTP Response & Modern Web Hygiene Auditor (Category 43).
// Checks Permissions-Policy wildcards, exact server version banners, Timing-Allow-Origin wildcards,
// missing X-Robots-Tag on API/admin routes, Clear-Site-Data on logout endpoints,
// inline SVG active-content exposure, and download Content-Disposition hygiene.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { Parsers } from '../utils/parsers.js';

const SENSITIVE_PP_FEATURES = ['camera', 'microphone', 'geolocation', 'payment', 'usb', 'display-capture', 'midi', 'clipboard-read'];
const VERSION_BANNER_HEADERS = ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator'];
const VERSION_TOKEN_RE = /(?:\d+\.\d+(?:\.\d+)?)/;
const SENSITIVE_ROUTE_RE = /\/(?:api|admin|graphql|internal)(?:\/|$|\?)/i;
const LOGOUT_ROUTE_RE = /\/(?:logout|log-out|signout|sign-out)(?:\/|$|\?)/i;
const DOWNLOAD_MIME_RE = /^(?:application\/pdf|text\/csv|application\/zip|application\/octet-stream|application\/vnd\.)/i;

export class ResponseHygieneAuditor {
  /**
   * Audit HTTP response hygiene across the main document and captured subresources/APIs.
   * @param {object} [sessionSnapshot={}]
   * @param {Record<string, string>|Array<object>} [mainHeadersRaw={}]
   * @returns {object} { wildcardPermissions, versionBanners, inlineSvgs, findings, stats }
   */
  static analyze(sessionSnapshot = {}, mainHeadersRaw = {}) {
    const mainUrl = String(sessionSnapshot?.url || '');
    const requests = Array.isArray(sessionSnapshot?.requests) ? sessionSnapshot.requests : [];
    const mainHeaders = Parsers.normalizeHeaders(mainHeadersRaw);
    const findings = [];

    const wildcardPermissions = [];
    const versionBanners = [];
    const timingWildcards = [];
    const unindexedSensitive = [];
    const logoutNoClear = [];
    const inlineSvgs = [];
    const unsafeDownloads = [];

    // 1. Permissions-Policy wildcard allowances on sensitive hardware/payment features
    const ppHeader = mainHeaders.get('permissions-policy');
    if (ppHeader) {
      const directives = String(ppHeader).split(',');
      for (const rawDir of directives) {
        const eqIdx = rawDir.indexOf('=');
        if (eqIdx === -1) continue;
        const feature = rawDir.slice(0, eqIdx).trim().toLowerCase();
        const value = rawDir.slice(eqIdx + 1).trim();
        if (SENSITIVE_PP_FEATURES.includes(feature) && value === '*') {
          wildcardPermissions.push({ feature, value });
        }
      }
    }

    // Helper to inspect header maps across main doc and captured requests
    const seenBanners = new Set();
    const inspectHeaders = (url, hdrMap, isMain) => {
      for (const hName of VERSION_BANNER_HEADERS) {
        const val = hdrMap.get(hName);
        if (val && VERSION_TOKEN_RE.test(val)) {
          const key = `${hName}:${val}`;
          if (!seenBanners.has(key)) {
            seenBanners.add(key);
            versionBanners.push({ header: hName, value: val, url, isMain });
          }
        }
      }

      const tao = hdrMap.get('timing-allow-origin');
      if (tao && tao.trim() === '*' && SENSITIVE_ROUTE_RE.test(url)) {
        timingWildcards.push(url);
      }

      const robots = hdrMap.get('x-robots-tag') || '';
      if (SENSITIVE_ROUTE_RE.test(url) && !/noindex/i.test(robots)) {
        unindexedSensitive.push(url);
      }

      if (LOGOUT_ROUTE_RE.test(url) && !hdrMap.get('clear-site-data')) {
        logoutNoClear.push(url);
      }

      const ct = String(hdrMap.get('content-type') || '').split(';')[0].trim().toLowerCase();
      const disp = String(hdrMap.get('content-disposition') || '').toLowerCase();
      const xcto = String(hdrMap.get('x-content-type-options') || '').toLowerCase();
      const csp = String(hdrMap.get('content-security-policy') || '').toLowerCase();

      if (ct === 'image/svg+xml' && !disp.includes('attachment') && !csp.includes('sandbox')) {
        inlineSvgs.push(url);
      } else if (DOWNLOAD_MIME_RE.test(ct) && (!disp.includes('attachment') || xcto !== 'nosniff')) {
        unsafeDownloads.push({ url, contentType: ct, hasAttachment: disp.includes('attachment'), hasNosniff: xcto === 'nosniff' });
      }
    };

    if (mainHeaders.size > 0) {
      inspectHeaders(mainUrl, mainHeaders, true);
    }
    for (const r of requests) {
      if (!r || !r.url || !r.responseHeaders) continue;
      inspectHeaders(r.url, Parsers.normalizeHeaders(r.responseHeaders), r.type === 'main_frame');
    }

    if (wildcardPermissions.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'HYGIENE_PERMISSIONS_POLICY_WILDCARD',
        title: `Permissions-Policy Allows Wildcard "*" for Sensitive Feature(s): ${wildcardPermissions.map(p => p.feature).join(', ')}`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: mainUrl,
        parameter: 'Permissions-Policy',
        evidence: wildcardPermissions.map(p => `${p.feature}=*`).join(', '),
        explanation: 'Granting wildcard "*" access on sensitive browser features (camera, microphone, geolocation, payment, USB) lets embedded third-party iframes request those capabilities.',
        remediation: `Restrict features strictly to self or none (e.g., ${wildcardPermissions.map(p => `${p.feature}=()`).join(', ')}).`,
        limitations: 'Evaluated from main document Permissions-Policy response header.',
        cwe: 'CWE-1021',
        cvss: 4.3,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    if (versionBanners.length > 0) {
      const sample = versionBanners[0];
      findings.push(FindingModel.normalize({
        id: 'HYGIENE_SERVER_VERSION_BANNER',
        title: `Exact Software Version Disclosed in HTTP Header (${sample.header}: ${sample.value})`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: sample.url || mainUrl,
        parameter: sample.header,
        evidence: versionBanners.slice(0, 4).map(b => `${b.header}: ${b.value}`).join(' | '),
        explanation: 'Response headers disclose exact backend server/runtime version numbers, helping scanners match known unpatched CVEs quickly.',
        remediation: 'Suppress version tokens in production (e.g., Nginx `server_tokens off;`, Express `app.disable("x-powered-by")`, Apache `ServerTokens Prod`).',
        limitations: 'Banner disclosure is informational hardening unless paired with an actually vulnerable version.',
        cwe: 'CWE-200',
        cvss: 3.1,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    if (inlineSvgs.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'HYGIENE_INLINE_SVG_ACTIVE_CONTENT',
        title: `Inline SVG Served Without Attachment or CSP Sandbox (${inlineSvgs.length})`,
        category: FINDING_CATEGORIES.XSS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.POTENTIAL,
        affectedUrl: inlineSvgs[0],
        parameter: 'image/svg+xml',
        evidence: inlineSvgs.slice(0, 3).join(' | '),
        explanation: 'SVG files can execute embedded JavaScript when opened directly if served inline without `Content-Disposition: attachment` or `Content-Security-Policy: sandbox`.',
        remediation: 'Serve user-uploaded SVGs from an isolated origin with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: sandbox`.',
        limitations: 'Static first-party brand icons may be safe; highest risk applies to user-uploaded SVGs.',
        cwe: 'CWE-79',
        cvss: 4.8,
        findingType: 'POTENTIAL',
        isControlMissing: true
      }));
    }

    if (logoutNoClear.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'HYGIENE_LOGOUT_MISSING_CLEAR_SITE_DATA',
        title: 'Logout Endpoint Omits Clear-Site-Data Header',
        category: FINDING_CATEGORIES.SESSION,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.POTENTIAL,
        affectedUrl: logoutNoClear[0],
        parameter: 'Clear-Site-Data',
        evidence: logoutNoClear.slice(0, 3).join(' | '),
        explanation: 'Adding `Clear-Site-Data: "cache", "cookies", "storage"` on logout ensures browsers purge cached authenticated pages and client storage on shared machines.',
        remediation: 'Return `Clear-Site-Data: "cache", "cookies", "storage"` on HTTPS logout responses.',
        limitations: 'Defense-in-depth recommendation; server-side session invalidation remains the primary control.',
        cwe: 'CWE-613',
        cvss: 2.6,
        findingType: 'POTENTIAL',
        isControlMissing: true
      }));
    }

    if (timingWildcards.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'HYGIENE_TIMING_ALLOW_ORIGIN_WILDCARD',
        title: `Timing-Allow-Origin: * Enabled on API/Sensitive Route (${timingWildcards.length})`,
        category: FINDING_CATEGORIES.CORS,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: timingWildcards[0],
        parameter: 'Timing-Allow-Origin',
        evidence: timingWildcards.slice(0, 3).join(' | '),
        explanation: 'Wildcard `Timing-Allow-Origin: *` reveals precise cross-origin resource timing metrics on API/admin endpoints.',
        remediation: 'Restrict `Timing-Allow-Origin` to trusted first-party monitoring origins or omit it on authenticated APIs.',
        limitations: 'Low-impact side-channel hardening signal.',
        cwe: 'CWE-200',
        cvss: 2.6,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    if (unsafeDownloads.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'HYGIENE_DOWNLOAD_DISPOSITION_NOSNIFF',
        title: `Binary/Export Response Missing Attachment or nosniff (${unsafeDownloads.length})`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: unsafeDownloads[0].url,
        parameter: unsafeDownloads[0].contentType,
        evidence: unsafeDownloads.slice(0, 3).map(d => `${d.url} (${d.contentType}, attachment=${d.hasAttachment}, nosniff=${d.hasNosniff})`).join(' | '),
        explanation: 'Downloadable files (PDF/CSV/ZIP/octet-stream) served without `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` risk inline browser MIME sniffing.',
        remediation: 'Set `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` on downloadable endpoints.',
        limitations: 'Inline PDF previews may intentionally omit `attachment` while still benefiting from `nosniff`.',
        cwe: 'CWE-434',
        cvss: 3.1,
        findingType: 'CONFIRMED',
        isControlMissing: true
      }));
    }

    if (unindexedSensitive.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'HYGIENE_API_MISSING_NOINDEX',
        title: `API / Internal Endpoint Missing X-Robots-Tag: noindex (${unindexedSensitive.length})`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: SEVERITY_LEVELS.INFO,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: unindexedSensitive[0],
        parameter: 'X-Robots-Tag',
        evidence: unindexedSensitive.slice(0, 3).join(' | '),
        explanation: 'API, GraphQL, or admin routes without `X-Robots-Tag: noindex` may appear in search engine indexes if publicly reachable.',
        remediation: 'Add `X-Robots-Tag: noindex, nofollow` to API, GraphQL, and administrative routes.',
        limitations: 'Informational SEO/exposure hygiene; authentication remains required to protect private endpoints.',
        cwe: 'CWE-200',
        cvss: 0.0,
        findingType: 'INFORMATIONAL',
        isControlMissing: true
      }));
    }

    return {
      wildcardPermissions,
      versionBanners,
      timingWildcards,
      unindexedSensitive: unindexedSensitive.slice(0, 20),
      logoutNoClear,
      inlineSvgs,
      unsafeDownloads,
      findings,
      stats: {
        wildcardPermissionsCount: wildcardPermissions.length,
        versionBannersCount: versionBanners.length,
        timingWildcardsCount: timingWildcards.length,
        unindexedSensitiveCount: unindexedSensitive.length,
        logoutNoClearCount: logoutNoClear.length,
        inlineSvgsCount: inlineSvgs.length,
        unsafeDownloadsCount: unsafeDownloads.length
      }
    };
  }
}
