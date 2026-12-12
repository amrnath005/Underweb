// src/security/media-hygiene-auditor.js
// Defensive Paywall & Media-Delivery Hygiene Auditor (Creator Shield).
// STRICT DEFENSIVE TERMS ENFORCED:
// 1. NEVER extracts, stores, logs, or exposes playable stream URLs, playlists, tokens, or DRM keys.
// 2. NEVER hooks MediaKeys / EME decryption routines.
// 3. Audits ONLY defensive header hygiene (Cache-Control: public, wildcard CORS hotlinking),
//    signed-URL TTL longevity, and client-only entitlement flags (CWE-602).

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { MediaExposureAnalyzer } from './media-exposure-analyzer.js';

const CLIENT_ENTITLEMENT_FLAG_REGEX = /^(is_?subscribed|has_?paid|course_?unlocked|is_?premium|has_?access|paywall_?bypassed|unlocked_?lessons|subscription_?active)$/i;

export class MediaHygieneAuditor {
  /**
   * Mask a URL down to its origin + generalized path without query parameters or identifiers.
   * @param {string} rawUrl
   * @returns {string} Redacted route pattern
   */
  static redactMediaPattern(rawUrl = '') {
    try {
      const u = new URL(rawUrl);
      const maskedPath = u.pathname
        .split('/')
        .map(seg => (/^\d+$/.test(seg) || seg.length > 24 ? '*' : seg))
        .join('/');
      return `${u.origin}${maskedPath} [QUERY REDACTED]`;
    } catch {
      return '[REDACTED_MEDIA_ROUTE]';
    }
  }

  /**
   * Audit defensive media-delivery and paywall hygiene without retaining stream URLs or keys.
   * @param {object} sessionSnapshot
   * @returns {object} { hygieneIssues, findings, stats }
   */
  static audit(sessionSnapshot = {}) {
    const findings = [];
    const hygieneIssues = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const runtime = sessionSnapshot.runtime || {};
    const hydrationStates = runtime.hydrationStates || {};

    let cacheExposureCount = 0;
    let hotlinkRiskCount = 0;
    let longTtlCount = 0;
    let clientEntitlementCount = 0;

    const seenPatterns = new Set();

    // 1. Header hygiene on streaming/media MIME types (no raw URL or token retained)
    for (const req of requests) {
      if (!req || !req.url || !req.responseHeaders) continue;
      const headers = req.responseHeaders;
      const ct = String(headers['content-type'] || '').toLowerCase();
      const cacheControl = String(headers['cache-control'] || '').toLowerCase();
      const acao = String(headers['access-control-allow-origin'] || '');

      const isMediaDelivery = /^(video|audio)\//i.test(ct) ||
        ct.includes('mpegurl') ||
        ct.includes('dash+xml') ||
        /\.(m3u8|mpd|mp4|webm)(\?|$)/i.test(req.url);

      if (!isMediaDelivery) continue;

      const redactedPattern = this.redactMediaPattern(req.url);

      if (cacheControl.includes('public') && !cacheControl.includes('private') && !cacheControl.includes('no-store')) {
        if (!seenPatterns.has(`cache:${redactedPattern}`)) {
          seenPatterns.add(`cache:${redactedPattern}`);
          cacheExposureCount++;
          hygieneIssues.push({
            pattern: redactedPattern,
            issue: 'PUBLIC_MEDIA_CACHE',
            severity: SEVERITY_LEVELS.MEDIUM,
            detail: `Cache-Control "${cacheControl}" allows shared CDN/proxy caching of media responses.`
          });
        }
      }

      if (acao.trim() === '*') {
        if (!seenPatterns.has(`cors:${redactedPattern}`)) {
          seenPatterns.add(`cors:${redactedPattern}`);
          hotlinkRiskCount++;
          hygieneIssues.push({
            pattern: redactedPattern,
            issue: 'WILDCARD_MEDIA_HOTLINK_CORS',
            severity: SEVERITY_LEVELS.LOW,
            detail: 'Access-Control-Allow-Origin: * permits arbitrary external domains to fetch/embed media responses.'
          });
        }
      }

      // 2. Presigned URL TTL longevity check (tight 300s threshold for streaming media)
      const presigned = MediaExposureAnalyzer.parsePresignedUrl(req.url);
      if (presigned && presigned.durationSeconds && presigned.durationSeconds > 900) {
        if (!seenPatterns.has(`ttl:${redactedPattern}`)) {
          seenPatterns.add(`ttl:${redactedPattern}`);
          longTtlCount++;
          hygieneIssues.push({
            pattern: redactedPattern,
            issue: 'EXCESSIVE_SIGNED_MEDIA_TTL',
            severity: SEVERITY_LEVELS.MEDIUM,
            detail: `Signed media URL TTL (${presigned.durationSeconds}s) exceeds recommended <= 300s window.`
          });
        }
      }
    }

    // 3. Client-only paywall/subscription flags in SSR hydration state (CWE-602)
    const walkHydration = (node, depth = 0) => {
      if (depth > 6 || !node || typeof node !== 'object') return;
      if (Array.isArray(node)) {
        node.slice(0, 10).forEach(el => walkHydration(el, depth + 1));
        return;
      }
      for (const [k, v] of Object.entries(node)) {
        if (CLIENT_ENTITLEMENT_FLAG_REGEX.test(k)) {
          clientEntitlementCount++;
          hygieneIssues.push({
            pattern: `Client State Key: ${k}`,
            issue: 'CLIENT_SIDE_ENTITLEMENT_FLAG',
            severity: SEVERITY_LEVELS.HIGH,
            detail: `Hydrated client state exposes entitlement toggle "${k}". Ensure backend verifies subscription before returning gated content.`
          });
        } else if (typeof v === 'object' && v !== null) {
          walkHydration(v, depth + 1);
        }
      }
    };
    Object.values(hydrationStates).forEach(store => walkHydration(store, 0));

    if (cacheExposureCount > 0) {
      findings.push(FindingModel.normalize({
        id: 'MEDIA_HYGIENE_PUBLIC_CACHE_HEADER',
        title: `Media Delivery Route Configured With "Cache-Control: public" (${cacheExposureCount})`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: 'Cache-Control',
        evidence: `${cacheExposureCount} redacted media route(s) returned public caching headers instead of private/authenticated CDN controls.`,
        explanation: 'Public caching headers on paid or authenticated media assets can cause shared proxies/CDNs to serve restricted media responses across sessions (CWE-525).',
        remediation: 'Use "Cache-Control: private, no-store" for authenticated media manifests and enforce short-lived signed cookies bound to user sessions.',
        limitations: 'Passive header audit only; public promotional video previews may intentionally set public cache headers.',
        cwe: 'CWE-525',
        cvss: 4.3
      }));
    }

    if (longTtlCount > 0) {
      findings.push(FindingModel.normalize({
        id: 'MEDIA_HYGIENE_LONG_SIGNED_TTL',
        title: `Signed Media Delivery TTL Exceeds Recommended 15-Minute Window (${longTtlCount})`,
        category: FINDING_CATEGORIES.ACCESS_CONTROL,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: 'Signed URL TTL',
        evidence: `${longTtlCount} redacted media route(s) used signed URLs valid for longer than 900 seconds.`,
        explanation: 'Long-lived signed media URLs expand the window during which leaked URLs can be shared outside an authenticated session.',
        remediation: 'Shorten signed URL TTLs to 60–300 seconds or adopt CloudFront Signed Cookies with custom IP/time policies and EME multi-DRM.',
        limitations: 'Passive TTL inspection only; raw URLs and signatures are never logged or retained.',
        cwe: 'CWE-613',
        cvss: 4.3
      }));
    }

    if (clientEntitlementCount > 0) {
      findings.push(FindingModel.normalize({
        id: 'MEDIA_HYGIENE_CLIENT_ENTITLEMENT_FLAG',
        title: `Client Hydration State Contains Paywall/Subscription Entitlement Flag (${clientEntitlementCount})`,
        category: FINDING_CATEGORIES.ACCESS_CONTROL,
        severity: SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: 'Entitlement State Flag',
        evidence: `Detected ${clientEntitlementCount} client-side subscription/paywall flag(s) in hydrated state.`,
        explanation: 'If paid lesson payloads or media manifests are fetched or gated strictly on mutable client-side booleans (CWE-602), attackers may inspect hidden UI routes unless the server strictly validates entitlements.',
        remediation: 'Enforce entitlement checks strictly on backend endpoints and do not transmit paid lesson data or media URLs until server-side payment/subscription validation succeeds.',
        limitations: 'Passive client-state inspection; does not probe server enforcement.',
        cwe: 'CWE-602',
        cvss: 6.5
      }));
    }

    return {
      hygieneIssues,
      findings,
      stats: {
        issuesCount: hygieneIssues.length,
        cacheExposureCount,
        hotlinkRiskCount,
        longTtlCount,
        clientEntitlementCount
      }
    };
  }
}
