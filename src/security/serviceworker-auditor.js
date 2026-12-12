// src/security/serviceworker-auditor.js
// Service Worker, PWA Persistence & HTTP Cache Discrepancy Auditor.
// Audits Service Worker scope exposure, unkeyed proxy/cache headers (X-Forwarded-Host, X-Original-URL),
// and Web Cache Deception risks on dynamic API/authenticated responses (CWE-525, CWE-444).

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

export class ServiceWorkerAuditor {
  /**
   * Audit Service Workers and HTTP Cache / Reverse Proxy discrepancies.
   * @param {object} sessionSnapshot
   * @returns {object} { serviceWorkers, cacheDiscrepancies, findings, stats }
   */
  static audit(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const serviceWorkers = Array.isArray(runtime.serviceWorkers) ? runtime.serviceWorkers : [];
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];

    const cacheDiscrepancies = [];
    let cacheDeceptionRiskCount = 0;
    let proxyHeaderLeakCount = 0;

    // 1. Audit Registered Service Workers
    for (const sw of serviceWorkers) {
      if (!sw || !sw.scriptURL) continue;
      if (sw.scope && sw.scope.endsWith('/') && new URL(sw.scope, targetUrl).pathname === '/') {
        // Root scope observation (informational/low unless third-party)
        try {
          const swOrigin = new URL(sw.scriptURL, targetUrl).origin;
          const pageOrigin = new URL(targetUrl).origin;
          if (swOrigin !== pageOrigin) {
            findings.push(FindingModel.normalize({
              id: 'SW_CROSS_ORIGIN_SCRIPT',
              title: 'Service Worker Registered from Different Origin',
              category: FINDING_CATEGORIES.SERVICE_WORKER || FINDING_CATEGORIES.STORAGE,
              severity: SEVERITY_LEVELS.HIGH,
              confidence: CONFIDENCE_LEVELS.HIGH,
              verificationStatus: VERIFICATION_STATUS.OBSERVED,
              affectedUrl: targetUrl,
              parameter: sw.scriptURL,
              evidence: `Service Worker script "${sw.scriptURL}" does not match page origin "${pageOrigin}".`,
              explanation: 'Cross-origin service workers violate same-origin isolation expectations and indicate potential proxy/scope misconfiguration.',
              remediation: 'Host Service Worker scripts strictly on the same origin and restrict Service-Worker-Allowed headers.',
              limitations: 'Observed from runtime ServiceWorkerContainer telemetry.',
              cwe: 'CWE-346',
              cvss: 6.5
            }));
          }
        } catch {}
      }
    }

    // 2. Audit HTTP Cache Discrepancies & Web Cache Deception
    const seenCacheUrls = new Set();
    for (const req of requests) {
      if (!req || !req.url || !req.responseHeaders) continue;
      const headers = req.responseHeaders;
      const cacheControl = String(headers['cache-control'] || '').toLowerCase();
      const vary = String(headers['vary'] || '').toLowerCase();
      const xCache = String(headers['x-cache'] || headers['cf-cache-status'] || '').toUpperCase();
      const hasAuthContext = !!(req.requestHeaders && (req.requestHeaders['authorization'] || req.requestHeaders['cookie']));
      const isAuthApi = /\/(api|v\d+|user|account|profile|me|billing|token|dashboard)/i.test(req.url) || hasAuthContext;
      const isStaticConfusionExt = /\.(?:css|js|png|jpg|jpeg|svg|woff2?|ico)(?:$|\?)/i.test(req.url);
      const isCdnHitOrSMaxAge = /\bs-maxage\s*=\s*[1-9]\d*/i.test(cacheControl) || xCache.includes('HIT');

      // A. Web Cache Deception / Public Caching of Authenticated/API Data
      if (isAuthApi && cacheControl.includes('public') && !cacheControl.includes('no-store') && !cacheControl.includes('private')) {
        if (!seenCacheUrls.has(req.url)) {
          seenCacheUrls.add(req.url);
          cacheDeceptionRiskCount++;
          cacheDiscrepancies.push({
            url: req.url,
            issue: 'PUBLIC_CACHE_ON_SENSITIVE_ENDPOINT',
            cacheControl,
            vary: vary || 'None',
            proxyStatus: xCache || 'N/A',
            severity: SEVERITY_LEVELS.HIGH
          });

          findings.push(FindingModel.normalize({
            id: `CACHE_PUBLIC_SENSITIVE_${seenCacheUrls.size}`,
            title: 'Sensitive/API Endpoint Marked "Cache-Control: public" (Web Cache Deception Risk)',
            category: FINDING_CATEGORIES.HEADERS,
            severity: SEVERITY_LEVELS.HIGH,
            confidence: CONFIDENCE_LEVELS.HIGH,
            verificationStatus: VERIFICATION_STATUS.OBSERVED,
            affectedUrl: req.url,
            parameter: 'Cache-Control',
            evidence: `Endpoint "${req.url}" returned "Cache-Control: ${cacheControl}" despite API/authenticated context.`,
            explanation: 'Marking authenticated or user-specific API responses as publicly cacheable allows CDNs or shared proxies to store private user data and serve it to subsequent unauthenticated visitors (CWE-525).',
            remediation: 'Set "Cache-Control: no-store, private" and include "Vary: Authorization, Cookie" on all user-specific or authenticated responses.',
            limitations: 'Observed from response headers; CDN edge caching behavior depends on intermediary configuration.',
            cwe: 'CWE-525',
            cvss: 6.5
          }));
        }
      } else if (
        hasAuthContext &&
        !cacheControl.includes('no-store') &&
        !cacheControl.includes('private') &&
        (isCdnHitOrSMaxAge || (/\/(api|v\d+|user|account|profile|me|dashboard)\//i.test(req.url) && isStaticConfusionExt))
      ) {
        if (!seenCacheUrls.has(req.url)) {
          seenCacheUrls.add(req.url);
          cacheDeceptionRiskCount++;
          const issueTag = isStaticConfusionExt ? 'PATH_CONFUSION_CACHE_RISK' : 'CDN_CACHE_HIT_WITH_CREDENTIALS';
          cacheDiscrepancies.push({
            url: req.url,
            issue: issueTag,
            cacheControl: cacheControl || 'Unset',
            vary: vary || 'None',
            proxyStatus: xCache || 'N/A',
            severity: SEVERITY_LEVELS.HIGH
          });

          findings.push(FindingModel.normalize({
            id: `CACHE_DECEPTION_PATH_OR_CDN_${seenCacheUrls.size}`,
            title: 'Authenticated Route Served by Shared CDN Cache Without private/no-store',
            category: FINDING_CATEGORIES.HEADERS,
            severity: SEVERITY_LEVELS.HIGH,
            confidence: CONFIDENCE_LEVELS.MEDIUM,
            verificationStatus: VERIFICATION_STATUS.OBSERVED,
            affectedUrl: req.url,
            parameter: isStaticConfusionExt ? 'Path Confusion + Cache-Control' : (xCache || 's-maxage'),
            evidence: `Authenticated request to "${req.url}" returned cache indicator (${xCache || cacheControl || 'unkeyed'}) without private/no-store.`,
            explanation: 'CDNs configured to cache by file extension or s-maxage on authenticated routes can store personalized responses for replay via Web Cache Deception (CWE-525).',
            remediation: 'Configure edge cache rules to bypass caching when session cookies/Authorization are present, return "Cache-Control: private, no-store", and verify strict 404 routing on trailing static suffixes.',
            limitations: 'Observed from request credentials combined with CDN cache headers.',
            cwe: 'CWE-525',
            cvss: 6.1
          }));
        }
      }

      // B. Unkeyed Proxy / Cache Reflection Indicators
      if (headers['x-forwarded-host'] || headers['x-original-url'] || headers['x-rewrite-url']) {
        proxyHeaderLeakCount++;
        cacheDiscrepancies.push({
          url: req.url,
          issue: 'PROXY_ROUTING_HEADER_EXPOSED',
          cacheControl: cacheControl || 'Unset',
          vary: vary || 'None',
          proxyStatus: xCache || 'N/A',
          severity: SEVERITY_LEVELS.MEDIUM
        });
      }
    }

    return {
      serviceWorkers,
      cacheDiscrepancies,
      findings,
      stats: {
        serviceWorkersCount: serviceWorkers.length,
        cacheDiscrepanciesCount: cacheDiscrepancies.length,
        cacheDeceptionRiskCount,
        proxyHeaderLeakCount
      }
    };
  }
}
