// src/security/ssrf-sink-auditor.js
// Server-Side Request Forgery (SSRF) & Internal URL Parameter Surface Auditor (CWE-918).
// Passively inspects observed query strings, POST bodies, and client JS bundle fetch helpers
// for cloud metadata IPs, private RFC1918 destinations, dangerous URI schemes, and webhook/proxy params.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

const SSRF_PARAM_NAME_REGEX = /^(?:url|uri|webhook|webhook_?url|callback|callback_?url|fetch_?url|proxy_?url|proxy|target_?url|image_?url|avatar_?url|import_?url|feed_?url|dest_?url|pdf_?url|endpoint)$/i;
const CLOUD_METADATA_REGEX = /(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|metadata\.azure\.com|fd00:ec2::254)/i;
const PRIVATE_INTERNAL_HOST_REGEX = /(?:^|:\/\/)(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|\[::1\])(?::\d+|\/|$)/i;
const DANGEROUS_SCHEME_REGEX = /^(?:file|gopher|dict|ftp|ldap|tftp):\/\//i;
const PROXY_ENDPOINT_REGEX = /\/(?:api\/)?(?:proxy|fetch|fetch-url|webhook|preview|screenshot|export\/pdf|import-url)(?:[/?#]|$)/i;

export class SsrfSinkAuditor {
  /**
   * Audit session URL, captured requests/APIs, and JS bundles for SSRF surface indicators.
   * @param {object} sessionSnapshot
   * @returns {object} { internalTargets, proxySurfaces, findings, stats }
   */
  static audit(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const apis = Array.isArray(runtime.apis) ? runtime.apis : [];

    const internalTargets = [];
    const proxySurfaces = [];
    const seenInternal = new Set();
    const seenProxy = new Set();

    const inspectKeyValue = (sourceUrl, param, rawVal) => {
      if (rawVal === null || rawVal === undefined) return;
      const val = String(rawVal).trim();
      if (!val || val.length > 500) return;

      const isMetadata = CLOUD_METADATA_REGEX.test(val);
      const isPrivate = PRIVATE_INTERNAL_HOST_REGEX.test(val);
      const isDangerousScheme = DANGEROUS_SCHEME_REGEX.test(val);

      if (isMetadata || isPrivate || isDangerousScheme) {
        const key = `${param}:${val.slice(0, 80)}`;
        if (!seenInternal.has(key)) {
          seenInternal.add(key);
          internalTargets.push({
            sourceUrl,
            parameter: param,
            value: val.slice(0, 120),
            classification: isMetadata ? 'CLOUD_METADATA' : (isDangerousScheme ? 'DANGEROUS_SCHEME' : 'PRIVATE_NETWORK')
          });
        }
        return;
      }

      if ((SSRF_PARAM_NAME_REGEX.test(param) || PROXY_ENDPOINT_REGEX.test(sourceUrl)) && /^https?:\/\//i.test(val)) {
        const pKey = `${sourceUrl.split('?')[0]}:${param}`;
        if (!seenProxy.has(pKey)) {
          seenProxy.add(pKey);
          proxySurfaces.push({
            sourceUrl: sourceUrl.split('?')[0],
            parameter: param,
            sampleTarget: val.slice(0, 100)
          });
        }
      }
    };

    const allEvents = [
      ...(targetUrl ? [{ url: targetUrl }] : []),
      ...requests,
      ...apis
    ];

    for (const item of allEvents) {
      if (!item || !item.url) continue;
      try {
        const u = new URL(item.url, targetUrl);
        for (const [k, v] of u.searchParams.entries()) {
          inspectKeyValue(u.origin + u.pathname, k, v);
        }
      } catch {}

      const body = item.requestBody || item.postData || item.body;
      if (body) {
        this._inspectBody(item.url, body, inspectKeyValue);
      }
    }

    // Check inline/fetched JS bundles for proxy fetch patterns
    const scriptSources = [
      ...(Array.isArray(runtime.inlineScripts) ? runtime.inlineScripts.map((c, i) => ({ source: `inline-${i + 1}`, code: c })) : []),
      ...(Array.isArray(runtime.fetchedScripts) ? runtime.fetchedScripts : [])
    ];
    for (const sc of scriptSources) {
      if (!sc || typeof sc.code !== 'string') continue;
      const m = sc.code.match(/["'`]((?:https?:)?\/[^"'`\s]{0,60}\/(?:proxy|fetch-url|import-url|preview)\?(?:url|target|src)=)[^"'`\s]*/i);
      if (m && !seenProxy.has(m[1])) {
        seenProxy.add(m[1]);
        proxySurfaces.push({
          sourceUrl: sc.source || 'bundle.js',
          parameter: 'url_proxy_route',
          sampleTarget: m[0].slice(0, 100)
        });
      }
    }

    if (internalTargets.length > 0) {
      const hasCloudMetadata = internalTargets.some(t => t.classification === 'CLOUD_METADATA');
      const first = internalTargets[0];
      findings.push(FindingModel.normalize({
        id: 'SSRF_INTERNAL_METADATA_TARGET',
        title: `SSRF Internal Network / Cloud Metadata Target Observed (${first.classification})`,
        category: FINDING_CATEGORIES.PARAMETER,
        severity: hasCloudMetadata ? SEVERITY_LEVELS.CRITICAL : SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: first.sourceUrl,
        parameter: first.parameter,
        evidence: `Parameter "${first.parameter}" transmitted ${first.classification} URI value: "${first.value}".`,
        explanation: 'Transmitting loopback, RFC1918 private IPs, file/gopher schemes, or cloud metadata addresses through user-controllable URL parameters enables Server-Side Request Forgery (CWE-918) against internal services or IAM credentials.',
        remediation: 'Resolve DNS before connecting, block loopback/link-local/RFC1918 IP ranges (especially 169.254.169.254), restrict protocols strictly to HTTPS, enforce IMDSv2 on cloud instances, and validate destination hostnames against an allowlist.',
        limitations: 'Passive request observation; confirms client transmission of internal URL values without proving server-side execution.',
        cwe: 'CWE-918',
        cvss: hasCloudMetadata ? 9.1 : 7.5
      }));
    }

    if (proxySurfaces.length > 0) {
      const sample = proxySurfaces[0];
      findings.push(FindingModel.normalize({
        id: 'SSRF_PROXY_PARAMETER_SURFACE',
        title: `Server Fetch / Webhook URL Surface Detected (${proxySurfaces.length})`,
        category: FINDING_CATEGORIES.PARAMETER,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: sample.sourceUrl,
        parameter: sample.parameter,
        evidence: `Endpoint "${sample.sourceUrl}" accepts external URL parameter "${sample.parameter}" (e.g., "${sample.sampleTarget}").`,
        explanation: 'Server-side URL fetchers, previewers, webhook validators, and PDF exporters require egress IP filtering and strict scheme/host validation to prevent blind SSRF (CWE-918).',
        remediation: 'Route outbound server fetches through an isolated egress proxy that drops private CIDRs, disable HTTP redirects during validation, and enforce hostname allowlists.',
        limitations: 'Identifies SSRF-prone parameters from passive telemetry; server-side IP filtering may already be enforced.',
        cwe: 'CWE-918',
        cvss: 5.3
      }));
    }

    return {
      internalTargets,
      proxySurfaces,
      findings,
      stats: {
        internalTargetsCount: internalTargets.length,
        proxySurfacesCount: proxySurfaces.length
      }
    };
  }

  static _inspectBody(sourceUrl, rawBody, inspectKeyValue) {
    if (typeof rawBody === 'string') {
      const trimmed = rawBody.trim();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          this._walkObject(sourceUrl, JSON.parse(trimmed), 0, inspectKeyValue);
          return;
        } catch {}
      }
      if (trimmed.includes('=')) {
        try {
          const sp = new URLSearchParams(trimmed);
          for (const [k, v] of sp.entries()) inspectKeyValue(sourceUrl, k, v);
        } catch {}
      }
      return;
    }
    if (typeof rawBody === 'object' && rawBody !== null) {
      this._walkObject(sourceUrl, rawBody, 0, inspectKeyValue);
    }
  }

  static _walkObject(sourceUrl, obj, depth, inspectKeyValue) {
    if (!obj || typeof obj !== 'object' || depth > 4) return;
    if (Array.isArray(obj)) {
      obj.slice(0, 8).forEach(item => this._walkObject(sourceUrl, item, depth + 1, inspectKeyValue));
      return;
    }
    for (const [k, v] of Object.entries(obj)) {
      if (v !== null && typeof v !== 'object') {
        inspectKeyValue(sourceUrl, k, v);
      } else if (v && typeof v === 'object') {
        this._walkObject(sourceUrl, v, depth + 1, inspectKeyValue);
      }
    }
  }
}
