// src/security/third-party-risk-scorer.js
// Passive Third-Party Vendor Blast-Radius Risk Scorer (Category 46).
// Ranks external hosts observed during a session by script execution privilege,
// missing SRI, cookie/auth involvement, tracker classification, HTTP downgrade, and error rates.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { UrlUtils } from '../utils/url-utils.js';
import { DomainUtils } from '../utils/domain-utils.js';

const TRACKER_HINT_RE = /(?:analytics|doubleclick|googlesyndication|googletagmanager|facebook\.net|connect\.facebook|hotjar|clarity|mixpanel|segment|amplitude|tiktok|ads|pixel|intercom|crisp|zendesk|hubspot|fullstory|logrocket)/i;

export class ThirdPartyRiskScorer {
  /**
   * Score every third-party host observed in requests and surface high-risk script vendors.
   * @param {object} [sessionSnapshot={}]
   * @param {object} [sriReport={}]
   * @returns {object} { vendors, highestRiskVendor, findings, stats }
   */
  static analyze(sessionSnapshot = {}, sriReport = {}) {
    const mainUrl = String(sessionSnapshot?.url || '');
    const primaryApex = sessionSnapshot?.primaryApex || (mainUrl ? DomainUtils.getApexDomain(UrlUtils.getHostname(mainUrl)) : '');
    const requests = Array.isArray(sessionSnapshot?.requests) ? sessionSnapshot.requests : [];
    const missingSriUrls = new Set(
      (Array.isArray(sriReport?.missingSri) ? sriReport.missingSri : [])
        .map(m => (typeof m === 'string' ? m : m?.url))
        .filter(Boolean)
    );

    const byHost = new Map();
    for (const r of requests) {
      if (!r || !r.url || !String(r.url).startsWith('http')) continue;
      const host = r.host || UrlUtils.getHostname(r.url);
      if (!host) continue;
      if (primaryApex && DomainUtils.isFirstParty(host, primaryApex)) continue;

      if (!byHost.has(host)) {
        byHost.set(host, {
          host,
          requests: 0,
          scripts: 0,
          missingSri: 0,
          httpInsecure: 0,
          errorCount: 0,
          hasCookiesOrAuth: false,
          isTracker: TRACKER_HINT_RE.test(host)
        });
      }
      const v = byHost.get(host);
      v.requests++;
      const isScript = r.type === 'script' || /\.m?js(\?|$)/i.test(r.url);
      if (isScript) {
        v.scripts++;
        if (missingSriUrls.has(r.url)) v.missingSri++;
      }
      if (String(r.url).startsWith('http://')) v.httpInsecure++;
      if (Number(r.status || 0) >= 400) v.errorCount++;

      const reqHdr = r.requestHeaders || {};
      const resHdr = r.responseHeaders || {};
      const hasCookieHeader = Object.keys(reqHdr).some(k => /^(cookie|authorization)$/i.test(k))
        || Object.keys(resHdr).some(k => /^set-cookie$/i.test(k));
      if (hasCookieHeader) v.hasCookiesOrAuth = true;
    }

    const vendors = Array.from(byHost.values()).map(v => {
      let score = 0;
      const reasons = [];
      if (v.scripts > 0) { score += 35; reasons.push(`executes JS (${v.scripts})`); }
      if (v.missingSri > 0) { score += 20; reasons.push(`missing SRI (${v.missingSri})`); }
      if (v.httpInsecure > 0) { score += 30; reasons.push('cleartext HTTP'); }
      if (v.hasCookiesOrAuth) { score += 15; reasons.push('cookies/auth header'); }
      if (v.isTracker) { score += 15; reasons.push('tracker/widget'); }
      if (v.errorCount > 0) { score += 10; reasons.push(`HTTP errors (${v.errorCount})`); }
      const riskScore = Math.min(100, score);
      const tier = riskScore >= 70 ? 'HIGH' : (riskScore >= 40 ? 'MEDIUM' : 'LOW');
      return { host: v.host, riskScore, tier, requests: v.requests, scripts: v.scripts, reasons };
    }).sort((a, b) => b.riskScore - a.riskScore || b.requests - a.requests);

    const highRiskVendors = vendors.filter(v => v.riskScore >= 70);
    const findings = [];
    if (highRiskVendors.length > 0) {
      const top = highRiskVendors[0];
      findings.push(FindingModel.normalize({
        id: 'VENDOR_HIGH_RISK_THIRD_PARTY',
        title: `High-Risk Third-Party Script Vendor(s) Observed (${highRiskVendors.length}: top ${top.host}, ${top.riskScore}/100)`,
        category: FINDING_CATEGORIES.DEPENDENCY,
        severity: top.reasons.includes('cleartext HTTP') ? SEVERITY_LEVELS.HIGH : SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: `https://${top.host}/`,
        parameter: top.host,
        evidence: highRiskVendors.slice(0, 4).map(v => `${v.host} (${v.riskScore}/100: ${v.reasons.join(', ')})`).join(' | '),
        explanation: 'External script vendors execute with full access to the page DOM and user session. Vendors combining executable JS, missing SRI, tracker behavior, cookies, or errors carry elevated supply-chain blast radius.',
        remediation: 'Audit whether each vendor is required, pin immutable versioned script URLs with `integrity` (SRI) attributes, and tighten CSP `script-src` / `connect-src`.',
        limitations: 'Risk score is a relative passive prioritization metric; it does not imply the vendor is compromised.',
        cwe: 'CWE-829',
        cvss: top.reasons.includes('cleartext HTTP') ? 7.4 : 4.9,
        findingType: 'CONFIRMED',
        isControlMissing: true
      }));
    }

    return {
      vendors,
      highestRiskVendor: vendors[0] || null,
      findings,
      stats: {
        totalVendors: vendors.length,
        highRiskCount: highRiskVendors.length,
        mediumRiskCount: vendors.filter(v => v.tier === 'MEDIUM').length,
        lowRiskCount: vendors.filter(v => v.tier === 'LOW').length
      }
    };
  }
}
