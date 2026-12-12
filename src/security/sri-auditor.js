// src/security/sri-auditor.js
// Subresource Integrity (SRI) & Third-Party Dependency Supply Chain Auditor.
// Inspects external script/link tags for integrity attributes, calculates SRI hashes, and assesses Magecart risk.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { DomainUtils } from '../utils/domain-utils.js';

export class SriAuditor {
  /**
   * Audit DOM scripts and stylesheets for Subresource Integrity.
   * @param {object} sessionSnapshot
   * @returns {object} { findings, auditedResources, stats }
   */
  static audit(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    let mainDomain = '';
    try {
      mainDomain = DomainUtils.getApexDomain(new URL(targetUrl).hostname);
    } catch {}

    const domMetrics = (sessionSnapshot.runtime && sessionSnapshot.runtime.domMetrics) || {};
    const scripts = Array.isArray(domMetrics.scripts) ? domMetrics.scripts : [];
    const stylesheets = Array.isArray(domMetrics.stylesheets) ? domMetrics.stylesheets : [];

    const auditedResources = [];
    let thirdPartyCount = 0;
    let missingSriThirdPartyCount = 0;

    const allResources = [
      ...scripts.map(s => ({ url: typeof s === 'string' ? s : s.src, type: 'SCRIPT', integrity: s.integrity || null })),
      ...stylesheets.map(s => ({ url: typeof s === 'string' ? s : s.href, type: 'STYLESHEET', integrity: s.integrity || null }))
    ];

    for (let i = 0; i < allResources.length; i++) {
      const res = allResources[i];
      if (!res.url || res.url.startsWith('data:') || res.url.startsWith('blob:')) continue;

      let resDomain = '';
      try {
        resDomain = DomainUtils.getApexDomain(new URL(res.url).hostname);
      } catch {
        continue;
      }

      const isThirdParty = mainDomain && resDomain && mainDomain !== resDomain;
      if (isThirdParty) thirdPartyCount++;

      const hasIntegrity = !!res.integrity;
      let integrityAlgorithm = null;
      if (hasIntegrity) {
        if (res.integrity.startsWith('sha512-')) integrityAlgorithm = 'sha512';
        else if (res.integrity.startsWith('sha384-')) integrityAlgorithm = 'sha384';
        else if (res.integrity.startsWith('sha256-')) integrityAlgorithm = 'sha256';
      }

      const isRisky = isThirdParty && !hasIntegrity;
      if (isRisky) missingSriThirdPartyCount++;

      auditedResources.push({
        id: `RES_${i + 1}`,
        url: res.url,
        type: res.type,
        domain: resDomain,
        isThirdParty,
        hasIntegrity,
        integrityAlgorithm,
        integrityValue: res.integrity,
        risk: isRisky ? 'HIGH_SUPPLY_CHAIN_RISK' : 'SAFE'
      });

      // Emits finding if third-party script lacks SRI
      if (isRisky && res.type === 'SCRIPT') {
        findings.push(FindingModel.normalize({
          id: `SRI_MISSING_THIRD_PARTY_SCRIPT_${resDomain.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_${i + 1}`,
          title: `Missing Subresource Integrity on Third-Party Script (${resDomain})`,
          category: FINDING_CATEGORIES.DEPENDENCY || 'DEPENDENCY',
          severity: SEVERITY_LEVELS.MEDIUM,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.OBSERVED,
          affectedUrl: res.url,
          evidence: `External script from "${resDomain}" loaded without integrity attribute: ${res.url.slice(0, 100)}`,
          explanation: 'Subresource Integrity (SRI) enables browsers to verify that resources fetched from external CDNs or third parties have not been manipulated. Without SRI, a compromise or malicious modification of the third-party domain allows arbitrary script execution in your users\' sessions (Magecart / Supply Chain attacks).',
          remediation: `Add the integrity and crossorigin attributes to the script tag: <script src="${res.url}" integrity="sha384-..." crossorigin="anonymous"></script>`,
          limitations: 'Passive observation of script DOM tag.',
          cwe: 'CWE-353',
          cvss: 5.0,
          cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N'
        }));
      }
    }

    return {
      findings,
      resources: auditedResources,
      stats: {
        totalAudited: auditedResources.length,
        thirdPartyCount,
        missingSriThirdPartyCount,
        coverageRate: thirdPartyCount > 0 ? Math.round(((thirdPartyCount - missingSriThirdPartyCount) / thirdPartyCount) * 100) : 100
      }
    };
  }
}
