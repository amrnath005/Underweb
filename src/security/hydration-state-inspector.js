// src/security/hydration-state-inspector.js
// SSR Hydration & Client-State Leak Inspector.
// Unique browser-native analyzer: inspects window.__NEXT_DATA__, window.__NUXT__,
// __INITIAL_STATE__, and __APOLLO_STATE__ for hidden PII, client-side privilege flags,
// and leaked server secrets serialized into the DOM during SSR hydration (CWE-200, CWE-602).

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

const SENSITIVE_KEY_RULES = [
  { type: 'SECRET_KEY', severity: SEVERITY_LEVELS.CRITICAL, cwe: 'CWE-200', regex: /^(api_?key|secret|secret_?key|private_?key|access_?token|refresh_?token|password_?hash|db_?url|database_?url|stripe_?secret)$/i },
  { type: 'PRIVILEGE_FLAG', severity: SEVERITY_LEVELS.HIGH, cwe: 'CWE-602', regex: /^(is_?admin|is_?super_?admin|admin|role|roles|permissions|bypass_?auth|feature_?flags|is_?staff|is_?moderator)$/i },
  { type: 'PII_DATA', severity: SEVERITY_LEVELS.MEDIUM, cwe: 'CWE-200', regex: /^(email|user_?email|phone|phone_?number|ssn|tax_?id|billing_?address|home_?address|ip_?address)$/i }
];

export class HydrationStateInspector {
  /**
   * Inspect hydrated SSR/SPA state objects in sessionSnapshot.runtime.hydrationStates.
   * @param {object} sessionSnapshot
   * @returns {object} { findings, leakedPaths, stats }
   */
  static inspect(sessionSnapshot = {}) {
    const findings = [];
    const leakedPaths = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const hydrationStates = runtime.hydrationStates || {};

    const storesInspected = Object.keys(hydrationStates);
    let secretCount = 0;
    let privilegeFlagCount = 0;
    let piiCount = 0;

    for (const storeName of storesInspected) {
      const stateObj = hydrationStates[storeName];
      if (!stateObj || typeof stateObj !== 'object') continue;
      this._walk(stateObj, storeName, 0, leakedPaths);
    }

    for (const item of leakedPaths) {
      if (item.type === 'SECRET_KEY') secretCount++;
      else if (item.type === 'PRIVILEGE_FLAG') privilegeFlagCount++;
      else if (item.type === 'PII_DATA') piiCount++;
    }

    if (secretCount > 0) {
      const sample = leakedPaths.find(l => l.type === 'SECRET_KEY');
      findings.push(FindingModel.normalize({
        id: 'HYDRATION_STATE_SECRET_LEAK',
        title: `SSR Hydration State Leaks ${secretCount} Sensitive Secret/Token Field(s)`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.CRITICAL,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: sample.path,
        evidence: `Hydrated state "${sample.path}" exposes sensitive key "${sample.key}" (${sample.preview}).`,
        explanation: 'Server-side rendering (Next.js/Nuxt/Redux) serialized internal secrets or tokens into the HTML hydration payload. Anyone viewing page source or reading window.__NEXT_DATA__ can extract them.',
        remediation: 'Filter server props in getServerSideProps/loaders using explicit DTO allowlists before returning data to the client.',
        limitations: 'Observed in client-side hydrated state; verify whether the value is an intentionally public key vs private secret.',
        cwe: 'CWE-200',
        cvss: 8.2
      }));
    }

    if (privilegeFlagCount > 0) {
      const sample = leakedPaths.find(l => l.type === 'PRIVILEGE_FLAG');
      findings.push(FindingModel.normalize({
        id: 'HYDRATION_CLIENT_PRIVILEGE_FLAGS',
        title: `Hydrated Client State Exposes ${privilegeFlagCount} Privilege / Role Flag(s) (${sample.key})`,
        category: FINDING_CATEGORIES.ACCESS_CONTROL,
        severity: SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: sample.path,
        evidence: `Hydrated state "${sample.path}" contains "${sample.key}: ${sample.preview}".`,
        explanation: 'Exposing role or admin flags in hydrated client state reveals privileged UI paths and risks client-side authorization bypass (CWE-602) if the backend fails to re-verify permissions.',
        remediation: 'Never rely on client-side state flags for authorization; enforce role and ownership checks strictly on every server API endpoint.',
        limitations: 'Client-state observation; does not confirm whether backend endpoints enforce authorization.',
        cwe: 'CWE-602',
        cvss: 6.5
      }));
    }

    if (piiCount > 0) {
      const sample = leakedPaths.find(l => l.type === 'PII_DATA');
      findings.push(FindingModel.normalize({
        id: 'HYDRATION_PII_SERIALIZED',
        title: `SSR Hydration Payload Serializes ${piiCount} PII Field(s) (${sample.key})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: sample.path,
        evidence: `Hydrated state "${sample.path}" contains PII field "${sample.key}" (${sample.preview}).`,
        explanation: 'Serializing full user records (email, phone, address) into SSR hydration JSON increases exposure to XSS exfiltration and CDN caching leaks.',
        remediation: 'Return only the minimal display fields required by the UI component.',
        limitations: 'Observed in hydrated DOM state.',
        cwe: 'CWE-200',
        cvss: 4.3
      }));
    }

    return {
      findings,
      leakedPaths: leakedPaths.slice(0, 60),
      stats: {
        storesInspected: storesInspected.length,
        totalLeaks: leakedPaths.length,
        secretCount,
        privilegeFlagCount,
        piiCount
      }
    };
  }

  static _walk(node, path, depth, results) {
    if (depth > 6 || results.length >= 60 || node === null || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (let i = 0; i < Math.min(node.length, 10); i++) {
        this._walk(node[i], `${path}[${i}]`, depth + 1, results);
      }
      return;
    }

    for (const [key, val] of Object.entries(node)) {
      if (results.length >= 60) break;
      const currentPath = `${path}.${key}`;
      const matchedRule = SENSITIVE_KEY_RULES.find(r => r.regex.test(key));
      if (matchedRule && val !== null && val !== undefined && val !== '') {
        const rawStr = typeof val === 'object' ? JSON.stringify(val) : String(val);
        const preview = matchedRule.type === 'SECRET_KEY' && rawStr.length > 6
          ? `${rawStr.slice(0, 3)}***${rawStr.slice(-2)}`
          : rawStr.slice(0, 60);

        results.push({
          store: path.split('.')[0],
          path: currentPath,
          key,
          type: matchedRule.type,
          severity: matchedRule.severity,
          cwe: matchedRule.cwe,
          preview
        });
      }
      if (typeof val === 'object' && val !== null) {
        this._walk(val, currentPath, depth + 1, results);
      }
    }
  }
}
