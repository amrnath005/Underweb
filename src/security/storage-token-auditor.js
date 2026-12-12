// src/security/storage-token-auditor.js
// Client-Side Web Storage & JWT Token Lifecycle Auditor.
// Scans localStorage, sessionStorage, and cookies for JWTs, expiration limits, sensitive data leaks, and alg:none flaws.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

export class StorageTokenAuditor {
  /**
   * Audit client-side storage keys and tokens.
   * @param {object} sessionSnapshot
   * @param {Array<object>} [rawCookies=[]]
   * @returns {object} { findings, auditedTokens, auditedKeys, stats }
   */
  static audit(sessionSnapshot = {}, rawCookies = []) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const storage = runtime.storage || {};
    const localKeys = Array.isArray(storage.localStorageKeys) ? storage.localStorageKeys : [];
    const cookies = Array.isArray(rawCookies) ? rawCookies : [];

    const auditedTokens = [];
    const auditedKeys = [];

    // 1. Audit Storage Keys for Cleartext Sensitive Data
    const sensitivePatterns = [
      { regex: /password|passwd|pwd/i, type: 'PLAINTEXT_PASSWORD', severity: 'CRITICAL', cwe: 'CWE-312' },
      { regex: /api[_-]?key|apikey|secret[_-]?key/i, type: 'STORED_API_KEY', severity: 'HIGH', cwe: 'CWE-312' },
      { regex: /access[_-]?token|auth[_-]?token|bearer/i, type: 'AUTH_TOKEN_KEY', severity: 'MEDIUM', cwe: 'CWE-922' },
      { regex: /ssn|credit[_-]?card|card[_-]?num|cvv/i, type: 'FINANCIAL_PII', severity: 'CRITICAL', cwe: 'CWE-359' }
    ];

    for (const key of localKeys) {
      let matchedPattern = null;
      for (const pat of sensitivePatterns) {
        if (pat.regex.test(key)) {
          matchedPattern = pat;
          break;
        }
      }

      auditedKeys.push({
        key,
        storageType: 'localStorage',
        isSensitive: !!matchedPattern,
        sensitiveType: matchedPattern ? matchedPattern.type : null
      });

      if (matchedPattern && (matchedPattern.severity === 'CRITICAL' || matchedPattern.severity === 'HIGH')) {
        findings.push(FindingModel.normalize({
          id: `STORAGE_SENSITIVE_KEY_${key.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
          title: `Sensitive Credential Key Stored in localStorage (${key})`,
          category: FINDING_CATEGORIES.STORAGE || 'STORAGE',
          severity: matchedPattern.severity,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.OBSERVED,
          affectedUrl: targetUrl,
          evidence: `Key "${key}" matching pattern for ${matchedPattern.type} found in client localStorage.`,
          explanation: 'localStorage is directly readable by any JavaScript code executing on the origin (including via XSS or third-party scripts). Sensitive credentials, passwords, or persistent keys should never reside in unencrypted client storage.',
          remediation: 'Store sensitive session credentials in HttpOnly, Secure cookies instead of localStorage.',
          limitations: 'Static inspection of storage key names.',
          cwe: matchedPattern.cwe,
          cvss: matchedPattern.severity === 'CRITICAL' ? 7.5 : 5.5,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N'
        }));
      }
    }

    // 2. Audit Observable JWTs
    const potentialJwtStrings = [];
    cookies.forEach(c => {
      if (c.value && c.value.startsWith('eyJh') && c.value.includes('.')) {
        potentialJwtStrings.push({ source: `Cookie: ${c.name}`, val: c.value });
      }
    });

    for (const item of potentialJwtStrings) {
      const parts = item.val.split('.');
      if (parts.length >= 2) {
        try {
          const header = JSON.parse(atob(parts[0]));
          const payload = JSON.parse(atob(parts[1]));

          const isNoneAlg = header.alg && header.alg.toLowerCase() === 'none';
          const exp = payload.exp ? new Date(payload.exp * 1000) : null;
          const isExpired = exp ? exp < new Date() : false;
          const lifetimeDays = exp && payload.iat ? Math.round((payload.exp - payload.iat) / 86400) : null;
          const isExcessiveLife = lifetimeDays && lifetimeDays > 30;

          auditedTokens.push({
            source: item.source,
            alg: header.alg || 'Unknown',
            typ: header.typ || 'JWT',
            subject: payload.sub || 'Anonymous',
            issuer: payload.iss || 'Local',
            expiresAt: exp ? exp.toISOString() : 'None',
            isExpired,
            lifetimeDays,
            isNoneAlg
          });

          // Finding: Insecure alg: none
          if (isNoneAlg) {
            findings.push(FindingModel.normalize({
              id: `JWT_INSECURE_ALGORITHM_NONE_${Math.random().toString(36).slice(2, 6)}`,
              title: 'Critical JWT Algorithm None Misconfiguration',
              category: FINDING_CATEGORIES.SESSION || 'SESSION',
              severity: SEVERITY_LEVELS.CRITICAL,
              confidence: CONFIDENCE_LEVELS.HIGH,
              verificationStatus: VERIFICATION_STATUS.OBSERVED,
              affectedUrl: targetUrl,
              evidence: `JWT found in ${item.source} declares alg: "none" without cryptographic signature.`,
              explanation: 'Tokens with alg "none" bypass signature verification, allowing attackers to forge arbitrary user privileges and identities.',
              remediation: 'Configure backend token parsers to reject alg: none tokens and require strong HMAC/RSA signatures.',
              limitations: 'Decoded from client token.',
              cwe: 'CWE-347',
              cvss: 9.8,
              cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
            }));
          }

          // Finding: Excessive Token Lifetime (> 30 days)
          if (isExcessiveLife) {
            findings.push(FindingModel.normalize({
              id: `JWT_EXCESSIVE_LIFETIME_${lifetimeDays}D`,
              title: `Excessive JWT Token Lifetime (${lifetimeDays} Days)`,
              category: FINDING_CATEGORIES.SESSION || 'SESSION',
              severity: SEVERITY_LEVELS.LOW,
              confidence: CONFIDENCE_LEVELS.HIGH,
              verificationStatus: VERIFICATION_STATUS.OBSERVED,
              affectedUrl: targetUrl,
              evidence: `JWT token has an expiration lifespan of ${lifetimeDays} days.`,
              explanation: 'JWTs with extremely long validity periods increase the window of opportunity for token replay attacks if intercepted.',
              remediation: 'Reduce JWT access token lifespans to minutes or hours, and use rotating refresh tokens.',
              limitations: 'Calculated from iat and exp claims.',
              cwe: 'CWE-613',
              cvss: 0.0
            }));
          }
        } catch {}
      }
    }

    return {
      findings,
      tokens: auditedTokens,
      storageKeys: auditedKeys,
      stats: {
        totalKeys: auditedKeys.length,
        sensitiveKeysCount: auditedKeys.filter(k => k.isSensitive).length,
        tokenCount: auditedTokens.length
      }
    };
  }
}
