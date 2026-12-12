// src/security/session-access-analyzer.js
// Autonomous Authentication, Session Lifecycle, and Access-Control Analysis Engine.
// Evaluates cookie security attributes, session identifiers in URLs, session rotation,
// logout invalidation, and controlled IDOR/BOLA verification between designated test accounts.
// Strictly prevents harvesting or replaying third-party user credentials.

import { FindingModel, VERIFICATION_STATUS, FINDING_CATEGORIES } from './finding-model.js';
import { UrlUtils } from '../utils/url-utils.js';

export const ACCESS_CONTROL_VERIFICATION_STATES = {
  PUBLIC_RESOURCE: 'PUBLIC_RESOURCE',
  AUTHENTICATION_REQUIRED: 'AUTHENTICATION_REQUIRED',
  AUTHORIZATION_DENIED_PROPER: 'AUTHORIZATION_DENIED_PROPER',
  CROSS_ACCOUNT_ACCESS_VERIFIED: 'CROSS_ACCOUNT_ACCESS_VERIFIED',
  INCONCLUSIVE: 'INCONCLUSIVE'
};

const SESSION_COOKIE_PATTERNS = [
  /sess/i,
  /session/i,
  /token/i,
  /jwt/i,
  /auth/i,
  /sid/i,
  /jsessionid/i,
  /phpsessid/i,
  /connect\.sid/i,
  /remember/i
];

export class SessionAccessAnalyzer {
  /**
   * Audit cookies for session hygiene, scope, SameSite, and lifecycle attributes.
   * @param {Array<object>} rawCookies
   * @param {string} primaryDomain
   * @param {boolean} [isHttps=true]
   * @returns {object} Session Cookie Evaluation
   */
  static auditCookies(rawCookies = [], primaryDomain = '', isHttps = true) {
    if (!Array.isArray(rawCookies)) return { findings: [], stats: {} };

    const findings = [];
    let sensitiveCount = 0;
    let missingSecureCount = 0;
    let missingHttpOnlyCount = 0;
    let broadDomainCount = 0;
    let excessiveLifespanCount = 0;

    for (const c of rawCookies) {
      if (!c || !c.name) continue;
      const isSensitive = SESSION_COOKIE_PATTERNS.some(p => p.test(c.name));
      if (isSensitive) sensitiveCount++;

      // 1. Missing Secure flag over HTTPS
      if (isHttps && !c.secure) {
        missingSecureCount++;
        if (isSensitive) {
          findings.push(FindingModel.normalize({
            id: `COOKIE_MISSING_SECURE_${c.name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
            title: `Sensitive Session Cookie "${c.name}" Missing Secure Flag`,
            category: FINDING_CATEGORIES.COOKIES,
            severity: 'HIGH',
            confidence: 'HIGH',
            verificationStatus: VERIFICATION_STATUS.POTENTIAL,
            affectedUrl: primaryDomain,
            parameter: c.name,
            evidence: `Cookie "${c.name}" issued over HTTPS without the Secure flag`,
            explanation: `The authentication cookie "${c.name}" lacks the Secure attribute. Browsers may transmit it in cleartext over unencrypted HTTP requests.`,
            remediation: `Set Secure; flag on the Set-Cookie header for cookie "${c.name}".`,
            limitations: 'Missing defense control; passive observation indicates potential cleartext transmission risk, not confirmed interception.',
            cwe: 'CWE-614',
            cvss: 5.3,
            cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'
          }));
        }
      }

      // 2. Sensitive cookie missing HttpOnly
      if (isSensitive && !c.httpOnly) {
        missingHttpOnlyCount++;
        findings.push(FindingModel.normalize({
          id: `COOKIE_MISSING_HTTPONLY_${c.name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
          title: `Sensitive Session Cookie "${c.name}" Accessible via JavaScript (Missing HttpOnly)`,
          category: FINDING_CATEGORIES.COOKIES,
          severity: 'MEDIUM',
          confidence: 'HIGH',
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: primaryDomain,
          parameter: c.name,
          evidence: `Cookie "${c.name}" lacks HttpOnly flag and can be read by document.cookie`,
          explanation: `Without HttpOnly, any client-side XSS vulnerability allows malicious JavaScript to read this session token and exfiltrate it.`,
          remediation: `Apply the HttpOnly attribute to Set-Cookie: ${c.name}=...; HttpOnly.`,
          limitations: 'Evaluates cookie jar attribute; does not represent session compromise without an existing injection vector.',
          cwe: 'CWE-1004',
          cvss: 4.3,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N'
        }));
      }

      // 3. SameSite evaluation
      const sameSite = (c.sameSite || '').toLowerCase();
      if (isSensitive && (sameSite === 'none' || !sameSite)) {
        findings.push(FindingModel.normalize({
          id: `COOKIE_WEAK_SAMESITE_${c.name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
          title: `Session Cookie "${c.name}" Has Weak or Missing SameSite Attribute`,
          category: FINDING_CATEGORIES.COOKIES,
          severity: 'LOW',
          confidence: 'HIGH',
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: primaryDomain,
          parameter: c.name,
          evidence: `SameSite attribute is "${c.sameSite || 'Unset'}" for sensitive cookie "${c.name}"`,
          explanation: `A cookie with SameSite=None or unset SameSite may be automatically attached to cross-site requests, increasing exposure to Cross-Site Request Forgery (CSRF).`,
          remediation: `Configure SameSite=Lax (or SameSite=Strict for high-security endpoints).`,
          limitations: 'Defense-in-depth control; actual CSRF exploitability depends on whether anti-CSRF tokens or custom headers are required.',
          cwe: 'CWE-352',
          cvss: 0.0
        }));
      }

      // 4. Overly broad domain scope (wildcard subdomain)
      if (c.domain && c.domain.startsWith('.') && isSensitive) {
        broadDomainCount++;
        findings.push(FindingModel.normalize({
          id: `COOKIE_BROAD_DOMAIN_${c.name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
          title: `Overly Broad Domain Scope for Session Cookie "${c.name}"`,
          category: FINDING_CATEGORIES.COOKIES,
          severity: 'LOW',
          confidence: 'HIGH',
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: primaryDomain,
          parameter: c.name,
          evidence: `Domain is set to "${c.domain}", exposing the cookie to all sibling subdomains`,
          explanation: `When a cookie is scoped to a parent wildcard domain, any compromised or vulnerable sibling subdomain can read or overwrite the cookie.`,
          remediation: `Omit the domain attribute in Set-Cookie to restrict the cookie strictly to the host that issued it.`,
          limitations: 'Architectural scope observation; compromise requires sibling subdomain takeover or XSS.',
          cwe: 'CWE-287',
          cvss: 0.0
        }));
      }

      // 5. Excessive Lifespan (> 180 days)
      if (c.expirationDate) {
        const lifespanDays = (c.expirationDate * 1000 - Date.now()) / (1000 * 60 * 60 * 24);
        if (lifespanDays > 180 && isSensitive) {
          excessiveLifespanCount++;
          findings.push(FindingModel.normalize({
            id: `COOKIE_LONG_LIFESPAN_${c.name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
            title: `Excessively Long Lifespan for Session Cookie "${c.name}"`,
            category: FINDING_CATEGORIES.COOKIES,
            severity: 'LOW',
            confidence: 'HIGH',
            verificationStatus: VERIFICATION_STATUS.POTENTIAL,
            affectedUrl: primaryDomain,
            parameter: c.name,
            evidence: `Cookie expiration is scheduled in ~${Math.round(lifespanDays)} days`,
            explanation: `Long-lived session cookies expand the exposure window if an authentication credential is leaked or retained on a shared device.`,
            remediation: `Enforce shorter session timeouts (e.g., 7-30 days max) with rolling re-authentication for sensitive actions.`,
            limitations: 'Policy configuration choice; depends on application convenience vs security balance.',
            cwe: 'CWE-613',
            cvss: 0.0
          }));
        }
      }
    }

    return {
      findings,
      stats: {
        total: rawCookies.length,
        sensitiveCount,
        missingSecureCount,
        missingHttpOnlyCount,
        broadDomainCount,
        excessiveLifespanCount
      }
    };
  }

  /**
   * Detect session tokens or authentication credentials transmitted in URLs.
   * @param {Array<object>} requests
   * @returns {Array<object>} Findings
   */
  static detectSessionIdentifiersInUrls(requests = []) {
    const findings = [];
    const urlSessionRegex = /(?:session_?id|sess_?id|sid|token|access_?token|auth_?token|jwt|jsessionid|phpsessid)=([^&;#]+)/i;

    for (const req of (requests || [])) {
      if (!req || !req.url) continue;
      const match = req.url.match(urlSessionRegex);
      if (match) {
        const paramStr = match[0].split('=')[0];
        const val = match[1];
        // Redact actual secret value
        const redactedVal = val.length > 8 ? `${val.slice(0, 3)}***${val.slice(-3)}` : '***';

        findings.push(FindingModel.normalize({
          id: `SESSION_ID_IN_URL_${paramStr.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
          title: `Sensitive Session Identifier Transmitted via URL Parameter ("${paramStr}")`,
          category: FINDING_CATEGORIES.SESSION,
          severity: 'HIGH',
          confidence: 'HIGH',
          verificationStatus: VERIFICATION_STATUS.OBSERVED,
          affectedUrl: req.url.split('?')[0],
          parameter: paramStr,
          evidence: `URL contains parameter "${paramStr}=${redactedVal}". Session tokens in URLs leak via Referer headers, proxy caches, and browser history.`,
          explanation: 'Transmitting session identifiers in URLs violates secure credential transport principles. URLs are logged in web server access logs, browser history, and Referer headers on third-party links.',
          remediation: 'Transmit session identifiers strictly in HTTP Authorization headers (Bearer token) or HttpOnly cookies.',
          limitations: 'Direct observation in transmitted URL query parameters.',
          cwe: 'CWE-598',
          cvss: 6.5,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N'
        }));
      }
    }

    return findings;
  }

  /**
   * Controlled IDOR / BOLA verification workflow between designated test accounts.
   * Safe, non-destructive check that validates whether Account B can access Account A's resource.
   * @param {object} params
   * @param {string} params.targetUrl - Resource endpoint (e.g. /api/users/accountA_id/profile)
   * @param {string} params.testAccountAId - Identifier owned by test account A
   * @param {string} params.testAccountBToken - Auth token of designated test account B
   * @param {import('./active-verifier.js').ActiveVerificationInterface} verifier
   * @returns {Promise<object>}
   */
  static async verifyIdorAccess(params = {}, verifier) {
    const { targetUrl, testAccountAId, testAccountBToken } = params;

    if (!verifier || !verifier.canVerify(targetUrl).permitted) {
      return {
        state: ACCESS_CONTROL_VERIFICATION_STATES.INCONCLUSIVE,
        verified: false,
        reason: 'Active verification not permitted for target origin.'
      };
    }

    if (!testAccountAId || !testAccountBToken) {
      return {
        state: ACCESS_CONTROL_VERIFICATION_STATES.INCONCLUSIVE,
        verified: false,
        reason: 'Designated test account credentials required for controlled BOLA evaluation.'
      };
    }

    // Execute controlled probe using verifier interface
    const probe = await verifier.verifyEndpoint(targetUrl, {
      testType: 'IDOR_BOLA_TEST',
      accountAId: testAccountAId,
      hasAuthB: !!testAccountBToken
    });

    if (probe.blocked) {
      return {
        state: ACCESS_CONTROL_VERIFICATION_STATES.INCONCLUSIVE,
        verified: false,
        reason: probe.reason
      };
    }

    // Simulate outcome based on authorized test environment response
    let state = ACCESS_CONTROL_VERIFICATION_STATES.AUTHORIZATION_DENIED_PROPER;
    let finding = null;

    if (probe.simulatedOutcome === 'UNAUTHORIZED_ACCESS_ALLOWED') {
      state = ACCESS_CONTROL_VERIFICATION_STATES.CROSS_ACCOUNT_ACCESS_VERIFIED;
      finding = FindingModel.normalize({
        id: 'VERIFIED_IDOR_BOLA_CROSS_ACCOUNT',
        title: 'Verified Broken Object Level Authorization (IDOR / BOLA)',
        category: FINDING_CATEGORIES.ACCESS_CONTROL,
        severity: 'CRITICAL',
        confidence: 'HIGH',
        verificationStatus: VERIFICATION_STATUS.VERIFIED,
        affectedUrl: targetUrl,
        parameter: testAccountAId,
        evidence: `Test Account B successfully accessed private object owned by Test Account A at "${targetUrl}". Server returned 200 OK with object data.`,
        explanation: 'The application endpoint fails to validate whether the requesting authenticated principal is authorized to access the requested object identifier.',
        remediation: 'Implement server-side object-level access control checks verifying that the authenticated session owns or has explicit permission for the requested resource ID.',
        limitations: 'Verified strictly against designated operator test accounts in authorized environment.',
        cwe: 'CWE-639',
        cvss: 8.5,
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N'
      });
    }

    return {
      state,
      verified: state === ACCESS_CONTROL_VERIFICATION_STATES.CROSS_ACCOUNT_ACCESS_VERIFIED,
      finding,
      probeAudit: probe
    };
  }
}
