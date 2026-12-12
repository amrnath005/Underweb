// src/security/csrf-hygiene-auditor.js
// Cross-Site Request Forgery (CSRF) & State-Changing Request Hygiene Auditor (CWE-352).
// Passively evaluates HTML POST forms for hidden anti-CSRF tokens, cross-origin form actions,
// and state-changing XHR/fetch requests paired with weak cookie SameSite posture.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const ANTI_CSRF_HEADER_NAMES = ['x-csrf-token', 'x-xsrf-token', 'csrf-token', 'xsrf-token', 'x-requested-with', 'authorization'];

export class CsrfHygieneAuditor {
  /**
   * Audit HTML forms, mutating HTTP requests, and session cookie SameSite attributes.
   * @param {object} sessionSnapshot
   * @param {Array<object>} [rawCookies=[]]
   * @returns {object} { vulnerableForms, unprotectedMutations, weakSessionCookies, findings, stats }
   */
  static audit(sessionSnapshot = {}, rawCookies = []) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const domMetrics = runtime.domMetrics || {};
    const forms = Array.isArray(domMetrics.forms) ? domMetrics.forms : [];
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const apis = Array.isArray(runtime.apis) ? runtime.apis : [];
    const cookies = Array.isArray(rawCookies) ? rawCookies : [];

    let pageOrigin = '';
    try { pageOrigin = new URL(targetUrl).origin; } catch {}

    // 1. Audit HTML POST forms without hidden CSRF synchronizer tokens
    const vulnerableForms = [];
    for (const form of forms) {
      if (!form) continue;
      const method = String(form.method || 'GET').toUpperCase();
      if (method !== 'POST') continue;
      if (form.isSearchForm) continue;

      let crossOrigin = !!form.isCrossOriginAction;
      if (!crossOrigin && pageOrigin && form.action) {
        try {
          crossOrigin = new URL(form.action, targetUrl).origin !== pageOrigin;
        } catch {}
      }

      if (!form.hasCsrfToken) {
        vulnerableForms.push({
          action: form.action || targetUrl,
          method,
          hasPassword: !!form.hasPassword,
          hasPayment: !!form.hasPayment,
          isCrossOrigin: crossOrigin
        });
      }
    }

    // 2. Inspect session cookies lacking strict SameSite=Strict/Lax
    const weakSessionCookies = cookies
      .filter(c => c && c.name && /(?:sess|session|token|auth|sid|jwt|connect\.sid|phpsessid)/i.test(c.name))
      .filter(c => {
        const ss = String(c.sameSite || '').toLowerCase();
        return !ss || ss === 'no_restriction' || ss === 'none' || ss === 'unspecified';
      })
      .map(c => ({ name: c.name, sameSite: c.sameSite || 'Unset' }));

    // 3. Audit mutating requests lacking custom CSRF/Bearer headers
    const unprotectedMutations = [];
    const seenUrls = new Set();
    const candidateMutations = [
      ...requests.filter(r => r && MUTATING_METHODS.has(String(r.method || '').toUpperCase())),
      ...apis.filter(a => a && MUTATING_METHODS.has(String(a.method || '').toUpperCase()))
    ];

    for (const req of candidateMutations) {
      if (!req.url || seenUrls.has(`${req.method}:${req.url}`)) continue;
      const reqHeaders = this._normalizeHeaderMap(req.requestHeaders);
      const hasAntiCsrfHeader = ANTI_CSRF_HEADER_NAMES.some(h => Boolean(reqHeaders[h]));
      const ct = String(reqHeaders['content-type'] || '').toLowerCase();
      const isSimpleContentType = !ct || ct.startsWith('application/x-www-form-urlencoded') || ct.startsWith('multipart/form-data') || ct.startsWith('text/plain');

      if (!hasAntiCsrfHeader && (weakSessionCookies.length > 0 || isSimpleContentType)) {
        seenUrls.add(`${req.method}:${req.url}`);
        unprotectedMutations.push({
          url: req.url,
          method: String(req.method).toUpperCase(),
          contentType: ct || 'Unobserved / Default',
          hasAntiCsrfHeader: false,
          weakCookiesCount: weakSessionCookies.length
        });
      }
    }

    if (vulnerableForms.length > 0) {
      const highRiskForm = vulnerableForms.find(f => f.hasPassword || f.hasPayment || f.isCrossOrigin) || vulnerableForms[0];
      findings.push(FindingModel.normalize({
        id: 'CSRF_FORM_MISSING_TOKEN',
        title: `HTML POST Form Missing Anti-CSRF Synchronizer Token (${vulnerableForms.length})`,
        category: FINDING_CATEGORIES.SESSION,
        severity: (highRiskForm.hasPassword || highRiskForm.hasPayment || highRiskForm.isCrossOrigin) ? SEVERITY_LEVELS.HIGH : SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: highRiskForm.action || targetUrl,
        parameter: 'hidden_csrf_token',
        evidence: `POST form submitting to "${highRiskForm.action}" contains no recognizable hidden anti-CSRF token field.`,
        explanation: 'State-changing HTML POST forms without cryptographic CSRF tokens and strict SameSite cookies can be forged from third-party origins in an authenticated browser session (CWE-352).',
        remediation: 'Embed a per-session cryptographic CSRF token (synchronizer token pattern) validated on the server and set session cookies with SameSite=Lax or SameSite=Strict.',
        limitations: 'Passive DOM inspection; custom non-standard token field names or JS-injected headers may mitigate risk if enforced server-side.',
        cwe: 'CWE-352',
        cvss: (highRiskForm.hasPassword || highRiskForm.hasPayment) ? 6.5 : 4.3
      }));
    }

    if (unprotectedMutations.length > 0 && weakSessionCookies.length > 0) {
      const sample = unprotectedMutations[0];
      findings.push(FindingModel.normalize({
        id: 'CSRF_MUTATION_WEAK_SAMESITE',
        title: `Mutating API Request Paired with Weak SameSite Cookie (${weakSessionCookies[0].name})`,
        category: FINDING_CATEGORIES.SESSION,
        severity: SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: sample.url,
        parameter: weakSessionCookies[0].name,
        evidence: `${sample.method} "${sample.url}" lacked anti-CSRF headers while cookie "${weakSessionCookies[0].name}" has SameSite="${weakSessionCookies[0].sameSite}".`,
        explanation: 'When session cookies lack SameSite=Lax/Strict and mutating endpoints do not require custom anti-CSRF headers or Bearer tokens, cross-site requests can carry ambient browser credentials (CWE-352).',
        remediation: 'Enforce SameSite=Lax (or Strict) on session cookies and validate custom X-CSRF-Token headers or Origin/Referer checks on every POST/PUT/PATCH/DELETE route.',
        limitations: 'Passive request/cookie inspection; server-side Origin header validation cannot be directly observed from client telemetry.',
        cwe: 'CWE-352',
        cvss: 6.5
      }));
    }

    return {
      vulnerableForms,
      unprotectedMutations,
      weakSessionCookies,
      findings,
      stats: {
        formsAudited: forms.length,
        vulnerableFormsCount: vulnerableForms.length,
        unprotectedMutationsCount: unprotectedMutations.length,
        weakSessionCookiesCount: weakSessionCookies.length
      }
    };
  }

  static _normalizeHeaderMap(headers) {
    const out = {};
    if (!headers || typeof headers !== 'object') return out;
    for (const [k, v] of Object.entries(headers)) {
      out[String(k).toLowerCase()] = v;
    }
    return out;
  }
}
