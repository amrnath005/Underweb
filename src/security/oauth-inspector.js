// src/security/oauth-inspector.js
// OAuth 2.0 & OpenID Connect (OIDC) State-Machine Security Inspector.
// Passively inspects observed authorization redirects and token requests for missing PKCE,
// weak/absent state parameters, implicit flow token leakage, and risky redirect_uri targets.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

export class OAuthInspector {
  /**
   * Inspect observed network requests and current page URL for OAuth 2.0 / OIDC flows.
   * @param {object} sessionSnapshot
   * @returns {object} { flows, findings, stats }
   */
  static inspect(sessionSnapshot = {}) {
    const findings = [];
    const flows = [];
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const candidateUrls = requests.map(r => r && r.url).filter(Boolean);
    if (sessionSnapshot.url) candidateUrls.unshift(sessionSnapshot.url);

    const seenFlowUrls = new Set();
    let missingPkceCount = 0;
    let missingStateCount = 0;
    let implicitLeakCount = 0;

    for (const rawUrl of candidateUrls) {
      let parsed;
      try {
        parsed = new URL(rawUrl);
      } catch {
        continue;
      }

      const params = parsed.searchParams;
      const hashParams = new URLSearchParams((parsed.hash || '').replace(/^#/, ''));
      const clientId = params.get('client_id');
      const responseType = params.get('response_type');
      const redirectUri = params.get('redirect_uri');
      const state = params.get('state');
      const codeChallenge = params.get('code_challenge');
      const codeChallengeMethod = params.get('code_challenge_method');
      const hashToken = hashParams.get('access_token') || hashParams.get('id_token');

      const isOAuthAuthorize = !!(clientId && (responseType || redirectUri || /\/authorize|\/oauth/i.test(parsed.pathname)));
      const isImplicitFragment = !!hashToken;

      if (!isOAuthAuthorize && !isImplicitFragment) continue;

      const dedupKey = `${parsed.origin}${parsed.pathname}:${clientId || 'fragment'}:${responseType || ''}`;
      if (seenFlowUrls.has(dedupKey)) continue;
      seenFlowUrls.add(dedupKey);

      const flowIssues = [];

      // 1. Implicit Flow / Fragment Token Exposure
      if (isImplicitFragment || (responseType && /\btoken\b/i.test(responseType) && !/\bcode\b/i.test(responseType))) {
        implicitLeakCount++;
        flowIssues.push('IMPLICIT_TOKEN_EXPOSURE');
        findings.push(FindingModel.normalize({
          id: `OAUTH_IMPLICIT_FLOW_EXPOSURE_${flows.length + 1}`,
          title: 'Legacy OAuth 2.0 Implicit Flow / URL Fragment Token Exposure',
          category: FINDING_CATEGORIES.OAUTH || FINDING_CATEGORIES.SESSION,
          severity: SEVERITY_LEVELS.HIGH,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.OBSERVED,
          affectedUrl: `${parsed.origin}${parsed.pathname}`,
          parameter: isImplicitFragment ? '#access_token' : 'response_type',
          evidence: isImplicitFragment
            ? 'Access/ID token observed directly in URL hash fragment (#access_token).'
            : `OAuth authorization request uses legacy response_type="${responseType}".`,
          explanation: 'OAuth 2.0 Implicit Flow exposes bearer tokens in browser history, Referer headers, and JS-accessible URL fragments. OAuth 2.1 deprecates Implicit Flow in favor of Authorization Code + PKCE.',
          remediation: 'Migrate to Authorization Code Flow with PKCE (response_type=code & code_challenge_method=S256).',
          limitations: 'Observed from authorization request/redirect URL.',
          cwe: 'CWE-598',
          cvss: 6.5
        }));
      }

      // 2. Missing PKCE on Authorization Code Flow
      if (responseType && /\bcode\b/i.test(responseType) && !codeChallenge) {
        missingPkceCount++;
        flowIssues.push('MISSING_PKCE');
        findings.push(FindingModel.normalize({
          id: `OAUTH_MISSING_PKCE_${flows.length + 1}`,
          title: 'OAuth 2.0 Authorization Code Flow Missing PKCE (code_challenge)',
          category: FINDING_CATEGORIES.OAUTH || FINDING_CATEGORIES.SESSION,
          severity: SEVERITY_LEVELS.MEDIUM,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.OBSERVED,
          affectedUrl: `${parsed.origin}${parsed.pathname}`,
          parameter: 'code_challenge',
          evidence: `Authorization request for client_id="${clientId}" with response_type="${responseType}" omits code_challenge.`,
          explanation: 'Without Proof Key for Code Exchange (PKCE), intercepted authorization codes in public clients or mobile/SPA redirects can be exchanged by an attacker.',
          remediation: 'Require PKCE with code_challenge_method=S256 on all OAuth 2.0 authorization code requests.',
          limitations: 'Observed from query parameters; confidential server-side clients may mitigate with client_secret.',
          cwe: 'CWE-345',
          cvss: 5.3
        }));
      } else if (codeChallengeMethod && codeChallengeMethod.toLowerCase() === 'plain') {
        flowIssues.push('WEAK_PKCE_PLAIN');
        findings.push(FindingModel.normalize({
          id: `OAUTH_WEAK_PKCE_PLAIN_${flows.length + 1}`,
          title: 'OAuth 2.0 PKCE Uses Weak "plain" Challenge Method',
          category: FINDING_CATEGORIES.OAUTH || FINDING_CATEGORIES.SESSION,
          severity: SEVERITY_LEVELS.MEDIUM,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.OBSERVED,
          affectedUrl: `${parsed.origin}${parsed.pathname}`,
          parameter: 'code_challenge_method',
          evidence: 'code_challenge_method=plain observed instead of S256.',
          explanation: 'The "plain" PKCE method sends the code_verifier unhashed, defeating PKCE protection if the authorization URL is logged or intercepted.',
          remediation: 'Enforce code_challenge_method=S256.',
          limitations: 'Observed from authorization query parameters.',
          cwe: 'CWE-327',
          cvss: 4.3
        }));
      }

      // 3. Missing or Low-Entropy State Parameter (CSRF)
      if (isOAuthAuthorize && (!state || state.length < 8)) {
        missingStateCount++;
        flowIssues.push(!state ? 'MISSING_STATE' : 'WEAK_STATE');
        findings.push(FindingModel.normalize({
          id: `OAUTH_WEAK_STATE_${flows.length + 1}`,
          title: !state
            ? 'OAuth 2.0 Authorization Request Missing "state" Parameter (Login CSRF)'
            : 'OAuth 2.0 "state" Parameter Has Low Entropy',
          category: FINDING_CATEGORIES.OAUTH || FINDING_CATEGORIES.SESSION,
          severity: SEVERITY_LEVELS.HIGH,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.OBSERVED,
          affectedUrl: `${parsed.origin}${parsed.pathname}`,
          parameter: 'state',
          evidence: !state
            ? `Authorization URL for client_id="${clientId}" has no state parameter.`
            : `OAuth state parameter length is only ${state.length} characters.`,
          explanation: 'Without a high-entropy, session-bound state parameter, attackers can force a victim browser to complete an attacker-controlled OAuth callback (Login CSRF / account linking attack).',
          remediation: 'Generate a cryptographically random state value (>= 128 bits) bound to the user session and validate it strictly on callback.',
          limitations: 'Observed from authorization request URL.',
          cwe: 'CWE-352',
          cvss: 6.1
        }));
      }

      // 4. Insecure HTTP redirect_uri
      if (redirectUri && /^http:\/\//i.test(redirectUri) && !/^http:\/\/(localhost|127\.0\.0\.1)/i.test(redirectUri)) {
        flowIssues.push('INSECURE_REDIRECT_URI');
        findings.push(FindingModel.normalize({
          id: `OAUTH_INSECURE_REDIRECT_URI_${flows.length + 1}`,
          title: 'OAuth 2.0 Redirect URI Uses Unencrypted HTTP',
          category: FINDING_CATEGORIES.OAUTH || FINDING_CATEGORIES.TRANSPORT,
          severity: SEVERITY_LEVELS.HIGH,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.OBSERVED,
          affectedUrl: `${parsed.origin}${parsed.pathname}`,
          parameter: 'redirect_uri',
          evidence: `redirect_uri="${redirectUri}" transmits authorization codes over cleartext HTTP.`,
          explanation: 'Redirecting OAuth authorization codes or tokens to an unencrypted HTTP URI allows network eavesdroppers to intercept credentials.',
          remediation: 'Require HTTPS for all non-localhost redirect_uri values.',
          limitations: 'Observed from authorization query parameters.',
          cwe: 'CWE-319',
          cvss: 7.4
        }));
      }

      flows.push({
        endpoint: `${parsed.origin}${parsed.pathname}`,
        clientId: clientId || 'N/A',
        responseType: responseType || (isImplicitFragment ? 'implicit_fragment' : 'unknown'),
        pkceMethod: codeChallenge ? (codeChallengeMethod || 'plain') : 'NONE',
        hasState: !!state,
        redirectUri: redirectUri || 'N/A',
        issues: flowIssues
      });
    }

    return {
      flows,
      findings,
      stats: {
        flowsObserved: flows.length,
        missingPkceCount,
        missingStateCount,
        implicitLeakCount
      }
    };
  }
}
