// src/security/auth-cache-auditor.js
// Passive Authentication, Cache-Control & Sensitive Redirect Hygiene Auditor (Category 44).
// Detects cacheable authenticated/sensitive responses, CORS responses missing Vary: Origin,
// TLS-downgrading or token-leaking redirects, HTTP Basic auth challenges,
// RFC 6265bis __Host- / __Secure- cookie prefix violations, and shared-cache Vary: Cookie gaps.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { Parsers } from '../utils/parsers.js';

const SENSITIVE_PATH_RE = /\/(?:api|auth|account|profile|admin|billing|settings|oauth|session|wallet|checkout|orders?)(?:\/|$|\?)/i;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const TOKEN_QUERY_RE = /[?&#](?:token|access_token|id_token|refresh_token|jwt|session|sessionid|sid|code|password|api_key|secret)=/i;

function getRawSetCookies(headersObj) {
  if (!headersObj) return [];
  if (Array.isArray(headersObj)) {
    return headersObj
      .filter(h => h && String(h.name || '').toLowerCase() === 'set-cookie')
      .map(h => String(h.value || ''));
  }
  if (typeof headersObj === 'object') {
    for (const [k, v] of Object.entries(headersObj)) {
      if (String(k).toLowerCase() === 'set-cookie') {
        if (Array.isArray(v)) return v.map(String);
        return String(v || '').split(/,(?=\s*[A-Za-z0-9_!#$%&'*+.^`|~-]+=)/).map(s => s.trim()).filter(Boolean);
      }
    }
  }
  return [];
}

function parseMaxAge(cc) {
  const m = String(cc || '').match(/\b(?:s-)?maxage\s*=\s*(\d+)/i);
  return m ? Number(m[1]) : 0;
}

export class AuthCacheAuditor {
  /**
   * Passively audit auth/cache-control/redirect/prefix hygiene across main document and captured HTTP responses.
   * @param {object} [sessionSnapshot={}]
   * @param {Record<string, string>|Array<object>} [mainHeadersRaw={}]
   * @returns {object} { cacheableSensitive, corsMissingVaryOrigin, unsafeRedirects, basicAuthChallenges, cookiePrefixViolations, missingVaryCookie, findings, stats }
   */
  static analyze(sessionSnapshot = {}, mainHeadersRaw = {}) {
    const mainUrl = String(sessionSnapshot?.url || '');
    const isMainHttps = mainUrl.startsWith('https://');
    const requests = Array.isArray(sessionSnapshot?.requests) ? sessionSnapshot.requests : [];
    const mainHeaders = Parsers.normalizeHeaders(mainHeadersRaw);
    const findings = [];

    const cacheableSensitive = [];
    const corsMissingVaryOrigin = [];
    const unsafeRedirects = [];
    const basicAuthChallenges = [];
    const cookiePrefixViolations = [];
    const missingVaryCookie = [];

    const seenPrefix = new Set();

    const inspectResponse = ({ url, status, reqHeadersRaw, resHeadersRaw }) => {
      if (!url || !resHeadersRaw) return;
      const resMap = Parsers.normalizeHeaders(resHeadersRaw);
      const reqMap = Parsers.normalizeHeaders(reqHeadersRaw || {});
      const cc = String(resMap.get('cache-control') || '').toLowerCase();
      const vary = String(resMap.get('vary') || '').toLowerCase();
      const acao = String(resMap.get('access-control-allow-origin') || '').trim();
      const location = String(resMap.get('location') || '').trim();
      const wwwAuth = String(resMap.get('www-authenticate') || '').trim();
      const setCookies = getRawSetCookies(resHeadersRaw);
      const hasAuthReq = Boolean(reqMap.get('authorization') || reqMap.get('x-api-key'));
      const isSensitivePath = SENSITIVE_PATH_RE.test(url);
      const hasNoStore = /\bno-store\b/.test(cc);
      const hasPrivate = /\bprivate\b/.test(cc);
      const hasPublic = /\bpublic\b/.test(cc);
      const hasSMaxAge = /\bs-maxage\s*=\s*[1-9]\d*/.test(cc);
      const maxAge = parseMaxAge(cc);

      // 1. Cacheable sensitive / authenticated response
      if (status === 200 && (isSensitivePath || hasAuthReq || setCookies.length > 0)) {
        if (hasPublic || hasSMaxAge || ((hasAuthReq || setCookies.length > 0) && !hasNoStore && !hasPrivate && maxAge > 0)) {
          cacheableSensitive.push({ url, cacheControl: cc || '(missing)', reason: hasPublic ? 'public' : (hasSMaxAge ? 's-maxage' : 'max-age>0') });
        }
      }

      // 2. Shared-proxy cache lacking Vary: Cookie / Authorization when auth/Set-Cookie present
      if (status === 200 && (hasAuthReq || setCookies.length > 0) && (hasPublic || hasSMaxAge)) {
        const hasVaryCookie = vary.includes('cookie') || vary.includes('authorization') || vary.includes('*');
        if (!hasVaryCookie) {
          missingVaryCookie.push({ url, cacheControl: cc, vary: vary || '(missing)' });
        }
      }

      // 3. Dynamic ACAO (specific origin) without Vary: Origin
      if (acao && acao !== '*' && acao.toLowerCase() !== 'null') {
        const hasVaryOrigin = vary.includes('origin') || vary.includes('*');
        if (!hasVaryOrigin) {
          corsMissingVaryOrigin.push({ url, acao, vary: vary || '(missing)' });
        }
      }

      // 4. Redirect downgrade or secret/token in Location header
      if (REDIRECT_STATUSES.has(status) && location) {
        const downgraded = (url.startsWith('https://') || isMainHttps) && location.toLowerCase().startsWith('http://');
        const leaksToken = TOKEN_QUERY_RE.test(location);
        if (downgraded || leaksToken) {
          unsafeRedirects.push({ url, status, location: leaksToken ? location.replace(/=[^&#]+/g, '=<REDACTED>') : location, downgraded, leaksToken });
        }
      }

      // 5. HTTP Basic auth challenge
      if (status === 401 && /^basic\b/i.test(wwwAuth)) {
        basicAuthChallenges.push({ url, overHttp: url.startsWith('http://'), challenge: wwwAuth.slice(0, 60) });
      }

      // 6. RFC 6265bis __Host- and __Secure- cookie prefix violations
      for (const rawCookie of setCookies) {
        const parts = rawCookie.split(';').map(p => p.trim());
        const nameVal = parts[0] || '';
        const eq = nameVal.indexOf('=');
        if (eq <= 0) continue;
        const name = nameVal.slice(0, eq).trim();
        const attrs = parts.slice(1).map(a => a.toLowerCase());
        const hasSecure = attrs.some(a => a === 'secure');
        const hasDomain = attrs.some(a => a.startsWith('domain='));
        const pathAttr = attrs.find(a => a.startsWith('path='));
        const hasRootPath = pathAttr === 'path=/';

        if (name.startsWith('__Host-')) {
          const issues = [];
          if (!hasSecure) issues.push('missing Secure');
          if (hasDomain) issues.push('must omit Domain');
          if (!hasRootPath) issues.push('must set Path=/');
          if (issues.length > 0 && !seenPrefix.has(name)) {
            seenPrefix.add(name);
            cookiePrefixViolations.push({ url, cookieName: name, prefix: '__Host-', issues });
          }
        } else if (name.startsWith('__Secure-') && !hasSecure && !seenPrefix.has(name)) {
          seenPrefix.add(name);
          cookiePrefixViolations.push({ url, cookieName: name, prefix: '__Secure-', issues: ['missing Secure'] });
        }
      }
    };

    if (mainHeaders.size > 0) {
      inspectResponse({ url: mainUrl, status: 200, reqHeadersRaw: {}, resHeadersRaw: mainHeadersRaw });
    }
    for (const r of requests) {
      if (!r || !r.url || !r.responseHeaders) continue;
      inspectResponse({
        url: r.url,
        status: Number(r.status || 0),
        reqHeadersRaw: r.requestHeaders || {},
        resHeadersRaw: r.responseHeaders
      });
    }

    if (cacheableSensitive.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'AUTHCACHE_SENSITIVE_RESPONSE_CACHEABLE',
        title: `Sensitive or Authenticated Response Marked Cacheable (${cacheableSensitive.length})`,
        category: FINDING_CATEGORIES.SESSION,
        severity: SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: cacheableSensitive[0].url,
        parameter: 'Cache-Control',
        evidence: cacheableSensitive.slice(0, 3).map(c => `${c.url} [${c.cacheControl}]`).join(' | '),
        explanation: 'Responses on sensitive endpoints or carrying Authorization/Set-Cookie headers are marked `public`, `s-maxage`, or cacheable `max-age`, risking exposure via shared CDNs, corporate proxies, or browser back-button history.',
        remediation: 'Set `Cache-Control: no-store, private` and `Pragma: no-cache` on authenticated, account, billing, and token-issuing responses.',
        limitations: 'Assessed passively from response Cache-Control and request/Set-Cookie indicators.',
        cwe: 'CWE-524',
        cvss: 6.5,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    if (missingVaryCookie.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'AUTHCACHE_AUTH_RESPONSE_MISSING_VARY_COOKIE',
        title: `Shared-Cache Auth Response Missing Vary: Cookie/Authorization (${missingVaryCookie.length})`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: missingVaryCookie[0].url,
        parameter: 'Vary',
        evidence: missingVaryCookie.slice(0, 3).map(m => `${m.url} [cc=${m.cacheControl}; vary=${m.vary}]`).join(' | '),
        explanation: 'Caching an authenticated or Set-Cookie response with `public` or `s-maxage` without `Vary: Cookie, Authorization` can let a CDN serve one user’s response to another.',
        remediation: 'Prefer `Cache-Control: no-store, private` for personalized responses; if caching is required, explicitly key the cache with `Vary: Cookie, Authorization`.',
        limitations: 'CDN edge rules outside observed headers may still bypass caching.',
        cwe: 'CWE-525',
        cvss: 5.9,
        findingType: 'CONFIRMED',
        isControlMissing: true
      }));
    }

    if (corsMissingVaryOrigin.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'AUTHCACHE_CORS_MISSING_VARY_ORIGIN',
        title: `Dynamic CORS Response Missing Vary: Origin (${corsMissingVaryOrigin.length})`,
        category: FINDING_CATEGORIES.CORS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: corsMissingVaryOrigin[0].url,
        parameter: 'Vary: Origin',
        evidence: corsMissingVaryOrigin.slice(0, 3).map(c => `${c.url} [ACAO=${c.acao}; vary=${c.vary}]`).join(' | '),
        explanation: 'When a server returns a specific `Access-Control-Allow-Origin` without `Vary: Origin`, shared caches may store that header and serve it to other origins (or break CORS unexpectedly).',
        remediation: 'Append `Vary: Origin` whenever `Access-Control-Allow-Origin` varies dynamically by request origin.',
        limitations: 'Only applies if responses are cached by a proxy/CDN or browser cache across multiple origins.',
        cwe: 'CWE-349',
        cvss: 4.3,
        findingType: 'CONFIRMED',
        isControlMissing: true
      }));
    }

    if (unsafeRedirects.length > 0) {
      const hasToken = unsafeRedirects.some(u => u.leaksToken);
      const hasDowngrade = unsafeRedirects.some(u => u.downgraded);
      findings.push(FindingModel.normalize({
        id: 'AUTHCACHE_UNSAFE_REDIRECT_LOCATION',
        title: hasToken
          ? `Redirect Location Exposes Token/Code in Query String (${unsafeRedirects.length})`
          : `HTTPS-to-HTTP TLS Downgrade Redirect Observed (${unsafeRedirects.length})`,
        category: FINDING_CATEGORIES.TRANSPORT,
        severity: hasToken ? SEVERITY_LEVELS.HIGH : SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: unsafeRedirects[0].url,
        parameter: 'Location',
        evidence: unsafeRedirects.slice(0, 3).map(u => `${u.status} ${u.url} -> ${u.location}`).join(' | '),
        explanation: hasToken
          ? 'Passing tokens, session IDs, or secrets in redirect query strings exposes them in browser history, server logs, and Referer headers.'
          : 'Redirecting from HTTPS to cleartext HTTP strips transport encryption and exposes requests to interception.',
        remediation: hasToken
          ? 'Transmit tokens via HTTP POST bodies, HttpOnly cookies, or short-lived single-use OAuth authorization codes with PKCE.'
          : 'Ensure all redirect targets enforce `https://` URLs and enable HSTS.',
        limitations: hasDowngrade ? 'Downgrade observed in redirect Location header.' : 'Redacted token value in evidence.',
        cwe: 'CWE-598',
        cvss: hasToken ? 7.1 : 5.4,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    if (basicAuthChallenges.length > 0) {
      const overHttp = basicAuthChallenges.some(b => b.overHttp);
      findings.push(FindingModel.normalize({
        id: 'AUTHCACHE_BASIC_AUTH_CHALLENGE',
        title: `HTTP Basic Authentication Challenge Observed${overHttp ? ' Over Cleartext HTTP' : ''} (${basicAuthChallenges.length})`,
        category: FINDING_CATEGORIES.SESSION,
        severity: overHttp ? SEVERITY_LEVELS.HIGH : SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: basicAuthChallenges[0].url,
        parameter: 'WWW-Authenticate',
        evidence: basicAuthChallenges.slice(0, 3).map(b => `${b.url} [${b.challenge}]`).join(' | '),
        explanation: overHttp
          ? 'HTTP Basic authentication over plain HTTP sends Base64-encoded credentials in cleartext on every request.'
          : 'HTTP Basic authentication lacks built-in CSRF/logout controls, MFA, and rate-limiting compared to modern session or OAuth2/OIDC flows.',
        remediation: 'Enforce HTTPS exclusively and migrate interactive endpoints to HttpOnly cookie sessions or OAuth 2.0/OIDC with MFA and lockout controls.',
        limitations: 'Common on staging/internal gateways; evaluate exposure context.',
        cwe: 'CWE-319',
        cvss: overHttp ? 7.5 : 3.1,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    if (cookiePrefixViolations.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'AUTHCACHE_COOKIE_PREFIX_VIOLATION',
        title: `RFC 6265bis Cookie Prefix Violation (${cookiePrefixViolations.map(v => v.cookieName).slice(0, 2).join(', ')})`,
        category: FINDING_CATEGORIES.COOKIES,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: cookiePrefixViolations[0].url,
        parameter: cookiePrefixViolations[0].cookieName,
        evidence: cookiePrefixViolations.slice(0, 3).map(v => `${v.cookieName} (${v.prefix}): ${v.issues.join(', ')}`).join(' | '),
        explanation: 'Cookies using `__Host-` or `__Secure-` prefixes must satisfy strict browser invariants; violating them causes browsers to drop the cookie or weaken cookie-tossing protection.',
        remediation: 'For `__Host-*` cookies, set `Secure; Path=/` and omit `Domain`. For `__Secure-*` cookies, always include `Secure`.',
        limitations: 'Checked directly from captured Set-Cookie response headers.',
        cwe: 'CWE-614',
        cvss: 4.8,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    return {
      cacheableSensitive,
      corsMissingVaryOrigin,
      unsafeRedirects,
      basicAuthChallenges,
      cookiePrefixViolations,
      missingVaryCookie,
      findings,
      stats: {
        cacheableSensitiveCount: cacheableSensitive.length,
        corsMissingVaryOriginCount: corsMissingVaryOrigin.length,
        unsafeRedirectsCount: unsafeRedirects.length,
        basicAuthChallengesCount: basicAuthChallenges.length,
        cookiePrefixViolationsCount: cookiePrefixViolations.length,
        missingVaryCookieCount: missingVaryCookie.length
      }
    };
  }
}
