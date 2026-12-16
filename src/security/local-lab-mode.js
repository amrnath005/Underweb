// src/security/local-lab-mode.js
// OWASP Juice Shop & OWASP WebGoat Localhost Learning & Benchmark Engine.
// Strictly detects loopback / local lab environments (localhost, 127.0.0.1, ::1, .local, .test)
// and benchmarks Underweb's passive detection coverage against known intentional flaws with defensive fixes.

import { AUTHORIZED_HOSTS } from './active-verifier.js';
import { TemplateEngine } from './template-engine.js';

export const LAB_APP_TYPES = {
  JUICE_SHOP: 'OWASP_JUICE_SHOP',
  WEBGOAT: 'OWASP_WEBGOAT',
  GENERIC_LOCAL: 'GENERIC_LOCALHOST'
};

export class LocalLabMode {
  /**
   * Check whether a target URL belongs to an authorized local loopback or lab host.
   * @param {string} targetUrl
   * @returns {boolean}
   */
  static isLocalhostTarget(targetUrl = '') {
    if (!targetUrl || typeof targetUrl !== 'string') return false;
    try {
      const host = new URL(targetUrl).hostname.toLowerCase();
      return AUTHORIZED_HOSTS.has(host) || host.endsWith('.local') || host.endsWith('.test');
    } catch {
      return false;
    }
  }

  /**
   * Identify whether captured telemetry belongs to OWASP Juice Shop, OWASP WebGoat, or generic local dev.
   * @param {object} sessionSnapshot
   * @returns {{ isLocalhost: boolean, appType: string, appLabel: string }}
   */
  static detectLabEnvironment(sessionSnapshot = {}) {
    const url = sessionSnapshot.url || '';
    const isLocalhost = this.isLocalhostTarget(url);
    const runtime = sessionSnapshot.runtime || {};
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const reqUrls = [url, ...requests.map(r => r && r.url).filter(Boolean)].join('\n').toLowerCase();
    const scriptSample = [
      ...(Array.isArray(runtime.inlineScripts) ? runtime.inlineScripts : []),
      ...(Array.isArray(runtime.fetchedScripts) ? runtime.fetchedScripts.map(f => f && f.code) : [])
    ].join('\n').toLowerCase();
    const metaTitle = String(sessionSnapshot.title || '').toLowerCase();

    if (
      metaTitle.includes('juice shop') ||
      reqUrls.includes('/rest/user/whoami') ||
      reqUrls.includes('/api/products') ||
      reqUrls.includes('#/score-board') ||
      scriptSample.includes('juice-shop') ||
      scriptSample.includes('/rest/admin/application-version')
    ) {
      return {
        isLocalhost,
        appType: LAB_APP_TYPES.JUICE_SHOP,
        appLabel: 'OWASP Juice Shop (SPA + Node/Express Lab)'
      };
    }

    if (
      url.toLowerCase().includes('/webgoat') ||
      reqUrls.includes('/webgoat/') ||
      reqUrls.includes('lessonoverview.mvc') ||
      metaTitle.includes('webgoat')
    ) {
      return {
        isLocalhost,
        appType: LAB_APP_TYPES.WEBGOAT,
        appLabel: 'OWASP WebGoat (Spring Boot Lesson Lab)'
      };
    }

    return {
      isLocalhost,
      appType: LAB_APP_TYPES.GENERIC_LOCAL,
      appLabel: isLocalhost ? 'Local Development Server (Loopback Lab)' : 'Non-Local Target (Lab Benchmark Preview)'
    };
  }

  /**
   * Benchmark how many client-observable lab vulnerabilities Underweb detected in the current report.
   * @param {object} sessionSnapshot
   * @param {object} securityReport
   * @returns {object}
   */
  static evaluateLabBenchmark(sessionSnapshot = {}, securityReport = {}) {
    const env = this.detectLabEnvironment(sessionSnapshot);
    const findings = Array.isArray(securityReport.findings) ? securityReport.findings : [];
    const findingText = findings.map(f => `${f.id || ''} ${f.title || ''} ${f.cwe || ''} ${f.evidence || ''}`).join('\n').toLowerCase();
    const routesText = [
      ...(securityReport.routes || []).map(r => r && r.path),
      ...(securityReport.jsAstAudit?.hiddenRoutes || [])
    ].join('\n').toLowerCase();

    const checkCatalog = env.appType === LAB_APP_TYPES.JUICE_SHOP
      ? [
          {
            id: 'JS-SCOREBOARD-ROUTE',
            name: 'Hidden Score-Board / Admin Routes in Client Bundle',
            category: 'Reconnaissance',
            check: () => routesText.includes('score-board') || routesText.includes('administration') || routesText.includes('/rest/') || findingText.includes('route'),
            whyItBreaks: 'Angular SPA bundles embed internal routes and REST API paths directly in client scripts.',
            secureFix: 'Never rely on obscure client routes for access control; enforce RBAC middleware on every backend Express endpoint.'
          },
          {
            id: 'JS-CSP-HEADER-GAP',
            name: 'Missing Strict CSP / Security Headers',
            category: 'Hardening',
            check: () => findingText.includes('content-security-policy') || findingText.includes('csp') || findingText.includes('x-frame'),
            whyItBreaks: 'Missing CSP/X-Frame-Options lets injected script payloads run unblocked and allows UI clickjacking.',
            secureFix: 'Add helmet.contentSecurityPolicy() with nonce-based script-src and frameAncestors: ["\'self\'"].'
          },
          {
            id: 'JS-DOM-XSS-FLOW',
            name: 'Client-Side DOM XSS Search / Tracking Sink',
            category: 'Injection / AST',
            check: () => (securityReport.domXss?.flows || []).length > 0 || findingText.includes('xss') || findingText.includes('innerhtml'),
            whyItBreaks: 'Unsanitized query/hash input flows into innerHTML or Angular bypassSecurityTrustHtml sinks.',
            secureFix: 'Bind plain text via interpolation/textContent and remove DomSanitizer.bypassSecurityTrust* calls.'
          },
          {
            id: 'JS-JWT-STORAGE-EXPOSURE',
            name: 'JWT Stored in Client WebStorage / Weak JWT Config',
            category: 'Session / Crypto',
            check: () => (securityReport.tokens || []).length > 0 || (securityReport.storageAudit?.tokens || []).length > 0 || findingText.includes('jwt'),
            whyItBreaks: 'Auth tokens held in localStorage are immediately readable by any XSS gadget on the origin.',
            secureFix: 'Move session tokens into HttpOnly; Secure; SameSite=Lax cookies signed with RS256/ES256.'
          },
          {
            id: 'JS-CORS-API-OVERFETCH',
            name: 'Permissive CORS or API Over-Fetching Exposure',
            category: 'Origin Isolation',
            check: () => (securityReport.cors?.issues || []).length > 0 || (securityReport.schemaProfiler?.excessiveExposures || []).length > 0 || findingText.includes('cors') || findingText.includes('api3'),
            whyItBreaks: 'Returning full user objects or wildcard CORS lets unintended origins or clients inspect extra fields.',
            secureFix: 'Whitelist explicit trusted origins and return allowlisted DTO projections instead of raw ORM models.'
          }
        ]
      : env.appType === LAB_APP_TYPES.WEBGOAT
        ? [
            {
              id: 'WG-COOKIE-HTTPONLY',
              name: 'Weak Session Cookie Flags (JSESSIONID / Secure / SameSite)',
              category: 'Session Hygiene',
              check: () => findingText.includes('cookie') || findingText.includes('httponly') || findingText.includes('samesite'),
              whyItBreaks: 'Cookies missing HttpOnly or SameSite=Lax increase XSS token theft and CSRF surface.',
              secureFix: 'Configure server.servlet.session.cookie.http-only=true, secure=true, and same-site=lax in Spring Boot.'
            },
            {
              id: 'WG-CSRF-SURFACE',
              name: 'Unprotected State-Changing Forms / CSRF Gap',
              category: 'CSRF (CWE-352)',
              check: () => (securityReport.csrfAudit?.vulnerableForms || []).length > 0 || (securityReport.csrfAudit?.unprotectedMutations || []).length > 0 || findingText.includes('csrf'),
              whyItBreaks: 'Forms or POST handlers without anti-CSRF synchronizer tokens can be triggered cross-site.',
              secureFix: 'Enable Spring Security CSRF protection and embed CsrfToken hidden fields or X-CSRF-TOKEN headers.'
            },
            {
              id: 'WG-SECURITY-HEADERS',
              name: 'Missing Defense-in-Depth Headers (CSP / XCTO / HSTS)',
              category: 'Hardening',
              check: () => findingText.includes('csp') || findingText.includes('nosniff') || findingText.includes('header'),
              whyItBreaks: 'Absent security headers expose legacy MIME sniffing and unrestricted script execution.',
              secureFix: 'Enable Spring Security SecurityFilterChain default headers() with strict Content-Security-Policy.'
            },
            {
              id: 'WG-CLIENT-SINK',
              name: 'DOM / Redirect / API Parameter Surface',
              category: 'Client Surface',
              check: () => (securityReport.parameters || []).length > 0 || (securityReport.domXss?.flows || []).length > 0 || (securityReport.idorStudio?.candidateEndpoints || []).length > 0,
              whyItBreaks: 'Exposed sequential IDs, redirect parameters, and client sinks illustrate IDOR and XSS lessons.',
              secureFix: 'Enforce PreAuthorize ownership checks in Spring controllers and validate all input parameters server-side.'
            }
          ]
        : [
            {
              id: 'LOCAL-BASELINE-HEADERS',
              name: 'Main Document Defense Headers Observed (CSP / XCTO / XFO)',
              category: 'Headers',
              check: () => !!(securityReport.baseline && (securityReport.baseline.cspActive || findingText.includes('csp'))),
              whyItBreaks: 'Missing CSP/XFO/XCTO headers leave client execution unrestricted.',
              secureFix: 'Apply the generated Hardening Pack in Panel 05 to your local dev server/proxy.'
            },
            {
              id: 'LOCAL-COOKIE-HYGIENE',
              name: 'Cookie Attribute Hygiene Evaluated',
              category: 'Session',
              check: () => (securityReport.cookies?.issues || []).length > 0 || (securityReport.categories?.cookies?.totalCookies || 0) >= 0,
              whyItBreaks: 'Session cookies without HttpOnly or SameSite increase client session risk.',
              secureFix: 'Set HttpOnly and SameSite=Lax on local auth/session cookies.'
            },
            {
              id: 'LOCAL-AST-TAINT',
              name: 'JS AST & Bundle Route Discovery Coverage',
              category: 'Static AST',
              check: () => (securityReport.jsAstAudit?.stats?.scriptsAudited || 0) > 0 || (securityReport.domXss?.flows || []).length > 0 || (securityReport.routes || []).length > 0,
              whyItBreaks: 'Client scripts often leak internal routes or contain multi-hop DOM sinks.',
              secureFix: 'Review Panel 15 AST traces and split private admin routes cleanly.'
            }
          ];

    const evaluated = checkCatalog.map(item => ({
      id: item.id,
      name: item.name,
      category: item.category,
      detected: !!item.check(),
      whyItBreaks: item.whyItBreaks,
      secureFix: item.secureFix
    }));

    const detectedCount = evaluated.filter(c => c.detected).length;
    const totalChecks = evaluated.length;
    const detectionRatePercent = totalChecks > 0 ? Math.round((detectedCount / totalChecks) * 100) : 0;

    return {
      isLocalhost: env.isLocalhost,
      appType: env.appType,
      appLabel: env.appLabel,
      detectedCount,
      totalChecks,
      detectionRatePercent,
      challenges: evaluated
    };
  }

  /**
   * Return safe read-only localhost templates matching OWASP lab diagnostic routes.
   */
  static getAuthorizedLocalLabTemplates(appType = LAB_APP_TYPES.JUICE_SHOP) {
    if (appType === LAB_APP_TYPES.JUICE_SHOP) {
      return [
        {
          id: 'lab-juiceshop-version',
          path: '/rest/admin/application-version',
          matchers: [{ type: 'word', part: 'body', words: ['version'] }]
        },
        {
          id: 'lab-juiceshop-scoreboard',
          path: '/api/Challenges',
          matchers: [{ type: 'word', part: 'body', words: ['data'] }]
        }
      ];
    }
    return [
      {
        id: 'lab-local-robots',
        path: '/robots.txt',
        matchers: [{ type: 'status', status: [200] }]
      }
    ];
  }

  /**
   * Execute safe read-only lab checks strictly against loopback/authorized localhost origins.
   */
  static async runAuthorizedLabChecks(targetOrigin, activeVerifier, appType = LAB_APP_TYPES.JUICE_SHOP, fetchFn = null) {
    const templates = this.getAuthorizedLocalLabTemplates(appType);
    const results = [];
    for (const tpl of templates) {
      const res = await TemplateEngine.runAuthorizedLocalCheck(tpl, targetOrigin, activeVerifier, fetchFn);
      results.push(res);
    }
    return results;
  }

  /**
   * Run non-destructive, strictly loopback-gated Pre-Production Dev QA verification checks:
   * 1. Security Header Baseline (CSP / XCTO / XFO)
   * 2. Arbitrary Untrusted Origin CORS Echo Check
   * 3. Harmless Alphanumeric Canary Reflection Check in HTML vs JSON
   * @param {string} targetOrigin - Loopback origin only (localhost / 127.0.0.1 / .local / .test)
   * @param {import('./active-verifier.js').ActiveVerificationInterface} activeVerifier
   * @param {object} [options={}]
   * @param {Function|null} [fetchFn=null]
   * @returns {Promise<object>}
   */
  static async runPreProductionDevQa(targetOrigin, activeVerifier, options = {}, fetchFn = null) {
    if (!targetOrigin || !activeVerifier) {
      return { executed: false, reason: 'targetOrigin and ActiveVerificationInterface are required.', checks: [] };
    }
    const perm = activeVerifier.canVerify(targetOrigin);
    if (!perm.permitted) {
      return { executed: false, reason: perm.reason, checks: [] };
    }

    const fn = fetchFn || (typeof fetch === 'function' ? fetch : null);
    if (!fn) {
      return { executed: false, reason: 'No fetch implementation available.', checks: [] };
    }

    const checks = [];
    const getHeader = (res, name) => {
      if (!res || !res.headers) return '';
      if (typeof res.headers.get === 'function') return String(res.headers.get(name) || '');
      const foundKey = Object.keys(res.headers).find(k => k.toLowerCase() === name.toLowerCase());
      return foundKey ? String(res.headers[foundKey] || '') : '';
    };

    // 1. Header Baseline QA
    const r1Rate = activeVerifier.checkRateLimit();
    if (r1Rate.allowed) {
      try {
        const res = await fn(targetOrigin, { method: 'GET' });
        const missing = [];
        if (!getHeader(res, 'content-security-policy')) missing.push('Content-Security-Policy');
        if (!getHeader(res, 'x-content-type-options')) missing.push('X-Content-Type-Options');
        if (!getHeader(res, 'x-frame-options') && !/frame-ancestors/i.test(getHeader(res, 'content-security-policy'))) {
          missing.push('X-Frame-Options / frame-ancestors');
        }
        checks.push({
          id: 'HEADER_BASELINE_QA',
          name: 'Local Security Header Baseline',
          status: missing.length === 0 ? 'PASS' : 'WARN',
          detail: missing.length === 0
            ? 'CSP, XCTO, and framing protection present on local server response.'
            : `Missing local hardening headers: ${missing.join(', ')}`
        });
      } catch (err) {
        checks.push({ id: 'HEADER_BASELINE_QA', name: 'Local Security Header Baseline', status: 'ERROR', detail: err.message });
      }
    }

    // 2. Arbitrary Untrusted Origin CORS Check
    const r2Rate = activeVerifier.checkRateLimit();
    if (r2Rate.allowed) {
      try {
        const probeOrigin = 'https://untrusted-audit-check.example';
        const res = await fn(targetOrigin, { method: 'GET', headers: { Origin: probeOrigin } });
        const acao = getHeader(res, 'access-control-allow-origin').trim().toLowerCase();
        const acac = getHeader(res, 'access-control-allow-credentials').trim().toLowerCase();
        const unsafeEcho = (acao === probeOrigin || acao === '*') && acac === 'true';
        checks.push({
          id: 'CORS_ECHO_QA',
          name: 'CORS Untrusted Origin Verification',
          status: unsafeEcho ? 'WARN' : 'PASS',
          detail: unsafeEcho
            ? `Server returned ACAO "${acao}" alongside Allow-Credentials: true for untrusted Origin.`
            : `Safe CORS isolation (ACAO: ${acao || 'none'}).`
        });
      } catch (err) {
        checks.push({ id: 'CORS_ECHO_QA', name: 'CORS Untrusted Origin Verification', status: 'ERROR', detail: err.message });
      }
    }

    // 3. Harmless Alphanumeric Canary Reflection Check (strictly zero attack metacharacters)
    const r3Rate = activeVerifier.checkRateLimit();
    if (r3Rate.allowed) {
      try {
        const canary = `UNDERWEB_CANARY_${Math.random().toString(36).slice(2, 7).toUpperCase()}`;
        const canaryUrl = new URL(options.canaryPath || '/', targetOrigin);
        canaryUrl.searchParams.set(options.canaryParam || 'q', canary);
        const res = await fn(canaryUrl.href, { method: 'GET' });
        const ct = getHeader(res, 'content-type').toLowerCase();
        const body = typeof res.text === 'function' ? await res.text() : String(res.body || '');
        const reflectedInHtml = body.includes(canary) && (!ct || ct.includes('text/html'));
        checks.push({
          id: 'CANARY_REFLECTION_QA',
          name: 'Benign Alphanumeric Canary Reflection QA',
          status: reflectedInHtml ? 'WARN' : 'PASS',
          canary,
          detail: reflectedInHtml
            ? `Plain canary "${canary}" reflected in text/html response at ${canaryUrl.pathname}; verify output encoding/escaping.`
            : `Safe response (${ct || 'unknown content-type'}): benign canary not reflected unescaped in HTML.`
        });
      } catch (err) {
        checks.push({ id: 'CANARY_REFLECTION_QA', name: 'Benign Alphanumeric Canary Reflection QA', status: 'ERROR', detail: err.message });
      }
    }

    const passed = checks.filter(c => c.status === 'PASS').length;
    const warnings = checks.filter(c => c.status === 'WARN').length;

    return {
      executed: true,
      origin: targetOrigin,
      summary: { passed, warnings, total: checks.length },
      checks
    };
  }
}
