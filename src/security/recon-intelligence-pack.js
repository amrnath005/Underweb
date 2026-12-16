// src/security/recon-intelligence-pack.js
// Unified Recon & Defensive Intelligence Extensions:
// 1. SecLists-inspired passive path & parameter classification (no live brute-forcing)
// 2. PayloadsAllTheThings-inspired Sink-to-Defense Verification Matrix (no exploit generation)
// 3. Awesome Hacking / Secret Knowledge contextual Finding Field Guide
// 4. HackingTool-style read-only CLI Handoff Generator (urls.txt, nuclei, semgrep)

import { ScopeManager } from './scope-manager.js';

export const PASSIVE_SECLIST_BUCKETS = [
  {
    bucket: 'ENV_VCS_SECRETS',
    severity: 'HIGH',
    regex: /(?:\.env(?:\.local|\.prod|\.dev)?|\.git\/(?:config|HEAD)|\.svn\/entries|\.npmrc|\.htpasswd)/i,
    reason: 'Environment or VCS metadata pattern matching SecLists Discovery/Web-Content exposures'
  },
  {
    bucket: 'BACKUP_ARCHIVES',
    severity: 'MEDIUM',
    regex: /\.(?:bak|old|orig|sql|sqlite|dump|tar\.gz|tgz|zip|swp)$/i,
    reason: 'Backup, archive, or database dump artifact pattern'
  },
  {
    bucket: 'ADMIN_CONSOLE',
    severity: 'MEDIUM',
    regex: /\/(?:admin|administrator|wp-admin|phpmyadmin|backoffice|superadmin|console|dashboard\/users)(?:\/|$)/i,
    reason: 'Administrative control panel path'
  },
  {
    bucket: 'API_SCHEMA_DEBUG',
    severity: 'LOW',
    regex: /\/(?:swagger|openapi(?:\.json|\.ya?ml)?|graphiql|graphql|actuator|metrics|debug|healthz|phpinfo)/i,
    reason: 'Developer diagnostics, API schema, or telemetry surface'
  },
  {
    bucket: 'SENSITIVE_PARAMETER',
    severity: 'MEDIUM',
    regex: /^(?:redirect|redirect_uri|next|return_to|dest|url|target|file|path|template|cmd|query|token|secret|role|admin|is_admin|user_id|account_id)$/i,
    reason: 'High-value input parameter targeted in IDOR, redirect, or injection audits'
  }
];

export class ReconIntelligencePack {
  /**
   * Passively classify already-observed URLs, JS bundle routes, and parameters against SecLists buckets + custom dictionary.
   * Zero outbound requests are made.
   * @param {object} sessionSnapshot
   * @param {Array<string>} [customWords=[]]
   * @returns {object}
   */
  static classifySecListArtifacts(sessionSnapshot = {}, customWords = []) {
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const runtime = sessionSnapshot.runtime || {};
    const candidates = new Set();
    const hits = [];
    const seenKeys = new Set();

    if (sessionSnapshot.url) candidates.add(sessionSnapshot.url);
    requests.forEach(r => { if (r && r.url) candidates.add(r.url); });
    (runtime.apis || []).forEach(a => { if (a && a.url) candidates.add(a.url); });
    (runtime.bundleArtifacts || []).forEach(art => {
      if (art && Array.isArray(art.routes)) {
        art.routes.forEach(rt => { if (typeof rt === 'string') candidates.add(rt); });
      }
    });

    const cleanCustom = (Array.isArray(customWords) ? customWords : [])
      .map(w => String(w || '').trim().toLowerCase())
      .filter(w => w.length >= 2 && w.length <= 64);

    for (const item of candidates) {
      let pathOrUrl = item;
      const params = [];
      try {
        const u = new URL(item);
        pathOrUrl = u.pathname;
        for (const [k] of u.searchParams.entries()) params.push(k);
      } catch {}

      for (const b of PASSIVE_SECLIST_BUCKETS) {
        if (b.bucket === 'SENSITIVE_PARAMETER') continue;
        if (b.regex.test(pathOrUrl) || b.regex.test(item)) {
          const key = `${b.bucket}:${pathOrUrl}`;
          if (!seenKeys.has(key)) {
            seenKeys.add(key);
            hits.push({
              bucket: b.bucket,
              severity: b.severity,
              artifact: pathOrUrl || item,
              kind: 'PATH_OR_ROUTE',
              reason: b.reason
            });
          }
        }
      }

      const paramRule = PASSIVE_SECLIST_BUCKETS.find(b => b.bucket === 'SENSITIVE_PARAMETER');
      for (const p of params) {
        if (paramRule && paramRule.regex.test(p)) {
          const key = `PARAM:${p}:${pathOrUrl}`;
          if (!seenKeys.has(key)) {
            seenKeys.add(key);
            hits.push({
              bucket: 'SENSITIVE_PARAMETER',
              severity: paramRule.severity,
              artifact: `${p} @ ${pathOrUrl || item}`,
              kind: 'QUERY_PARAM',
              reason: paramRule.reason
            });
          }
        }
      }

      for (const word of cleanCustom) {
        if (String(item).toLowerCase().includes(word)) {
          const key = `CUSTOM:${word}:${pathOrUrl}`;
          if (!seenKeys.has(key)) {
            seenKeys.add(key);
            hits.push({
              bucket: 'CUSTOM_DICTIONARY_HIT',
              severity: 'MEDIUM',
              artifact: `${word} in ${pathOrUrl || item}`,
              kind: 'CUSTOM_WORD',
              reason: `Matched user custom SecList dictionary keyword "${word}"`
            });
          }
        }
      }
    }

    return {
      hits: hits.slice(0, 80),
      stats: {
        candidatesScanned: candidates.size,
        hitsCount: hits.length,
        customWordsCount: cleanCustom.length
      }
    };
  }

  /**
   * Build Sink-to-Defense Verification Matrix (PayloadsAllTheThings-inspired defensive mapping).
   * Never generates attack payloads; maps detected sinks to attack vector classes + defense/WAF verification controls.
   * @param {object} securityReport
   * @returns {Array<object>}
   */
  static buildSinkDefenseMatrix(securityReport = {}) {
    const matrix = [];
    const findings = Array.isArray(securityReport.findings) ? securityReport.findings : [];
    const domXssCount = (securityReport.domXss?.flows || []).length + findings.filter(f => f.category === 'XSS' || f.cwe === 'CWE-79').length;
    const redirectCount = (securityReport.domNavigation?.redirectVectors || []).length;
    const protoCount = (securityReport.prototypePollution?.mergeSinks || []).length + (securityReport.prototypePollution?.urlVectors || []).length + (securityReport.prototypePollution?.pollutedKeys || []).length;
    const ssrfCount = (securityReport.ssrfSurface?.internalTargets || []).length + (securityReport.ssrfSurface?.proxySurfaces || []).length;
    const cstiCount = (securityReport.templateUpload?.cstiSurfaces || []).length + (securityReport.templateUpload?.templateSinks || []).length;
    const csrfCount = (securityReport.csrfAudit?.vulnerableForms || []).length + (securityReport.csrfAudit?.unprotectedMutations || []).length;
    const idorCount = (securityReport.idorStudio?.candidateEndpoints || []).length;
    const corsCount = (securityReport.cors?.issues || []).length;

    if (domXssCount > 0) {
      matrix.push({
        sinkCategory: 'DOM XSS / Script Sink (CWE-79)',
        observedCount: domXssCount,
        vectorClasses: ['HTML Element Breakout', 'Attribute Event Handler Injection', 'javascript: URI Navigation'],
        defenseControl: 'Prefer Element.textContent; sanitize HTML with DOMPurify.sanitize(); enforce script-src nonce CSP without unsafe-inline.',
        localhostCanary: 'UNDERWEB_CANARY_XSS_9F3A'
      });
    }

    if (redirectCount > 0) {
      matrix.push({
        sinkCategory: 'Client Navigation / Open Redirect (CWE-601)',
        observedCount: redirectCount,
        vectorClasses: ['Protocol-Relative // Redirect', 'Off-Origin URL Scheme', 'Backslash Normalization Trick'],
        defenseControl: 'Validate destinations against an explicit hostname allowlist or require single-slash relative path matching /^\\/(?!\\/)/.',
        localhostCanary: '/underweb-canary-redirect-check'
      });
    }

    if (protoCount > 0) {
      matrix.push({
        sinkCategory: 'Prototype Pollution / Deep Merge (CWE-1321)',
        observedCount: protoCount,
        vectorClasses: ['__proto__ Key Injection', 'constructor.prototype Gadget Override', 'Query Parser Key Confusion'],
        defenseControl: 'Reject __proto__, constructor, and prototype keys before deep merges; use Object.create(null) or ES6 Map.',
        localhostCanary: 'UNDERWEB_CANARY_PROTO'
      });
    }

    if (ssrfCount > 0) {
      matrix.push({
        sinkCategory: 'SSRF / URL Proxy Parameter (CWE-918)',
        observedCount: ssrfCount,
        vectorClasses: ['Cloud Metadata IP 169.254.169.254', 'Loopback RFC1918 Targets', '302 DNS-Rebinding Redirect Follow'],
        defenseControl: 'Enforce scheme allowlist (HTTPS only), block private/link-local CIDRs after DNS resolution, and enforce IMDSv2 tokens.',
        localhostCanary: 'https://example.invalid/underweb-ssrf-check'
      });
    }

    if (cstiCount > 0) {
      matrix.push({
        sinkCategory: 'Client-Side Template Sink / Upload (CWE-1336)',
        observedCount: cstiCount,
        vectorClasses: ['Vue/Angular Template Interpolation', 'Raw HTML Directive Binding', 'Unrestricted Mime Upload'],
        defenseControl: 'Avoid compiling untrusted user strings into templates; escape double curly braces and enforce server Content-Type verification.',
        localhostCanary: 'UNDERWEB_CANARY_TPL'
      });
    }

    if (csrfCount > 0) {
      matrix.push({
        sinkCategory: 'CSRF & State Mutation (CWE-352)',
        observedCount: csrfCount,
        vectorClasses: ['Cross-Origin POST Form Auto-Submit', 'SameSite=None Cookie Credential Reuse'],
        defenseControl: 'Require anti-CSRF synchronizer tokens or custom JSON preflighted headers + SameSite=Lax/Strict cookies.',
        localhostCanary: 'N/A (header & cookie verification)'
      });
    }

    if (idorCount > 0) {
      matrix.push({
        sinkCategory: 'Object-Level Authorization / IDOR (CWE-639)',
        observedCount: idorCount,
        vectorClasses: ['Sequential Numeric ID Swap', 'Cross-Tenant UUID Lookup without Scope Check'],
        defenseControl: 'Scope every database query with authenticated user/tenant ID from server session and prefer opaque non-sequential IDs.',
        localhostCanary: 'Compare 2 local sessions passively in Panel 13'
      });
    }

    if (corsCount > 0) {
      matrix.push({
        sinkCategory: 'Cross-Origin Policy / CORS (CWE-942)',
        observedCount: corsCount,
        vectorClasses: ['Wildcard Origin * with Credentials', 'Arbitrary / Null Origin Reflection'],
        defenseControl: 'Compare Origin header against exact Set of trusted HTTPS origins; never reflect null or untrusted subdomains.',
        localhostCanary: 'curl -sI -H "Origin: https://untrusted.example" <target>'
      });
    }

    return matrix;
  }

  /**
   * Awesome Hacking / Secret Knowledge style contextual field guide lookup for any finding.
   * Supplies educational mechanism, read-only authorized verification command, and references.
   * @param {object} finding
   * @returns {object}
   */
  static lookupFieldGuide(finding = {}) {
    const id = String(finding.id || '').toUpperCase();
    const cat = String(finding.category || '').toUpperCase();
    const cwe = String(finding.cwe || '').toUpperCase();
    const targetUrl = finding.affectedUrl || 'https://target.local/';

    if (cat === 'CSP' || id.includes('CSP')) {
      return {
        topic: 'Content-Security-Policy (CSP) Hardening',
        mechanism: 'Browsers enforce script execution origins, eval permissions, and framing rules strictly per CSP response headers.',
        authorizedVerification: `curl -sI "${targetUrl}" | grep -i "content-security-policy"`,
        devToolsCheck: 'Open DevTools -> Console and check "securitypolicyviolation" events or CSP header directives.',
        reference: 'OWASP Cheat Sheet: Content Security Policy'
      };
    }

    if (cat === 'CORS' || id.includes('CORS')) {
      return {
        topic: 'Cross-Origin Resource Sharing (CORS) Origin Validation',
        mechanism: 'Access-Control-Allow-Origin paired with Access-Control-Allow-Credentials controls whether cross-site JS can read authenticated responses.',
        authorizedVerification: `curl -sI -H "Origin: https://audit-check.example" "${targetUrl}" | grep -i "access-control"`,
        devToolsCheck: 'Inspect Network tab response headers for Allow-Origin and Allow-Credentials combinations.',
        reference: 'OWASP API Security & CORS Security Cheat Sheet'
      };
    }

    if (cat === 'COOKIES' || cat === 'SESSION' || id.includes('COOKIE')) {
      return {
        topic: 'Session Cookie Attribute Hygiene',
        mechanism: 'HttpOnly blocks document.cookie reads, Secure restricts transmission to HTTPS, and SameSite limits cross-origin form/fetch credential attach.',
        authorizedVerification: `curl -sI "${targetUrl}" | grep -i "set-cookie"`,
        devToolsCheck: 'DevTools -> Application -> Cookies -> inspect Secure, HttpOnly, and SameSite columns.',
        reference: 'OWASP Session Management Cheat Sheet (CWE-614 / CWE-1004)'
      };
    }

    if (cat === 'XSS' || cwe === 'CWE-79' || cwe === 'CWE-95') {
      return {
        topic: 'DOM XSS Data-Flow & Sink Safety',
        mechanism: 'Tainted client sources (location.search/hash, postMessage, storage) must pass context-aware escaping or DOMPurify before DOM/script sinks.',
        authorizedVerification: 'DevTools -> Sources -> pause on sink line or audit static bundle AST line numbers shown in Underweb.',
        devToolsCheck: 'Inspect script source lines listed under Affected URL / Evidence without running external active scripts.',
        reference: 'OWASP DOM-based XSS Prevention Cheat Sheet (CWE-79)'
      };
    }

    if (cat === 'LEAKS' || id.includes('SECRET') || id.includes('BAAS') || cwe === 'CWE-798') {
      return {
        topic: 'Client Bundle Credential & BaaS Exposure Triage',
        mechanism: 'Static keys baked into client JS, hydration payloads, or env dumps are readable by every visitor loading the web page.',
        authorizedVerification: 'Audit repository CI build vars (NEXT_PUBLIC_*, VITE_*) vs server-only env secrets; rotate any exposed private key.',
        devToolsCheck: 'Search bundled JS chunks in DevTools -> Sources (Cmd/Ctrl+Shift+F) for key prefixes before deploying.',
        reference: 'OWASP Secrets Management Cheat Sheet (CWE-798 / CWE-200)'
      };
    }

    if (id.includes('REDIRECT') || cwe === 'CWE-601') {
      return {
        topic: 'Open Redirect & Navigation Validation',
        mechanism: 'Client or server navigation handlers reading redirect/next/url params can bounce users off-site if protocol-relative "//" URLs are permitted.',
        authorizedVerification: `curl -sI "${targetUrl}" | grep -i "^location:"`,
        devToolsCheck: 'Verify navigation helper checks leading "/" AND forbids "//" or uses an origin allowlist.',
        reference: 'OWASP Unvalidated Redirects & Forwards Cheat Sheet (CWE-601)'
      };
    }

    return {
      topic: finding.title || 'Passive Posture Control',
      mechanism: 'Client telemetry, response headers, and runtime API surface determine browser defense-in-depth coverage.',
      authorizedVerification: `curl -sI "${targetUrl}"`,
      devToolsCheck: 'Review Underweb SARIF / Fix Blueprint details alongside DevTools Network headers.',
      reference: `OWASP Web Security Testing Guide (${finding.cwe || 'Defense-in-Depth'})`
    };
  }

  /**
   * Generate ready-to-run external CLI handoff artifacts & commands for authorized testing workflows.
   * @param {object} sessionSnapshot
   * @param {object} securityReport
   * @returns {object}
   */
  static generateCliHandoff(sessionSnapshot = {}, securityReport = {}, rawScopeRules = '') {
    const primaryDomain = sessionSnapshot.primaryDomain || 'target.local';
    const targetUrl = securityReport.mainUrl || sessionSnapshot.url || `https://${primaryDomain}`;
    const apex = sessionSnapshot.primaryApex || primaryDomain;
    const scopeRules = ScopeManager.parseRules(rawScopeRules || '');

    const urlSet = new Set();
    const tryAddScopedUrl = (raw) => {
      if (!raw || !raw.startsWith('http')) return;
      try {
        const u = new URL(raw);
        if (ScopeManager.evaluateUrl(u.href, scopeRules, apex).inScope) {
          urlSet.add(u.origin + u.pathname);
        }
      } catch {}
    };

    tryAddScopedUrl(targetUrl);

    (sessionSnapshot.requests || []).forEach(r => {
      if (r && r.url) tryAddScopedUrl(r.url);
    });

    (securityReport.endpoints || []).forEach(ep => {
      if (ep && ep.url) tryAddScopedUrl(ep.url);
    });

    const routeSet = new Set();
    (securityReport.routes || []).forEach(rt => {
      if (rt && rt.path) routeSet.add(rt.path);
    });
    (securityReport.jsAstAudit?.hiddenRoutes || []).forEach(r => routeSet.add(r));

    const urlsList = Array.from(urlSet).slice(0, 200);
    const routesList = Array.from(routeSet).slice(0, 200);
    const hasSourceMaps = (securityReport.sourceTree && securityReport.sourceTree.totalFiles > 0) ||
      (sessionSnapshot.runtime?.sourceMapUrls?.length > 0);

    const urlsTxt = urlsList.join('\n') || targetUrl;
    const routesTxt = routesList.join('\n') || '# No hidden routes extracted yet';
    const nucleiCmd = `# Authorized passive/defensive template scan over Underweb discovered URLs\nnuclei -l underweb-urls.txt -tags misconfig,exposure,headers -rl 10 -c 5`;
    const semgrepCmd = hasSourceMaps
      ? `# Scan reconstructed / local source files matching Underweb discovered bundles\nsemgrep scan --config "p/javascript" --config "p/owasp-top-ten" ./src`
      : `# Run Semgrep against your application repository with SARIF output\nsemgrep scan --config auto --sarif -o underweb-semgrep.sarif ./src`;
    const curlAuditCmd = `curl -sI "${targetUrl}" | grep -iE "^(strict-transport-security|content-security-policy|x-frame-options|x-content-type-options|access-control)"`;

    return {
      domain: primaryDomain,
      urlsTxt,
      routesTxt,
      nucleiCmd,
      semgrepCmd,
      curlAuditCmd,
      stats: {
        urlsCount: urlsList.length,
        routesCount: routesList.length
      }
    };
  }
}
