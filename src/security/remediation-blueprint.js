// src/security/remediation-blueprint.js
// Translates any security finding or runtime bug into a structured, stack-aware
// "Weak Spot -> How Hackers Abuse -> Exact Fix -> Verify Fix" blueprint with copy-paste patches.

export class RemediationBlueprint {
  static _detectStackHint(detectedTechs = []) {
    const names = (Array.isArray(detectedTechs) ? detectedTechs : [])
      .map(t => String(t && (t.name || t.id || '')).toLowerCase())
      .join(' ');
    if (names.includes('next.js') || names.includes('nextjs')) return 'nextjs';
    if (names.includes('express')) return 'express';
    if (names.includes('nginx')) return 'nginx';
    if (names.includes('django') || names.includes('flask')) return 'python';
    if (names.includes('cloudflare')) return 'cloudflare';
    return 'generic';
  }

  static _priorityFor(severity = 'LOW') {
    const sev = String(severity).toUpperCase();
    if (sev === 'CRITICAL') return 'P0 — Fix Immediately';
    if (sev === 'HIGH') return 'P1 — Fix This Sprint';
    if (sev === 'MEDIUM') return 'P2 — Fix Next Release';
    return 'P3 — Hardening';
  }

  /**
   * Generate a structured Weak Spot / How Hackers Abuse / Exact Fix / Verify Fix blueprint.
   * @param {object} finding
   * @param {object} [context={}] - { detectedTechs }
   * @returns {object} { weakSection, howHackersAbuse, exactFix, fixLanguage, verifyFix, priorityOrder, stackHint }
   */
  static build(finding = {}, context = {}) {
    const id = String(finding.id || '').toUpperCase();
    const cat = String(finding.category || '').toUpperCase();
    const cwe = String(finding.cwe || '').toUpperCase();
    const target = finding.affectedUrl || finding.parameter || 'Target Endpoint / Document';
    const stackHint = this._detectStackHint(context.detectedTechs);
    const priorityOrder = this._priorityFor(finding.severity);

    const finalize = (obj) => ({
      priorityOrder,
      stackHint,
      verifyFix: 'Reload the page in Underweb (hard refresh) and confirm this finding disappears from the Security & Bugs report.',
      ...obj
    });

    // 0. Runtime Bugs, Server 5xx, Dangling Scripts & Console Leaks
    if (id === 'HTTP_SERVER_5XX_ERROR') {
      const fix = stackHint === 'python'
        ? '# Flask / Django: disable debug and return sanitized JSON\n@app.errorhandler(Exception)\ndef handle_err(exc):\n    app.logger.exception("Unhandled error")\n    return {"error": "Internal server error", "code": "ERR_INTERNAL"}, 500'
        : '// Express / Node centralized error handler (register LAST)\napp.use((err, req, res, _next) => {\n  console.error({ requestId: req.id, err }); // Private server log only\n  res.status(500).json({ error: "Internal server error", requestId: req.id });\n});';
      return finalize({
        weakSection: `Backend Route returning HTTP 5xx on ${target}`,
        howHackersAbuse:
          'Triggering 5xx exceptions reveals unstable routes and often leaks database syntax, file paths, or stack frames that map backend internals and aid targeted probing.',
        fixLanguage: stackHint === 'python' ? 'python' : 'javascript',
        exactFix: fix,
        verifyFix: 'Re-trigger the failing route in staging and confirm it returns a clean JSON error with a requestId and zero stack/SQL details.'
      });
    }

    if (id === 'RUNTIME_DANGLING_THIRD_PARTY_SCRIPT') {
      return finalize({
        weakSection: `External <script src> failing to load: ${target}`,
        howHackersAbuse:
          'If an external script domain expires or is abandoned, an attacker can register it and inject arbitrary JavaScript into every visitor session (supply-chain script takeover).',
        fixLanguage: 'html',
        exactFix: [
          '<!-- Option A: Remove the dead script reference entirely -->',
          '<!-- Option B: Self-host locally or pin with SRI hash + crossorigin -->',
          '<script src="/vendor/library.min.js" integrity="sha384-<HASH>" crossorigin="anonymous"></script>'
        ].join('\n'),
        verifyFix: 'Check DevTools Network to confirm zero failed third-party <script> requests and verify WHOIS/DNS ownership for every external script host.'
      });
    }

    if (id === 'RUNTIME_JS_EXCEPTION' || id === 'RUNTIME_UNHANDLED_REJECTION') {
      return finalize({
        weakSection: `Client Runtime Code at ${target}${finding.line > 1 ? `:${finding.line}:${finding.column || 1}` : ''}`,
        howHackersAbuse:
          'Uncaught runtime crashes and unhandled async rejections expose internal file names/lines, leave UI state inconsistent, and can interrupt client validation or auth-refresh logic.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Guard async calls & wrap UI subtrees in Error Boundaries:',
          'async function loadSafe(url) {',
          '  try {',
          '    const res = await fetch(url);',
          '    if (!res.ok) throw new Error(`Request failed (${res.status})`);',
          '    return await res.json();',
          '  } catch (err) {',
          '    reportToServerTelemetry(err); // Never expose raw stacks in DOM/console',
          '    return null;',
          '  }',
          '}'
        ].join('\n'),
        verifyFix: 'Browse the affected flow with Underweb open and confirm 0 uncaught exceptions or unhandled rejections are emitted.'
      });
    }

    if (id === 'RUNTIME_CONSOLE_SECRET_OR_DEBUG_LEAK') {
      return finalize({
        weakSection: `Production console.error output on ${target}`,
        howHackersAbuse:
          'Secrets, headers, bearer tokens, or internal paths printed to browser console.error are readable by anyone opening DevTools or by extensions with page access.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Vite / esbuild production build: strip console debug calls',
          'export default { esbuild: { drop: process.env.NODE_ENV === "production" ? ["console", "debugger"] : [] } };'
        ].join('\n'),
        verifyFix: 'Rebuild for production, open DevTools Console, and confirm zero secrets, headers, or filesystem paths are printed.'
      });
    }

    // 0b. Database URIs, Private Keys, API Tokens, Entropy Secrets & Debug/Internal IPs
    if (id.includes('LEAK_DB_') || id.includes('PRIVATE_KEY') || id.includes('LEAK_TOKEN_') || id.includes('LEAK_WEBHOOK_') || id.includes('LEAK_HIGH_ENTROPY_SECRET') || id.includes('LEAK_JSON_PASSWORD')) {
      return finalize({
        weakSection: `Exposed Credential / Secret at ${target}${finding.line > 1 ? ` (Line ${finding.line})` : ''}`,
        howHackersAbuse:
          'Anyone inspecting page source, JS bundles, source maps, or network responses copies this credential immediately—enabling direct database access, unauthorized API billing, webhook spoofing, or key forgery.',
        fixLanguage: 'bash',
        exactFix: [
          '# 1. ROTATE / REVOKE the exposed credential immediately in the provider dashboard.',
          '# 2. Move it to a server-only environment variable (NEVER NEXT_PUBLIC_*, VITE_*, or client JSON):',
          '#    API_SECRET=<new-rotated-value>',
          '# 3. Check git history & rotate again if it was ever committed to a repo.',
          '# 4. Proxy sensitive API calls through your authenticated backend.'
        ].join('\n'),
        verifyFix: 'Confirm the old key returns 401 Unauthorized, rebuild bundles, and re-scan in Underweb to verify zero matches.'
      });
    }

    if (id.includes('LEAK_SQL_ERROR_') || id.includes('API_VERBOSE_STACK_TRACE') || id.includes('LEAK_FRAMEWORK_DEBUG') || id.includes('LEAK_DEBUG_MODE')) {
      return finalize({
        weakSection: `Debug / Exception Output at ${target}${finding.line > 1 ? ` (Line ${finding.line})` : ''}`,
        howHackersAbuse:
          'Verbose SQL errors, active debug flags, and framework stack traces reveal exact database engines, table/column names, ORM queries, and server paths—massively simplifying targeted injection and recon.',
        fixLanguage: 'bash',
        exactFix: [
          '# Production environment hardening:',
          'NODE_ENV=production',
          'APP_DEBUG=false',
          'DJANGO_DEBUG=False',
          '# Always use parameterized SQL/ORM queries and return generic HTTP 500 JSON errors.'
        ].join('\n'),
        verifyFix: 'Inspect error responses in staging/production to verify debug flags are off and zero stack frames or SQL fragments appear.'
      });
    }

    if (id.includes('LEAK_INTERNAL_RFC1918')) {
      return finalize({
        weakSection: `Hardcoded Internal IP Reference at ${target}${finding.line > 1 ? ` (Line ${finding.line})` : ''}`,
        howHackersAbuse:
          'Leaked private RFC1918 endpoints (10.x / 172.16-31.x / 192.168.x) reveal internal service topology, ports, and host naming—accelerating lateral recon if paired with SSRF.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Replace hardcoded internal IPs with public API gateway config:',
          'const API_BASE = import.meta.env.VITE_PUBLIC_API_BASE; // e.g. https://api.yourdomain.com'
        ].join('\n')
      });
    }

    if (id === 'JS_AST_INSECURE_RANDOMNESS') {
      return finalize({
        weakSection: `Non-cryptographic Math.random() at ${target}${finding.line > 1 ? `:${finding.line}:${finding.column || 1}` : ''}`,
        howHackersAbuse:
          'Math.random() is not cryptographically secure; if used to generate tokens, nonces, OTPs, or CSRF identifiers, attackers can predict or collide values.',
        fixLanguage: 'javascript',
        exactFix: '// Browser & Node 19+ CSPRNG:\nconst token = crypto.randomUUID();\n// Or raw bytes:\nconst bytes = crypto.getRandomValues(new Uint8Array(32));'
      });
    }

    if (id === 'JS_AST_REDOS_RISK_REGEX') {
      return finalize({
        weakSection: `Backtracking Regular Expression at ${target}${finding.line > 1 ? `:${finding.line}:${finding.column || 1}` : ''}`,
        howHackersAbuse:
          'Nested quantifiers cause exponential backtracking (ReDoS), allowing a single crafted string to lock up the main UI thread or server worker.',
        fixLanguage: 'javascript',
        exactFix: '// Cap input length first & eliminate nested quantifiers:\nif (input.length > 256) throw new Error("Input too long");\n// Replace /(a+)+$/ with linear /a+$/ (or use RE2 on Node).'
      });
    }

    if (id === 'JS_AST_INSECURE_STORAGE_TOKEN') {
      return finalize({
        weakSection: `Web Storage credential write (${finding.parameter || target})`,
        howHackersAbuse:
          'Tokens saved in localStorage/sessionStorage are directly readable by any script executing on the origin, magnifying XSS into immediate session hijack.',
        fixLanguage: 'javascript',
        exactFix: '// Move session tokens to server-set HttpOnly cookies:\nres.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });'
      });
    }

    if (id === 'JS_AST_SOURCEMAP_INTERNAL_COMMENTS') {
      return finalize({
        weakSection: `Public Source Map Comment at ${target}`,
        howHackersAbuse:
          'Developer TODO/FIXME/HACK comments referencing auth or security defects inside public `.js.map` files highlight weak spots directly.',
        fixLanguage: 'nginx',
        exactFix: '# Block public .map downloads (upload privately to Sentry/Datadog only):\nlocation ~* \\.map$ { deny all; return 404; }'
      });
    }

    // 1. Content-Security-Policy (CSP)
    if (cat === 'CSP' || id.includes('CSP')) {
      const fix = stackHint === 'nextjs'
        ? '// next.config.js / middleware.ts nonce-based CSP\nconst csp = `default-src \'self\'; script-src \'self\' \'nonce-${nonce}\' \'strict-dynamic\'; object-src \'none\'; base-uri \'self\'; frame-ancestors \'self\';`;\nresponse.headers.set("Content-Security-Policy", csp);'
        : [
            '# Nginx / Reverse Proxy Header:',
            'add_header Content-Security-Policy "default-src \'self\'; script-src \'self\' \'nonce-$request_id\' \'strict-dynamic\'; object-src \'none\'; base-uri \'self\'; frame-ancestors \'self\';" always;',
            '',
            '// Express.js (Helmet):',
            'app.use(helmet.contentSecurityPolicy({',
            '  directives: {',
            '    defaultSrc: ["\'self\'"],',
            '    scriptSrc: ["\'self\'", (req, res) => `\'nonce-${res.locals.cspNonce}\'`],',
            '    objectSrc: ["\'none\'"],',
            '    baseUri: ["\'self\'"]',
            '  }',
            '}));'
          ].join('\n');
      return finalize({
        weakSection: `HTTP Response Header: Content-Security-Policy on ${target}`,
        howHackersAbuse:
          'Without a strict nonce/hash-based CSP (or with "unsafe-inline" enabled), if an attacker finds any HTML/DOM injection point (e.g., via URL hash, query param, or third-party widget), the browser executes injected <script> tags unrestricted—enabling session theft, keylogging, or unauthorized API calls.',
        fixLanguage: stackHint === 'nextjs' ? 'javascript' : 'nginx / express',
        exactFix: fix,
        verifyFix: 'Test first with Content-Security-Policy-Report-Only, check Underweb CSP Violations panel for 0 legitimate blocks, then switch to enforced CSP.'
      });
    }

    // 2. PostMessage / Cross-Window (separate outbound targetOrigin vs inbound listener)
    if (id.startsWith('POSTMESSAGE_WILDCARD_TARGET_ORIGIN') || id.startsWith('POSTMESSAGE_SENSITIVE_DATA_WILDCARD')) {
      const isSensitive = id.startsWith('POSTMESSAGE_SENSITIVE_DATA_WILDCARD');
      return finalize({
        weakSection: `Outbound window.postMessage(data, "*") (${finding.parameter || 'client script'})`,
        howHackersAbuse: isSensitive
          ? 'Using targetOrigin "*" while dispatching token/auth/session fields lets any framing or opened third-party window intercept the outbound message payload.'
          : 'Outbound targetOrigin "*" delivers messages to whatever origin currently occupies the target window. It is low-risk for public UI signals, but exposes data if private fields are ever added later.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Specify the exact expected recipient origin instead of "*":',
          'const TARGET_ORIGIN = "https://partner.yourdomain.com";',
          'targetWindow.postMessage({ type: "READY", payload }, TARGET_ORIGIN);'
        ].join('\n'),
        verifyFix: isSensitive
          ? 'Confirm no auth tokens or secrets are dispatched via postMessage and verify targetOrigin matches the exact recipient origin.'
          : 'Confirm only non-sensitive public state is sent, or replace "*" with the exact recipient origin.'
      });
    }

    if (cat === 'POSTMESSAGE' || id.includes('POSTMESSAGE')) {
      return finalize({
        weakSection: `window.addEventListener("message") handler (${finding.parameter || 'client script'})`,
        howHackersAbuse:
          'An attacker embeds your page in a hidden <iframe> or opens it via window.open(), then dispatches crafted payloads with postMessage(payload, "*"). Because the listener skips strict event.origin verification (or uses loose .includes() matching), untrusted data flows directly into DOM sinks or state handlers.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Strictly validate exact origin against an explicit allowlist:',
          'const TRUSTED_ORIGINS = new Set(["https://app.yourdomain.com"]);',
          '',
          'window.addEventListener("message", (event) => {',
          '  if (!TRUSTED_ORIGINS.has(event.origin)) return;',
          '  if (typeof event.data !== "object" || event.data === null) return;',
          '  outputEl.textContent = String(event.data.message || "");',
          '});'
        ].join('\n')
      });
    }

    if (id.startsWith('WELLKNOWN_')) {
      return finalize({
        weakSection: `Discovery / Policy File (${finding.parameter || target})`,
        howHackersAbuse: finding.explanation || 'Public metadata files either leak internal directory hints or carry stale vulnerability-disclosure contacts.',
        fixLanguage: 'text',
        exactFix: id === 'WELLKNOWN_ROBOTS_SENSITIVE_DISALLOW'
          ? '# Remove secret paths from robots.txt and protect them with server-side auth + X-Robots-Tag: noindex, nofollow.'
          : (id === 'WELLKNOWN_MANIFEST_OVERBROAD_SCOPE'
            ? '{\n  "start_url": "/",\n  "scope": "/"\n}'
            : 'Contact: mailto:security@yourdomain.com\nExpires: 2028-01-01T00:00:00.000Z\nPreferred-Languages: en')
      });
    }

    if (id.startsWith('VENDOR_')) {
      return finalize({
        weakSection: `Third-Party Script Vendor (${finding.parameter || target})`,
        howHackersAbuse: finding.explanation || 'High-privilege third-party scripts run with full DOM access in your users’ browser; if compromised upstream, they can read page state and submit requests.',
        fixLanguage: 'html',
        exactFix: '<!-- Pin versioned URLs with Subresource Integrity (SRI) and restrict in CSP: -->\n<script src="https://cdn.example.com/lib@1.2.3/app.min.js"\n        integrity="sha384-REPLACE_WITH_REAL_HASH"\n        crossorigin="anonymous"></script>'
      });
    }

    if (id.startsWith('PERM_API_')) {
      return finalize({
        weakSection: `Browser Permission API (${finding.parameter || target})`,
        howHackersAbuse: finding.explanation || 'Without a Permissions-Policy header, third-party iframes or untrusted scripts can request sensitive browser APIs.',
        fixLanguage: 'nginx',
        exactFix: 'add_header Permissions-Policy "camera=(self), microphone=(self), geolocation=(), clipboard-read=(self), usb=(), bluetooth=()" always;'
      });
    }

    if (id.startsWith('LINK_')) {
      const linkFixes = {
        LINK_EXTERNAL_HTTP_FORM_ACTION: '<form method="POST" action="https://app.example.com/submit">\n<!-- Plus CSP: form-action \'self\'; -->',
        LINK_BASE_TAG_EXTERNAL_ORIGIN: '<!-- Remove external <base href="..."> and enforce CSP: -->\nadd_header Content-Security-Policy "base-uri \'self\';" always;',
        LINK_MIXED_CANONICAL_OR_PRELOAD: '<link rel="canonical" href="https://app.example.com/">',
        LINK_TABNABBING_MISSING_REL: '<a href="https://external.example.com" target="_blank" rel="noopener noreferrer">Open</a>',
        LINK_JAVASCRIPT_URI_HREF: '<button type="button" id="actionBtn">Run Action</button>\n// Attach listener via addEventListener("click", ...)'
      };
      return finalize({
        weakSection: `HTML Link / Form Integrity (${finding.parameter || target})`,
        howHackersAbuse: finding.explanation || 'Unsafe HTML link, form-action, or base-tag attributes weaken transport or script isolation.',
        fixLanguage: 'html',
        exactFix: linkFixes[id] || (finding.remediation || 'Enforce HTTPS URLs, safe link attributes, and strict CSP `base-uri`/`form-action`.')
      });
    }

    if (id.startsWith('APIHYGIENE_')) {
      const apiFixes = {
        APIHYGIENE_RISKY_HTTP_METHODS: '# Nginx:\nif ($request_method ~ ^(TRACE|TRACK|DEBUG)$) { return 405; }',
        APIHYGIENE_JSONP_CALLBACK_EXPOSED: '// Replace JSONP with CORS-restricted JSON:\nres.setHeader("Content-Type", "application/json");\nres.setHeader("Vary", "Origin");\nres.json(payload);',
        APIHYGIENE_UNBOUNDED_COLLECTION: 'const limit = Math.min(Number(req.query.limit) || 25, 50);\nconst rows = await db.items.findMany({ take: limit });',
        APIHYGIENE_VERBOSE_ERROR_KEYS: 'res.status(500).json({ error: "Internal Server Error", requestId }); // Log stack strictly server-side'
      };
      return finalize({
        weakSection: `REST / JSON API Hygiene (${finding.parameter || target})`,
        howHackersAbuse: finding.explanation || 'Verbose errors, unbounded arrays, risky HTTP verbs, or JSONP expose unnecessary API surface.',
        fixLanguage: 'javascript',
        exactFix: apiFixes[id] || (finding.remediation || 'Enforce pagination, generic production errors, strict HTTP method allowlists, and JSON over CORS.')
      });
    }

    if (id.startsWith('EXPOSURE_')) {
      return finalize({
        weakSection: `Public Content Exposure (${finding.parameter || target})`,
        howHackersAbuse: finding.explanation || 'Debug parameters, internal HTML comments, or raw email lists aid reconnaissance and scraping.',
        fixLanguage: 'text',
        exactFix: finding.remediation || 'Strip dev comments and debug flags in production builds and avoid publishing bulk raw email lists.'
      });
    }

    // 3. Broken Object Level Authorization (IDOR / BOLA)
    if (cat === 'ACCESS_CONTROL' || id.includes('IDOR') || id.includes('BOLA') || cwe === 'CWE-639') {
      return finalize({
        weakSection: `Object Reference Parameter "${finding.parameter || 'id'}" at ${target}`,
        howHackersAbuse:
          'An authenticated user with Account B swaps the object identifier (e.g., user_id=42 -> 41) in their own request. If the backend only checks "is the user logged in?" instead of "does this user own record 41?", Account B reads or modifies Account A\'s private records.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Server-side ownership enforcement (Express / Node):',
          'app.get("/api/v1/records/:id", authenticateSession, async (req, res) => {',
          '  const record = await db.records.findOne({',
          '    where: { id: req.params.id, ownerId: req.user.id }',
          '  });',
          '  if (!record) return res.status(403).json({ error: "Forbidden" });',
          '  res.json(record);',
          '});'
        ].join('\n'),
        verifyFix: 'Using two authorized test accounts (A and B), confirm Account B receives 403/404 when requesting Account A\'s record ID.'
      });
    }

    // 4. DOM XSS / Obfuscated Eval
    if (cat === 'XSS' || cwe === 'CWE-79' || cwe === 'CWE-95') {
      return finalize({
        weakSection: `Client-Side DOM Sink / Dynamic Execution (${finding.parameter || target})`,
        howHackersAbuse:
          'Attacker-controlled input from URL parameters, location.hash, or storage reaches a dangerous sink (innerHTML, eval, document.write) without sanitization. Crafted links execute arbitrary JavaScript in a victim\'s authenticated session.',
        fixLanguage: 'javascript',
        exactFix: [
          '// 1. Prefer safe text assignment over innerHTML:',
          'element.textContent = userInput;',
          '',
          '// 2. If rich HTML is strictly required, sanitize with DOMPurify:',
          'import DOMPurify from "dompurify";',
          'element.innerHTML = DOMPurify.sanitize(userInput, { ALLOWED_TAGS: ["b", "i", "em", "strong"] });'
        ].join('\n')
      });
    }

    // 5. Cookies (Missing HttpOnly / Secure / SameSite)
    if (cat === 'COOKIES' || id.includes('COOKIE')) {
      return finalize({
        weakSection: `Set-Cookie Attribute on "${finding.parameter || 'session_cookie'}"`,
        howHackersAbuse:
          'Missing HttpOnly lets any XSS payload read document.cookie and exfiltrate the session token. Missing Secure allows cleartext interception on HTTP/downgrade paths. Weak SameSite increases CSRF exposure.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Express.js secure cookie configuration:',
          'res.cookie("session_id", token, {',
          '  httpOnly: true,',
          '  secure: true,',
          '  sameSite: "lax",',
          '  path: "/"',
          '});'
        ].join('\n')
      });
    }

    // 6. CORS Misconfiguration
    if (cat === 'CORS' || id.includes('CORS') || cwe === 'CWE-346') {
      return finalize({
        weakSection: `CORS Response Headers (Access-Control-Allow-Origin) on ${target}`,
        howHackersAbuse:
          'When Access-Control-Allow-Origin reflects arbitrary origins or allows "null" alongside Access-Control-Allow-Credentials: true, a malicious site (or sandboxed iframe) can trigger authenticated cross-origin fetch() calls and read private API responses.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Strict CORS origin allowlist (never reflect req.headers.origin blindly or allow "null"):',
          'const ALLOWED_ORIGINS = new Set(["https://app.yourdomain.com"]);',
          'app.use((req, res, next) => {',
          '  const origin = req.headers.origin;',
          '  if (ALLOWED_ORIGINS.has(origin)) {',
          '    res.setHeader("Access-Control-Allow-Origin", origin);',
          '    res.setHeader("Access-Control-Allow-Credentials", "true");',
          '    res.setHeader("Vary", "Origin");',
          '  }',
          '  next();',
          '});'
        ].join('\n')
      });
    }

    // 7. OAuth 2.0 / OIDC
    if (cat === 'OAUTH' || id.includes('OAUTH')) {
      return finalize({
        weakSection: `OAuth 2.0 Authorization Handshake (${finding.parameter || target})`,
        howHackersAbuse:
          'Without PKCE (S256) and a high-entropy state parameter, an attacker can intercept an authorization code on redirects or force a victim\'s browser into a Login CSRF callback.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Require Authorization Code + PKCE (S256) + high-entropy state:',
          'const state = crypto.randomUUID();',
          'sessionStorage.setItem("oauth_state", state);',
          '// ?response_type=code&code_challenge=<BASE64URL(SHA256(verifier))>&code_challenge_method=S256&state=<state>'
        ].join('\n')
      });
    }

    // 8. Web Cache Deception / Cache Headers / Service Worker
    if (cwe === 'CWE-525' || id.includes('CACHE_PUBLIC') || cat === 'SERVICE_WORKER') {
      return finalize({
        weakSection: `HTTP Cache-Control / Service Worker Cache on ${target}`,
        howHackersAbuse:
          'If a dynamic or authenticated API endpoint returns "Cache-Control: public", a CDN or shared proxy caches the logged-in user\'s response so another visitor can receive it unauthenticated.',
        fixLanguage: 'nginx',
        exactFix: [
          '# Prevent shared caching on all authenticated / API routes:',
          'add_header Cache-Control "no-store, no-cache, must-revalidate, private" always;',
          'add_header Vary "Authorization, Cookie" always;'
        ].join('\n')
      });
    }

    // 9. CSRF (CWE-352)
    if (cwe === 'CWE-352' || id.includes('CSRF')) {
      return finalize({
        weakSection: `State-Changing Form / Endpoint (${finding.parameter || target})`,
        howHackersAbuse:
          'When state-changing POST forms omit anti-CSRF tokens or session cookies lack SameSite=Lax/Strict, a malicious third-party website can submit hidden cross-origin forms using the victim\'s active browser session.',
        fixLanguage: 'javascript',
        exactFix: [
          '// 1. Require cryptographic per-session CSRF token on all POST forms:',
          '<input type="hidden" name="csrf_token" value="<%= req.csrfToken() %>">',
          '// 2. Set SameSite=Lax or Strict on session cookies:',
          'res.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });'
        ].join('\n')
      });
    }

    // 10. Open Redirect / Reverse Tabnabbing / DOM Clobbering
    if (cwe === 'CWE-601' || cwe === 'CWE-1022' || id.includes('OPEN_REDIRECT') || id.includes('DOM_CLOBBERING') || id.includes('TABNABBING')) {
      return finalize({
        weakSection: `Redirect / DOM Navigation Surface (${finding.parameter || target})`,
        howHackersAbuse:
          'Unvalidated redirect parameters bounce trusted domain links onto phishing domains, while missing rel="noopener" or duplicate HTML id/name attributes allow opener hijacking or overwriting global JS objects.',
        fixLanguage: 'javascript',
        exactFix: [
          'function isSafeRedirect(path) {',
          '  return typeof path === "string" && path.startsWith("/") && !path.startsWith("//");',
          '}',
          '// Always add rel="noopener noreferrer" on external target="_blank" anchors.'
        ].join('\n')
      });
    }

    // 11. Page Metadata, Comments, API3 Excessive Exposure & Hydration Leaks
    if (id.startsWith('API3_') || id.startsWith('HYDRATION_') || id.startsWith('PAGE_ADMIN_') || id.startsWith('HTML_COMMENT_') || id.startsWith('AI_')) {
      return finalize({
        weakSection: `Client Serialized Payload / Markup (${finding.parameter || target})`,
        howHackersAbuse:
          'Over-serialized database fields, CMS admin metadata, SSR hydration stores, developer comments, or exposed AI system prompts let passive observers read private emails, internal flags, or inject markdown/HTML payloads.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Use explicit public DTO column allowlists (never return full ORM rows or secret flags):',
          'const publicUser = { id: user.id, displayName: user.displayName, avatarUrl: user.avatarUrl };',
          '// Sanitize any rendered AI/Markdown HTML:',
          'const safeHtml = DOMPurify.sanitize(marked.parse(aiReply));'
        ].join('\n')
      });
    }

    // 12. SSRF & Internal URL Fetch Surface (CWE-918)
    if (cwe === 'CWE-918' || id.includes('SSRF')) {
      return finalize({
        weakSection: `Outbound Fetch / URL Parameter (${finding.parameter || target})`,
        howHackersAbuse:
          'When a backend fetches a user-supplied URL (webhook, preview, import_url), attackers pass cloud metadata IPs (169.254.169.254), loopback hosts, or private subnets to probe internal services.',
        fixLanguage: 'javascript',
        exactFix: [
          'const ALLOWED_WEBHOOK_HOSTS = new Set(["hooks.trustedpartner.com"]);',
          'const parsed = new URL(userProvidedUrl);',
          'if (parsed.protocol !== "https:" || !ALLOWED_WEBHOOK_HOSTS.has(parsed.hostname)) {',
          '  throw new Error("Blocked disallowed egress destination");',
          '}'
        ].join('\n')
      });
    }

    // 13. File Upload & Template Injection (CWE-434 / CWE-1336)
    if (cwe === 'CWE-434' || cwe === 'CWE-1336' || id.includes('TEMPLATE_') || id.includes('FILE_UPLOAD')) {
      return finalize({
        weakSection: `Template / File Upload Control (${finding.parameter || target})`,
        howHackersAbuse:
          'Permissive upload fields accepting SVG/HTML files can lead to stored XSS if served inline, while unescaped v-html/{@html}/AngularJS expressions turn reflections into template execution.',
        fixLanguage: 'javascript',
        exactFix: [
          'const safeHtml = DOMPurify.sanitize(content);',
          '// Serve uploads from an isolated domain with:',
          '// Content-Disposition: attachment; X-Content-Type-Options: nosniff'
        ].join('\n')
      });
    }

    // 14. JWT Header kid/jku & GraphQL Batching/Introspection
    if (cwe === 'CWE-347' || cwe === 'CWE-770' || id.startsWith('JWT_') || id.startsWith('GRAPHQL_')) {
      return finalize({
        weakSection: `Token / GraphQL API Handler (${finding.parameter || target})`,
        howHackersAbuse:
          'Untrusted JWT kid/jku headers risk signature verification key spoofing, while GraphQL introspection and unbounded batch arrays expose schemas and bypass per-request rate limits.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Pin verification JWKS strictly server-side (ignore token jku/x5u):',
          'jwt.verify(token, SERVER_PINNED_PUBLIC_KEY, { algorithms: ["RS256"] });',
          '// Disable GraphQL introspection in production & enforce depthLimit(5).'
        ].join('\n')
      });
    }

    // 15. Cloud BaaS & Secret Key Exposure (Supabase / Firebase / Convex / Env)
    if (id.startsWith('BAAS_')) {
      const isLeak = id.includes('PRIVILEGED_SECRET');
      return finalize({
        weakSection: `Cloud BaaS / Client Env Integration (${finding.parameter || target})`,
        howHackersAbuse: isLeak
          ? 'Because a master service_role or admin secret key is bundled into public JS, anyone can invoke database admin APIs directly and bypass every authorization rule.'
          : 'Exposing your direct BaaS project URL lets attackers query the backend API directly outside your UI to check if any table, RPC, or storage bucket lacks Row Level Security (RLS).',
        fixLanguage: 'sql',
        exactFix: isLeak
          ? [
              '-- 1. Revoke/rotate leaked service_role key immediately in Cloud Dashboard.',
              '-- 2. Keep service secrets ONLY in server env vars (NEVER NEXT_PUBLIC_* or VITE_*).'
            ].join('\n')
          : [
              'ALTER TABLE public.user_records ENABLE ROW LEVEL SECURITY;',
              'CREATE POLICY "Users read own rows only" ON public.user_records',
              '  FOR SELECT USING (auth.uid() = user_id);'
            ].join('\n')
      });
    }

    // 16. Dependencies / CVEs, SRI, Source Maps, Mixed Content, Transport/HSTS, WebSockets
    if (cat === 'DEPENDENCY' || id.includes('CVE-')) {
      return finalize({
        weakSection: `Outdated Client Library (${finding.parameter || target})`,
        howHackersAbuse:
          'Public vulnerability databases publish exact preconditions and gadgets for outdated libraries (e.g., prototype pollution, DOM XSS), letting automated scanners spot vulnerable versions from bundle headers or CDN URLs.',
        fixLanguage: 'bash',
        exactFix: `# Upgrade affected package to patched release (${finding.expected || 'latest patched'}):\nnpm update && npm audit --production`
      });
    }

    if (id.includes('SOURCEMAP')) {
      return finalize({
        weakSection: `Public Source Map File at ${target}`,
        howHackersAbuse:
          'Downloading `.js.map` files reconstructs the original unminified TypeScript/React source tree, comments, variable names, and internal API routes.',
        fixLanguage: 'nginx',
        exactFix: '# Block public .map downloads (upload maps privately to Sentry/Datadog only):\nlocation ~* \\.map$ { deny all; return 404; }'
      });
    }

    if (id.includes('SRI')) {
      return finalize({
        weakSection: `External CDN Resource without SRI (${target})`,
        howHackersAbuse:
          'If the third-party CDN or vendor account is compromised, modified JavaScript executes automatically with full access to your origin’s cookies and DOM.',
        fixLanguage: 'html',
        exactFix: '<script src="https://cdn.example.com/lib.min.js" integrity="sha384-<COMPUTED_HASH>" crossorigin="anonymous"></script>'
      });
    }

    if (cat === 'MIXED_CONTENT' || id.includes('MIXED_CONTENT')) {
      return finalize({
        weakSection: `Insecure HTTP Subresource on HTTPS Page (${target})`,
        howHackersAbuse:
          'Attackers on shared Wi-Fi or rogue networks can intercept or replace plain `http://` scripts/styles loaded inside an `https://` page.',
        fixLanguage: 'nginx',
        exactFix: '# Replace http:// links with https:// and add upgrade directive:\nadd_header Content-Security-Policy "upgrade-insecure-requests;" always;'
      });
    }

    if (cat === 'TRANSPORT' || id.includes('HSTS')) {
      return finalize({
        weakSection: `HTTPS / HSTS Transport Policy on ${target}`,
        howHackersAbuse:
          'Without HSTS, a network attacker can downgrade a visitor\'s initial HTTP request before redirection completes.',
        fixLanguage: 'nginx',
        exactFix: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'
      });
    }

    if (cat === 'WEBSOCKET' || id.includes('WEBSOCKET')) {
      return finalize({
        weakSection: `WebSocket Endpoint (${target})`,
        howHackersAbuse:
          'Unencrypted `ws://` allows eavesdropping/tampering in transit; missing Origin verification enables cross-site WebSocket hijacking using ambient session cookies.',
        fixLanguage: 'javascript',
        exactFix: '// Upgrade to wss:// and enforce strict Origin allowlist during upgrade handshake:\nif (!ALLOWED_ORIGINS.has(req.headers.origin)) return socket.destroy();'
      });
    }

    // 17. Fraud / Phishing / Skimmer
    if (cat === 'FRAUD_SHIELD' || id.includes('FRAUD_')) {
      return finalize({
        weakSection: `Client Origin / Form Target (${finding.parameter || target})`,
        howHackersAbuse:
          'Phishing kits and Magecart skimmers impersonate trusted brands via lookalike domains, point login <form> actions to attacker servers, or hook password/card inputs.',
        fixLanguage: 'text',
        exactFix: [
          '1. Do NOT enter credentials, payment cards, or seed phrases on this page.',
          '2. Verify the exact official domain via a trusted bookmark.',
          '3. For site owners: enforce SRI on all third-party scripts and strict CSP form-action \'self\' & connect-src.'
        ].join('\n')
      });
    }

    if (id.startsWith('HYGIENE_')) {
      const fixMap = {
        HYGIENE_PERMISSIONS_POLICY_WILDCARD: 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=()" always;',
        HYGIENE_SERVER_VERSION_BANNER: '# Nginx:\nserver_tokens off;\n// Express:\napp.disable("x-powered-by");',
        HYGIENE_INLINE_SVG_ACTIVE_CONTENT: 'add_header Content-Disposition "attachment" always;\nadd_header X-Content-Type-Options "nosniff" always;\nadd_header Content-Security-Policy "sandbox" always;',
        HYGIENE_LOGOUT_MISSING_CLEAR_SITE_DATA: 'res.setHeader("Clear-Site-Data", \'"cache", "cookies", "storage"\');',
        HYGIENE_TIMING_ALLOW_ORIGIN_WILDCARD: '# Omit Timing-Allow-Origin: * on authenticated routes or restrict to trusted monitoring origin.',
        HYGIENE_DOWNLOAD_DISPOSITION_NOSNIFF: 'res.setHeader("Content-Disposition", "attachment");\nres.setHeader("X-Content-Type-Options", "nosniff");',
        HYGIENE_API_MISSING_NOINDEX: 'add_header X-Robots-Tag "noindex, nofollow" always;'
      };
      return finalize({
        weakSection: `HTTP Response Header Hygiene (${finding.parameter || target})`,
        howHackersAbuse: finding.explanation || 'Permissive HTTP headers expose version clues or allow risky browser capabilities.',
        fixLanguage: 'nginx / express',
        exactFix: fixMap[id] || (finding.remediation || 'Tighten response header configuration.')
      });
    }

    if (id.startsWith('AUTHCACHE_')) {
      const authCacheFixes = {
        AUTHCACHE_SENSITIVE_RESPONSE_CACHEABLE: 'res.setHeader("Cache-Control", "no-store, private");\nres.setHeader("Pragma", "no-cache");',
        AUTHCACHE_AUTH_RESPONSE_MISSING_VARY_COOKIE: 'res.setHeader("Cache-Control", "no-store, private");\nres.append("Vary", "Cookie, Authorization");',
        AUTHCACHE_CORS_MISSING_VARY_ORIGIN: 'res.append("Vary", "Origin");',
        AUTHCACHE_UNSAFE_REDIRECT_LOCATION: '# Redirect strictly to HTTPS and avoid placing tokens/codes in query parameters:\nreturn res.redirect(302, "https://app.example.com/callback");',
        AUTHCACHE_BASIC_AUTH_CHALLENGE: '# Serve over HTTPS only and prefer HttpOnly session cookies or OAuth 2.0/OIDC with MFA.',
        AUTHCACHE_COOKIE_PREFIX_VIOLATION: 'Set-Cookie: __Host-session=<value>; Secure; HttpOnly; SameSite=Lax; Path=/'
      };
      return finalize({
        weakSection: `Auth, Cache & Redirect Hygiene (${finding.parameter || target})`,
        howHackersAbuse: finding.explanation || 'Weak cache-control, Vary, redirect, or cookie prefix rules risk leaking private data or tokens across shared caches and origins.',
        fixLanguage: 'http / express',
        exactFix: authCacheFixes[id] || (finding.remediation || 'Enforce no-store, Vary: Origin/Cookie, HTTPS redirects, and valid cookie prefixes.')
      });
    }

    // 18. Default High-Signal Blueprint
    return finalize({
      weakSection: `${finding.parameter ? `${finding.parameter} on ` : ''}${target}`,
      howHackersAbuse: finding.explanation || 'Attackers probe exposed client-side telemetry, weak security headers, or unvalidated inputs to pivot into session hijacking or data exposure.',
      fixLanguage: 'text',
      exactFix: finding.remediation || 'Apply defense-in-depth validation and restrict access to trusted first-party origins.'
    });
  }
}
