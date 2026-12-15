// src/security/remediation-blueprint.js
// Translates any security finding into a structured "Weak Spot -> Attacker Methodology -> Exact Fix"
// blueprint with copy-paste code and server configuration patches.

export class RemediationBlueprint {
  /**
   * Generate a structured Weak Spot / How Hackers Abuse / Exact Fix blueprint for a finding.
   * @param {object} finding
   * @param {object} [context={}] - { detectedTechs }
   * @returns {object} { weakSection, howHackersAbuse, exactFix, fixLanguage }
   */
  static build(finding = {}, context = {}) {
    const id = String(finding.id || '').toUpperCase();
    const cat = String(finding.category || '').toUpperCase();
    const cwe = String(finding.cwe || '').toUpperCase();
    const target = finding.affectedUrl || finding.parameter || 'Target Endpoint / Document';

    // 1. Content-Security-Policy (CSP)
    if (cat === 'CSP' || id.includes('CSP')) {
      return {
        weakSection: `HTTP Response Header: Content-Security-Policy on ${target}`,
        howHackersAbuse:
          'Without a strict nonce/hash-based CSP (or with "unsafe-inline" enabled), if an attacker finds any HTML/DOM injection point (e.g., via URL hash, query param, or third-party widget), the browser executes injected <script> tags unrestricted—enabling session theft, keylogging, or unauthorized API calls.',
        fixLanguage: 'nginx / express',
        exactFix: [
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
        ].join('\n')
      };
    }

    // 2. PostMessage / Cross-Window
    if (cat === 'POSTMESSAGE' || id.includes('POSTMESSAGE')) {
      return {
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
          '  // Use textContent instead of innerHTML for DOM updates:',
          '  outputEl.textContent = String(event.data.message || "");',
          '});'
        ].join('\n')
      };
    }

    // 3. Broken Object Level Authorization (IDOR / BOLA)
    if (cat === 'ACCESS_CONTROL' || id.includes('IDOR') || id.includes('BOLA') || cwe === 'CWE-639') {
      return {
        weakSection: `Object Reference Parameter "${finding.parameter || 'id'}" at ${target}`,
        howHackersAbuse:
          'An authenticated user with Account B intercepts their own API request and swaps the object identifier (e.g., user_id=42 -> 41). If the backend only checks "is the user logged in?" instead of "does this user own record 41?", Account B reads or modifies Account A\'s private records.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Server-side ownership enforcement (e.g., Express / Node):',
          'app.get("/api/v1/records/:id", authenticateSession, async (req, res) => {',
          '  const record = await db.records.findOne({',
          '    where: {',
          '      id: req.params.id,',
          '      ownerId: req.user.id // Enforce tenant/owner scope in the query itself',
          '    }',
          '  });',
          '  if (!record) return res.status(403).json({ error: "Forbidden" });',
          '  res.json(record);',
          '});'
        ].join('\n')
      };
    }

    // 4. DOM XSS / Obfuscated Eval
    if (cat === 'XSS' || cwe === 'CWE-79' || cwe === 'CWE-95') {
      return {
        weakSection: `Client-Side DOM Sink / Dynamic Execution (${finding.parameter || target})`,
        howHackersAbuse:
          'Attacker-controlled input from URL parameters, location.hash, or storage reaches a dangerous sink (innerHTML, eval, document.write) without sanitization. An attacker shares a crafted link that executes arbitrary JavaScript in the victim\'s authenticated browser session.',
        fixLanguage: 'javascript',
        exactFix: [
          '// 1. Prefer safe text assignment over innerHTML:',
          'element.textContent = userInput;',
          '',
          '// 2. If rich HTML is strictly required, sanitize with DOMPurify:',
          'import DOMPurify from "dompurify";',
          'element.innerHTML = DOMPurify.sanitize(userInput, { ALLOWED_TAGS: ["b", "i", "em", "strong"] });'
        ].join('\n')
      };
    }

    // 5. Cookies (Missing HttpOnly / Secure / SameSite)
    if (cat === 'COOKIES' || id.includes('COOKIE')) {
      return {
        weakSection: `Set-Cookie Attribute on "${finding.parameter || 'session_cookie'}"`,
        howHackersAbuse:
          'Missing HttpOnly lets any XSS payload read document.cookie and exfiltrate the session token. Missing Secure allows cleartext interception on HTTP/downgrade paths. Weak SameSite increases Cross-Site Request Forgery (CSRF) exposure.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Express.js secure cookie configuration:',
          'res.cookie("session_id", token, {',
          '  httpOnly: true,   // Blocks document.cookie access',
          '  secure: true,     // HTTPS-only transmission',
          '  sameSite: "lax",  // Mitigates cross-site CSRF',
          '  path: "/"',
          '});'
        ].join('\n')
      };
    }

    // 6. CORS Misconfiguration
    if (cat === 'CORS' || id.includes('CORS') || cwe === 'CWE-346') {
      return {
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
      };
    }

    // 7. OAuth 2.0 / OIDC
    if (cat === 'OAUTH' || id.includes('OAUTH')) {
      return {
        weakSection: `OAuth 2.0 Authorization Handshake (${finding.parameter || target})`,
        howHackersAbuse:
          'Without PKCE (S256) and a high-entropy state parameter, an attacker can intercept an authorization code on public/mobile redirects or force a victim\'s browser into a Login CSRF callback linking the attacker\'s account.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Require Authorization Code + PKCE (S256) + high-entropy state:',
          'const state = crypto.randomUUID();',
          'sessionStorage.setItem("oauth_state", state);',
          '// Include in /authorize URL:',
          '// ?response_type=code&code_challenge=<BASE64URL(SHA256(verifier))>&code_challenge_method=S256&state=' + 'state'
        ].join('\n')
      };
    }

    // 8. Web Cache Deception / Cache Headers
    if (cwe === 'CWE-525' || id.includes('CACHE_PUBLIC')) {
      return {
        weakSection: `HTTP Cache-Control Header on ${target}`,
        howHackersAbuse:
          'If a dynamic or authenticated API endpoint returns "Cache-Control: public", a CDN or shared proxy caches the logged-in user\'s response. An attacker can then request the same URL unauthenticated and receive the victim\'s cached private data.',
        fixLanguage: 'nginx',
        exactFix: [
          '# Prevent shared caching on all authenticated / API routes:',
          'add_header Cache-Control "no-store, no-cache, must-revalidate, private" always;',
          'add_header Vary "Authorization, Cookie" always;'
        ].join('\n')
      };
    }

    // 9. CSRF (CWE-352)
    if (cwe === 'CWE-352' || id.includes('CSRF')) {
      return {
        weakSection: `State-Changing Form / Endpoint (${finding.parameter || target})`,
        howHackersAbuse:
          'When state-changing POST forms omit anti-CSRF tokens or session cookies lack SameSite=Lax/Strict, a malicious third-party website can submit hidden cross-origin forms using the victim\'s active browser session.',
        fixLanguage: 'javascript',
        exactFix: [
          '// 1. Require cryptographic per-session CSRF token on all POST forms:',
          '<input type="hidden" name="csrf_token" value="<%= req.csrfToken() %>">',
          '',
          '// 2. Set SameSite=Lax or Strict on session cookies:',
          'res.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });'
        ].join('\n')
      };
    }

    // 10. Open Redirect / Reverse Tabnabbing / DOM Clobbering
    if (cwe === 'CWE-601' || cwe === 'CWE-1022' || id.includes('OPEN_REDIRECT') || id.includes('DOM_CLOBBERING')) {
      return {
        weakSection: `Redirect / DOM Navigation Surface (${finding.parameter || target})`,
        howHackersAbuse:
          'Unvalidated redirect parameters bounce trusted domain links onto phishing domains, while missing rel="noopener" or duplicate HTML id/name attributes allow opener hijacking or overwriting global JS objects.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Allow only relative same-origin redirect paths (reject "//" or external origins):',
          'function isSafeRedirect(path) {',
          '  return typeof path === "string" && path.startsWith("/") && !path.startsWith("//");',
          '}',
          '// Always add rel="noopener noreferrer" on external target="_blank" anchors.'
        ].join('\n')
      };
    }

    // 11. Page Metadata, Comments & AI Surface Exposure
    if (id.startsWith('PAGE_ADMIN_') || id.startsWith('HTML_COMMENT_') || id.startsWith('AI_')) {
      return {
        weakSection: `Client Serialized Payload / Markup (${finding.parameter || target})`,
        howHackersAbuse:
          'Over-serialized CMS author/admin fields, developer comments, exposed LLM system prompts, or direct browser API calls let passive observers gather internal metadata, keys, or inject markdown/HTML payloads.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Filter internal attributes via explicit public DTO allowlist and sanitize rendered AI HTML:',
          'const publicAuthor = { displayName: user.displayName, avatarUrl: user.avatarUrl };',
          'const safeHtml = DOMPurify.sanitize(marked.parse(aiReply));'
        ].join('\n')
      };
    }

    // 12. SSRF & Internal URL Fetch Surface (CWE-918)
    if (cwe === 'CWE-918' || id.includes('SSRF')) {
      return {
        weakSection: `Outbound Fetch / URL Parameter (${finding.parameter || target})`,
        howHackersAbuse:
          'When a backend fetches a user-supplied URL (e.g., webhook, preview, or import_url), attackers pass cloud metadata IPs (169.254.169.254), loopback hosts (127.0.0.1), or internal subnets to probe private services and steal temporary cloud credentials.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Validate destination hostname against explicit allowlist + block private CIDRs before connecting:',
          'const ALLOWED_WEBHOOK_HOSTS = new Set(["hooks.trustedpartner.com"]);',
          'const parsed = new URL(userProvidedUrl);',
          'if (parsed.protocol !== "https:" || !ALLOWED_WEBHOOK_HOSTS.has(parsed.hostname)) {',
          '  throw new Error("Blocked disallowed egress destination");',
          '}'
        ].join('\n')
      };
    }

    // 13. File Upload & Template Injection (CWE-434 / CWE-1336)
    if (cwe === 'CWE-434' || cwe === 'CWE-1336' || id.includes('TEMPLATE_') || id.includes('FILE_UPLOAD')) {
      return {
        weakSection: `Template / File Upload Control (${finding.parameter || target})`,
        howHackersAbuse:
          'Permissive upload fields accepting SVG/HTML files can lead to stored XSS if served inline, while unescaped v-html/{@html}/AngularJS expressions turn server reflections into template code execution.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Sanitize template bindings and restrict + isolate uploaded files:',
          'const safeHtml = DOMPurify.sanitize(content);',
          '// Server response header when serving uploads:',
          '// Content-Disposition: attachment; X-Content-Type-Options: nosniff'
        ].join('\n')
      };
    }

    // 14. JWT Header kid/jku & GraphQL Batching/Introspection
    if (cwe === 'CWE-347' || cwe === 'CWE-770' || id.startsWith('JWT_') || id.startsWith('GRAPHQL_')) {
      return {
        weakSection: `Token / GraphQL API Handler (${finding.parameter || target})`,
        howHackersAbuse:
          'Untrusted JWT kid/jku headers risk signature verification key spoofing, while GraphQL introspection and unbounded batch arrays expose schemas and bypass per-request rate limits.',
        fixLanguage: 'javascript',
        exactFix: [
          '// Pin verification JWKS strictly server-side (ignore token jku/x5u) & cap GraphQL depth/batching:',
          'jwt.verify(token, SERVER_PINNED_PUBLIC_KEY, { algorithms: ["RS256"] });'
        ].join('\n')
      };
    }

    // 15. Cloud BaaS & Secret Key Exposure (Supabase / Firebase / Convex / Env)
    if (id.startsWith('BAAS_')) {
      const isLeak = id.includes('PRIVILEGED_SECRET');
      return {
        weakSection: `Cloud BaaS / Client Env Integration (${finding.parameter || target})`,
        howHackersAbuse: isLeak
          ? 'Because a master service_role or admin secret key is bundled into public JS, anyone can invoke database admin APIs directly and bypass every authorization rule.'
          : 'Exposing your direct BaaS project URL (like *.supabase.co) lets attackers query the backend API directly outside your UI to check if any table, RPC, or storage bucket lacks Row Level Security (RLS).',
        fixLanguage: 'sql',
        exactFix: isLeak
          ? [
              '-- 1. Revoke/rotate leaked service_role key immediately in Cloud Dashboard.',
              '-- 2. Keep service secrets ONLY in server env vars (NEVER NEXT_PUBLIC_* or VITE_*).'
            ].join('\n')
          : [
              '-- Enable strict Row Level Security on every PostgreSQL/Supabase table:',
              'ALTER TABLE public.user_records ENABLE ROW LEVEL SECURITY;',
              'CREATE POLICY "Users read own rows only" ON public.user_records',
              '  FOR SELECT USING (auth.uid() = user_id);'
            ].join('\n')
      };
    }

    // 16. Fraud / Phishing / Skimmer
    if (cat === 'FRAUD_SHIELD' || id.includes('FRAUD_')) {
      return {
        weakSection: `Client Origin / Form Target (${finding.parameter || target})`,
        howHackersAbuse:
          'Phishing kits and Magecart skimmers impersonate trusted brands via Punycode/typosquatted domains, point login <form> actions to attacker servers, or hook password/card inputs to exfiltrate keystrokes via sendBeacon.',
        fixLanguage: 'text',
        exactFix: [
          '1. Do NOT enter credentials, payment cards, or seed phrases on this page.',
          '2. Verify the exact official domain via a trusted bookmark.',
          '3. For site owners: enforce SRI on all third-party scripts and strict CSP form-action \'self\' & connect-src.'
        ].join('\n')
      };
    }

    // 10. Default / Generic High-Signal Blueprint
    return {
      weakSection: `${finding.parameter ? `${finding.parameter} on ` : ''}${target}`,
      howHackersAbuse: finding.explanation || 'Attackers probe exposed client-side telemetry, weak security headers, or unvalidated inputs to pivot into session hijacking or data exposure.',
      fixLanguage: 'text',
      exactFix: finding.remediation || 'Apply defense-in-depth validation and restrict access to trusted first-party origins.'
    };
  }
}
