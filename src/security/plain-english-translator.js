// src/security/plain-english-translator.js
// Translates any technical finding, runtime bug, error, leak, or attack chain into plain everyday English
// ("Simple Mode": What Is Open / How Hackers Use It / Plain Fix) with zero jargon overload.

export class PlainEnglishTranslator {
  /**
   * Generate a plain-English summary object for any security finding or runtime bug.
   * @param {object} finding
   * @returns {{ whatIsOpen: string, hackerAngle: string, simpleFix: string }}
   */
  static translateFinding(finding = {}) {
    const id = String(finding.id || '').toUpperCase();
    const cwe = String(finding.cwe || '').toUpperCase();
    const cat = String(finding.category || '').toUpperCase();

    // --- RUNTIME BUGS, CRASHES & HTTP ERRORS ---
    if (id === 'HTTP_SERVER_5XX_ERROR') {
      return {
        whatIsOpen: 'Your backend server crashed (HTTP 5xx error) during normal page browsing.',
        hackerAngle: 'Repeated crashes disrupt visitors and often spit out raw database errors, file paths, or code clues that help attackers map weak spots.',
        simpleFix: 'Catch backend exceptions in one central error handler, log details privately on the server, and send a generic error JSON to the browser.'
      };
    }

    if (id === 'RUNTIME_DANGLING_THIRD_PARTY_SCRIPT') {
      return {
        whatIsOpen: 'Your site tries to load a JavaScript file from an outside domain that failed to respond.',
        hackerAngle: 'If that outside domain is abandoned or expires, an attacker can buy it and serve malicious code straight into every visitor’s browser.',
        simpleFix: 'Remove dead <script> tags, self-host important libraries, or lock external scripts with SRI hashes and Content-Security-Policy.'
      };
    }

    if (id === 'RUNTIME_JS_EXCEPTION') {
      return {
        whatIsOpen: `Your website hit a live JavaScript crash (${finding.parameter || 'runtime error'}).`,
        hackerAngle: 'Crashes can skip client validation steps, leak internal file/line details in stack traces, and leave login or checkout flows stuck.',
        simpleFix: 'Fix the null/undefined or broken logic at the reported file and line, and wrap risky UI areas in Error Boundaries.'
      };
    }

    if (id === 'RUNTIME_UNHANDLED_REJECTION') {
      return {
        whatIsOpen: 'An async background request failed without any error handler catching it.',
        hackerAngle: 'Unhandled rejections can leave the UI half-updated and expose internal API paths or failure messages in DevTools.',
        simpleFix: 'Wrap async `await` calls in `try/catch` and attach `.catch()` handlers that display safe, sanitized user messages.'
      };
    }

    if (id === 'RUNTIME_CONSOLE_SECRET_OR_DEBUG_LEAK') {
      return {
        whatIsOpen: 'Your website prints sensitive-looking words, tokens, or internal paths directly to the browser console.',
        hackerAngle: 'Anyone opening DevTools (or a sketchy browser extension) can read leaked keys, internal paths, and debug clues right from the console.',
        simpleFix: 'Remove debug `console.error`/`console.log` statements from production builds and send diagnostics to your private server logs.'
      };
    }

    if (id === 'RUNTIME_BROKEN_ASSETS_404') {
      return {
        whatIsOpen: 'Your page tried to fetch files or API routes that no longer exist (404 Not Found).',
        hackerAngle: 'Stale 404 paths reveal old internal API route names and signal partial or out-of-sync deployments.',
        simpleFix: 'Remove dead imports/links and make sure old frontend bundles aren’t calling retired backend routes.'
      };
    }

    // --- DATABASE, PRIVATE KEYS, TOKENS & INTERNAL LEAKS ---
    if (id.includes('LEAK_DB_')) {
      return {
        whatIsOpen: 'A full database login address (with username and password) appeared in browser-visible data.',
        hackerAngle: 'Anyone who sees that connection string can log straight into the database to read, modify, or wipe tables.',
        simpleFix: 'Reset the database password right now, remove the URL from frontend/API output, and keep it strictly in server env vars.'
      };
    }

    if (id.includes('LEAK_RSA_PRIVATE_KEY') || id.includes('PRIVATE_KEY')) {
      return {
        whatIsOpen: 'A private cryptographic key was included in client-visible code or responses.',
        hackerAngle: 'With a private key, attackers can forge signed login tokens, decrypt private traffic, or impersonate your servers.',
        simpleFix: 'Revoke and regenerate the keypair immediately and store private keys strictly inside server secrets management.'
      };
    }

    if (id.includes('LEAK_SQL_ERROR_')) {
      return {
        whatIsOpen: 'Your backend returned a raw database error message to the browser.',
        hackerAngle: 'Raw SQL errors expose table names, column names, and query syntax—making SQL Injection testing much easier.',
        simpleFix: 'Hide raw SQL/ORM errors in production, use parameterized queries everywhere, and log details server-side only.'
      };
    }

    if (id.includes('LEAK_DEBUG_MODE') || id.includes('LEAK_FRAMEWORK_DEBUG')) {
      return {
        whatIsOpen: 'A production debug flag or verbose framework debugger page is turned on.',
        hackerAngle: 'Debug mode exposes internal file paths, config clues, and sometimes interactive debugging screens hackers love.',
        simpleFix: 'Set `NODE_ENV=production`, `APP_DEBUG=false`, or `DEBUG=False` and return generic error pages to users.'
      };
    }

    if (id.includes('LEAK_INTERNAL_RFC1918')) {
      return {
        whatIsOpen: 'A private internal network IP address (like `10.x` or `192.168.x`) is written inside public code.',
        hackerAngle: 'Internal IPs give attackers a free map of your private services and ports if they ever pivot through SSRF or a compromised host.',
        simpleFix: 'Replace private IP URLs with environment-driven public gateway hostnames and never hardcode internal hosts in client code.'
      };
    }

    if (id.includes('LEAK_JSON_PASSWORD')) {
      return {
        whatIsOpen: 'A raw password field was sent back inside a JSON response.',
        hackerAngle: 'Anyone inspecting network traffic or sharing a response sees real passwords right away.',
        simpleFix: 'Never serialize password columns or password hashes in API responses—return only explicit safe user fields.'
      };
    }

    if (id.includes('LEAK_HIGH_ENTROPY_SECRET') || id.includes('LEAK_TOKEN_') || id.includes('LEAK_WEBHOOK_')) {
      return {
        whatIsOpen: `A secret API key, token, or webhook URL was exposed in public code (${finding.parameter || finding.evidenceSource || 'bundle'}).`,
        hackerAngle: 'Anyone viewing page source or network traffic can copy that key to run unauthorized API calls, spam channels, or rack up bills on your account.',
        simpleFix: 'Rotate/revoke the exposed key in your provider dashboard immediately and route API calls through your own backend server.'
      };
    }

    if (id.includes('BAAS_PRIVILEGED_SECRET') || cwe === 'CWE-798') {
      return {
        whatIsOpen: 'A master admin key was placed inside public browser website code.',
        hackerAngle: 'Anyone opening View Source or DevTools can copy that master key and bypass your database locks completely.',
        simpleFix: 'Revoke/rotate that key now, take it out of frontend NEXT_PUBLIC_/VITE_ variables, and keep it only on your backend server.'
      };
    }

    if (id.includes('BAAS_BACKEND_ENDPOINT')) {
      return {
        whatIsOpen: `Your website tells the browser the direct address of your cloud database (${finding.parameter || 'BaaS'}).`,
        hackerAngle: 'Hackers skip your UI completely and test that direct database address to see if you forgot to lock any table or storage bucket.',
        simpleFix: 'Check your cloud dashboard (Supabase RLS / Firebase Rules) and confirm every private table and bucket blocks unauthorized access.'
      };
    }

    // --- HEADERS, TRANSPORT, CSP, MIXED CONTENT, CORS ---
    if (id.includes('UNSAFE_INLINE') || id.includes('UNSAFE_EVAL') || id.includes('CSP_DATA_URI') || cwe === 'CWE-1021' || cat === 'CSP' || id.includes('MISSING_CSP')) {
      return {
        whatIsOpen: 'Your website’s browser guard rule for JavaScript is missing, report-only, or left half-open (`unsafe-inline` / `unsafe-eval`).',
        hackerAngle: 'If any bug lets malicious text sneak onto your page, the browser won’t stop injected scripts from running and reading visitor storage.',
        simpleFix: 'Deploy an enforced Content-Security-Policy with per-request nonces and remove `unsafe-inline` and `unsafe-eval`.'
      };
    }

    if (cat === 'MIXED_CONTENT' || id.includes('MIXED_CONTENT')) {
      return {
        whatIsOpen: 'Your secure HTTPS page loads scripts, styles, or images over unencrypted plain HTTP.',
        hackerAngle: 'On public Wi-Fi or a compromised router, an attacker can swap plain-HTTP scripts in transit to hijack your page.',
        simpleFix: 'Change every `http://` asset URL to `https://` and add `upgrade-insecure-requests` to your CSP header.'
      };
    }

    if (cat === 'TRANSPORT' || id.includes('HSTS') || id.includes('HTTP_NO_TLS')) {
      return {
        whatIsOpen: 'HTTPS encryption or HSTS browser lock is missing or weak.',
        hackerAngle: 'Attackers on shared networks can eavesdrop on or downgrade unencrypted traffic before it upgrades to HTTPS.',
        simpleFix: 'Force 301 HTTPS redirects and enable `Strict-Transport-Security: max-age=31536000; includeSubDomains`.'
      };
    }

    if (cat === 'CORS' || id.includes('CORS')) {
      return {
        whatIsOpen: 'Your API lets other websites read cross-origin responses too openly.',
        hackerAngle: 'If cookies/credentials are allowed alongside an overly broad origin rule, a shady site in another tab can fetch private user data silently.',
        simpleFix: 'Replace wildcards or blind origin reflection with an exact allowlist of your own trusted frontend domains.'
      };
    }

    // --- AUTH, COOKIES, JWT, OAUTH, CSRF, IDOR, POSTMESSAGE ---
    if (cwe === 'CWE-213' || id.includes('API3_') || id.includes('HYDRATION_')) {
      return {
        whatIsOpen: 'The server sends extra hidden database fields or internal flags to the browser even though the screen doesn’t display them.',
        hackerAngle: 'Inspecting background JSON responses or `__NEXT_DATA__` lets an attacker read emails, internal IDs, or admin flags directly.',
        simpleFix: 'Select only explicit public columns in backend queries (`select id, name`) instead of returning full database rows.'
      };
    }

    if (id.includes('API_VERBOSE_STACK_TRACE') || cwe === 'CWE-209') {
      return {
        whatIsOpen: 'A server error exposed a full backend code stack trace to the browser.',
        hackerAngle: 'Stack traces tell attackers exact framework versions, internal file paths, and where code failed—speeding up targeted probing.',
        simpleFix: 'Disable verbose error traces in production responses and return only a generic error code + request ID.'
      };
    }

    if (cwe === 'CWE-352' || id.includes('CSRF')) {
      return {
        whatIsOpen: 'A form or state-changing request lacks a secret per-session anti-forgery token or strict SameSite cookie.',
        hackerAngle: 'If a logged-in user visits a malicious page in another tab, that site can silently submit account-changing actions.',
        simpleFix: 'Require a secret CSRF token on POST forms and lock session cookies with `SameSite=Lax` or `Strict`.'
      };
    }

    if (cwe === 'CWE-639' || id.includes('IDOR')) {
      return {
        whatIsOpen: 'API links use user/record IDs (like `id=42`) to look up account data.',
        hackerAngle: 'A logged-in bad user can swap `42` to `41` to test whether your server forgot to verify ownership.',
        simpleFix: 'Filter every database query by BOTH record ID AND the logged-in user/tenant ID on the server.'
      };
    }

    if (id.includes('JWT_') || cwe === 'CWE-347') {
      return {
        whatIsOpen: 'A login JWT token has weak headers, missing expiry, or readable sensitive claims.',
        hackerAngle: 'Weak signature rules (`alg: none`, untrusted `kid`/`jku`) risk forged admin tokens; missing expiry lets stolen tokens stay valid forever.',
        simpleFix: 'Pin allowed signing algorithms server-side (ignore token `jku`/`x5u`), enforce short expiry, and keep sensitive data out of JWT payloads.'
      };
    }

    if (cat === 'OAUTH' || id.includes('OAUTH')) {
      return {
        whatIsOpen: 'Your Sign-In (OAuth/OIDC) flow is missing PKCE or `state` checks, or exposes tokens in the URL.',
        hackerAngle: 'Without `state` or PKCE, attackers can attempt Login CSRF or steal intercepted authorization codes/tokens from browser history or logs.',
        simpleFix: 'Use Authorization Code flow + PKCE (`S256`) + a random `state` token verified on callback.'
      };
    }

    if (id.startsWith('POSTMESSAGE_SENSITIVE_DATA_WILDCARD')) {
      return {
        whatIsOpen: 'Outbound `postMessage(..., "*")` sends fields that look sensitive to *any* listening window or iframe.',
        hackerAngle: 'If another page embeds or opens this tab, it can receive the broadcast message and read anything placed inside it.',
        simpleFix: 'Replace `"*"` with the exact recipient origin (e.g., `"https://trusted.example.com"`) and never broadcast tokens via `postMessage`.'
      };
    }

    if (id.startsWith('POSTMESSAGE_WILDCARD_TARGET_ORIGIN')) {
      return {
        whatIsOpen: 'Outbound `postMessage(data, "*")` broadcasts to any origin rather than naming a specific target domain.',
        hackerAngle: 'This only matters if private data is sent inside the message — it does NOT by itself let outsiders inject scripts into your page.',
        simpleFix: 'Confirm no sensitive data is sent in this message; where the destination origin is known, pass that exact origin instead of `"*"`.'
      };
    }

    if (cat === 'POSTMESSAGE' || id.includes('POSTMESSAGE')) {
      return {
        whatIsOpen: 'An inbound `postMessage` listener accepts cross-window messages without strict origin validation.',
        hackerAngle: 'A malicious iframe or popup can send fake messages into your app to tamper with state or trigger DOM script bugs.',
        simpleFix: 'Check `event.origin` against an exact trusted allowlist Set at the top of every `window.addEventListener("message", ...)` handler.'
      };
    }

    if (id.startsWith('WELLKNOWN_')) {
      return {
        whatIsOpen: finding.title || 'A public discovery file (`security.txt`, `robots.txt`, or `manifest.json`) has a hygiene issue.',
        hackerAngle: finding.explanation || 'Stale security contacts delay bug reports, while sensitive `robots.txt` entries advertise internal paths to scanners.',
        simpleFix: finding.remediation || 'Keep `/.well-known/security.txt` current, avoid listing secret paths in `robots.txt`, and restrict PWA `scope` to HTTPS.'
      };
    }

    if (id.startsWith('VENDOR_')) {
      return {
        whatIsOpen: finding.title || 'A third-party script vendor carries a high client-side blast radius.',
        hackerAngle: finding.explanation || 'External scripts running without Subresource Integrity (SRI) or CSP restrictions can execute code directly inside your users’ sessions.',
        simpleFix: finding.remediation || 'Audit whether this vendor is still needed, pin versioned URLs with `integrity` (SRI), and restrict origins in CSP.'
      };
    }

    if (id.startsWith('PERM_API_')) {
      return {
        whatIsOpen: finding.title || 'Client code invokes sensitive browser hardware or clipboard APIs without a matching `Permissions-Policy`.',
        hackerAngle: finding.explanation || 'Without an explicit `Permissions-Policy` allowlist, embedded widgets or injected scripts may also attempt to prompt for camera, mic, geolocation, or clipboard access.',
        simpleFix: finding.remediation || 'Add a strict `Permissions-Policy` header permitting each required API strictly on `(self)` and disabling unused ones with `()`.'
      };
    }

    if (id.startsWith('LINK_')) {
      return {
        whatIsOpen: finding.title || 'An HTML link, `<base>` tag, form action, or URI scheme weakens page integrity.',
        hackerAngle: finding.explanation || 'Insecure form targets, external `<base>` tags, or inline `javascript:` URIs can downgrade transport or steer relative asset loads.',
        simpleFix: finding.remediation || 'Enforce HTTPS URLs, remove untrusted `<base>` tags, add `rel="noopener noreferrer"` on `_blank` links, and avoid `javascript:` URIs.'
      };
    }

    if (id.startsWith('APIHYGIENE_')) {
      return {
        whatIsOpen: finding.title || 'A REST/JSON API response or method configuration exposes unnecessary surface.',
        hackerAngle: finding.explanation || 'Verbose error fields, JSONP callbacks, risky HTTP verbs, or unbounded arrays increase scraping, DoS, and disclosure risk.',
        simpleFix: finding.remediation || 'Paginate collections, strip debug error fields, retire JSONP in favor of CORS-controlled JSON, and disable TRACE/TRACK.'
      };
    }

    if (id.startsWith('EXPOSURE_')) {
      return {
        whatIsOpen: finding.title || 'Public content or URL parameters reveal internal hints or harvestable contact data.',
        hackerAngle: finding.explanation || 'Debug flags, internal HTML comments, or bulk plaintext emails help automated scanners map features and target users.',
        simpleFix: finding.remediation || 'Remove debug query switches and dev comments in production and avoid publishing bulk raw email lists.'
      };
    }

    if (id === 'JS_AST_INSECURE_RANDOMNESS') {
      return {
        whatIsOpen: 'A security-named token, OTP, or nonce uses predictable `Math.random()` instead of a cryptographic generator.',
        hackerAngle: 'Predictable random numbers make guessing session IDs, reset tokens, or nonces dramatically easier than true randomness.',
        simpleFix: 'Replace `Math.random()` with `crypto.randomUUID()` or `crypto.getRandomValues()`.'
      };
    }

    if (id === 'JS_AST_REDOS_RISK_REGEX') {
      return {
        whatIsOpen: 'A regular expression contains nested repeating groups (like `(a+)+`) that can backtrack exponentially.',
        hackerAngle: 'Sending one oddly crafted long string can freeze a visitor’s browser tab or tie up a Node.js server CPU.',
        simpleFix: 'Flatten overlapping nested quantifiers, cap input lengths before matching, or switch to a linear-time matcher (RE2).'
      };
    }

    if (id === 'JS_AST_SOURCEMAP_INTERNAL_COMMENTS') {
      return {
        whatIsOpen: 'Public source maps exposed internal developer comments mentioning unfinished auth or security work.',
        hackerAngle: 'Comments like `// TODO: fix auth bypass` point attackers straight at fragile areas without guessing.',
        simpleFix: 'Block public `.js.map` downloads on your CDN/server and resolve security TODO/FIXME items before shipping.'
      };
    }

    if (id === 'JS_AST_INSECURE_STORAGE_TOKEN' || id.includes('COOKIE') || cwe === 'CWE-1004' || id.includes('LOCALSTORAGE') || cat === 'STORAGE') {
      return {
        whatIsOpen: 'Session cookies or login tokens sit where browser JavaScript can read them (`localStorage` or missing `HttpOnly`).',
        hackerAngle: 'If any malicious script ever runs on your page, it can immediately copy those tokens to hijack user accounts.',
        simpleFix: 'Move login sessions into locked `HttpOnly; Secure; SameSite=Lax` cookies so page JS can never read them.'
      };
    }

    // --- API, GRAPHQL, WEBSOCKET, SSRF, REDIRECT, PROTO, TEMPLATES, SUPPLY CHAIN ---
    if (id.includes('GRAPHQL_')) {
      return {
        whatIsOpen: 'Your GraphQL API allows introspection, deep nested queries, or huge batched arrays.',
        hackerAngle: 'Attackers can dump your full schema blueprint or send deeply nested queries that exhaust server CPU and database pools.',
        simpleFix: 'Disable introspection in production, enforce query depth/cost caps (`maxDepth <= 5`), and limit batch array sizes.'
      };
    }

    if (cat === 'WEBSOCKET' || id.includes('WEBSOCKET') || id.includes('WS_UNENCRYPTED')) {
      return {
        whatIsOpen: 'A live WebSocket connection runs unencrypted (`ws://`) or skips strict origin checks.',
        hackerAngle: 'Plain `ws://` traffic can be intercepted or tampered with on shared Wi-Fi, while loose origin checks enable cross-site WebSocket hijacking.',
        simpleFix: 'Switch to encrypted `wss://`, verify `Origin` strictly during the upgrade handshake, and authenticate the socket.'
      };
    }

    if (cat === 'SERVICE_WORKER' || id.includes('CACHE_')) {
      return {
        whatIsOpen: 'Dynamic or authenticated responses may be cached publicly by CDNs or a Service Worker.',
        hackerAngle: 'Shared proxy caches can accidentally serve one logged-in user’s private page or API response to the next anonymous visitor.',
        simpleFix: 'Return `Cache-Control: no-store, private` plus `Vary: Authorization, Cookie` on all authenticated/dynamic endpoints.'
      };
    }

    if (id.includes('SOURCEMAP')) {
      return {
        whatIsOpen: 'Production `.js.map` source maps are publicly downloadable alongside your minified code.',
        hackerAngle: 'Anyone can reconstruct your original readable TypeScript/React folders, comments, and internal route logic in seconds.',
        simpleFix: 'Upload source maps privately to your error tracker (Sentry/Datadog) and block public `.map` downloads on your CDN/server.'
      };
    }

    if (cat === 'DEPENDENCY' || id.includes('CVE-') || id.includes('DEP_')) {
      return {
        whatIsOpen: `Your site loads an outdated JavaScript library with a known security vulnerability (${finding.cve || finding.parameter || 'library'}).`,
        hackerAngle: 'Hackers actively search for old library versions with public bugs (like prototype pollution or XSS) because ready-made techniques already exist.',
        simpleFix: `Upgrade the library to the patched version (${finding.expected || 'latest patched release'}) and rebuild/redeploy.`
      };
    }

    if (id.includes('SRI')) {
      return {
        whatIsOpen: 'External CDN scripts or stylesheets load without an `integrity` hash lock.',
        hackerAngle: 'If a third-party CDN is hacked, modified scripts run inside your visitors’ browsers silently with full page control.',
        simpleFix: 'Add Subresource Integrity (`integrity="sha384-..." crossorigin="anonymous"`) or self-host critical assets.'
      };
    }

    if (cwe === 'CWE-918' || id.includes('SSRF')) {
      return {
        whatIsOpen: 'A URL parameter asks your backend server to fetch an external or internal web address.',
        hackerAngle: 'Attackers try replacing that URL with internal cloud addresses (`169.254.169.254`) to make your server leak internal config or cloud keys.',
        simpleFix: 'Allow only approved HTTPS hostnames on server fetches and block all internal/localhost/private IP ranges.'
      };
    }

    if (cwe === 'CWE-601' || id.includes('REDIRECT') || id.includes('TABNABBING')) {
      return {
        whatIsOpen: 'A redirect link parameter or external `target="_blank"` link lacks strict safety checks.',
        hackerAngle: 'Phishers abuse trusted domain links that silently forward visitors to fake login pages.',
        simpleFix: 'Allow only relative redirect paths starting with `/` (reject `//` and external hosts) and add `rel="noopener noreferrer"`.'
      };
    }

    if (id.startsWith('PROTO_POLLUTION') || cwe === 'CWE-1321') {
      return {
        whatIsOpen: 'JavaScript object merge code lets URL/input keys tamper with shared browser object templates (`__proto__`).',
        hackerAngle: 'Tampering with default object properties can flip client flags or turn normal UI widgets into script-execution bugs.',
        simpleFix: 'Block `__proto__`, `constructor`, and `prototype` keys inside recursive merge helpers or use `Map` / `Object.create(null)`.'
      };
    }

    if (cwe === 'CWE-434' || cwe === 'CWE-1336' || id.includes('TEMPLATE_') || id.includes('FILE_UPLOAD')) {
      return {
        whatIsOpen: 'An upload input accepts risky file types (like HTML/SVG) or a template renders unescaped HTML.',
        hackerAngle: 'Uploading HTML/SVG or passing user text into unescaped templates can execute scripts inside visitors’ browsers.',
        simpleFix: 'Restrict allowed MIME types, serve uploads as downloads (`Content-Disposition: attachment`) from a separate domain, and sanitize HTML.'
      };
    }

    if (id.startsWith('AI_')) {
      return {
        whatIsOpen: 'Your page exposes client-side AI/LLM endpoints, prompts, or direct model API hints.',
        hackerAngle: 'Attackers probe exposed AI features to burn API billing quota, leak system instructions, or trick rendered AI markdown into XSS.',
        simpleFix: 'Proxy all LLM calls through your authenticated backend with rate limits and sanitize rendered AI output with DOMPurify.'
      };
    }

    if (cat === 'FRAUD_SHIELD' || id.includes('FRAUD_')) {
      return {
        whatIsOpen: 'Suspicious phishing, typosquatted domain, or payment-skimming behavior was spotted.',
        hackerAngle: 'Attackers steal logins, payment cards, or crypto wallet approvals using lookalike pages or hidden form beacons.',
        simpleFix: 'Do not enter sensitive info here; verify the official domain and enforce SRI + strict CSP `form-action`/`connect-src`.'
      };
    }

    if (id.includes('FINGERPRINT')) {
      return {
        whatIsOpen: 'Scripts silently read browser hardware signals (Canvas, WebGL, Audio, Media Devices) to fingerprint visitors.',
        hackerAngle: 'Fingerprinting tracks users across tabs/sessions without cookies, raising privacy and compliance risks.',
        simpleFix: 'Remove unnecessary tracking SDKs and restrict third-party scripts to privacy-compliant vendors.'
      };
    }

    if (id.startsWith('HYGIENE_')) {
      return {
        whatIsOpen: finding.title || 'A response header or download hygiene setting can be tightened.',
        hackerAngle: finding.explanation || 'Loose header defaults give away server version details or allow risky inline/cross-origin browser behavior.',
        simpleFix: finding.remediation || 'Tighten the response header on your reverse proxy or backend middleware.'
      };
    }

    if (id.startsWith('AUTHCACHE_')) {
      return {
        whatIsOpen: finding.title || 'An authentication, cache-control, redirect, or cookie prefix header has a gap.',
        hackerAngle: finding.explanation || 'Shared caches, downgrading redirects, or loose cookie prefixes can leak private responses or tokens across users.',
        simpleFix: finding.remediation || 'Enforce `Cache-Control: no-store, private`, proper `Vary` headers, HTTPS redirects, and valid cookie prefixes.'
      };
    }

    if (cat === 'XSS' || cwe === 'CWE-79' || cwe === 'CWE-95') {
      return {
        whatIsOpen: 'Untrusted input from a URL, storage, or message appears to reach a dangerous HTML/script sink.',
        hackerAngle: 'Crafting a link or input that executes JavaScript lets attackers act as the logged-in user inside the browser.',
        simpleFix: 'Use `.textContent` instead of `.innerHTML`, or sanitize required HTML strictly with DOMPurify before rendering.'
      };
    }

    return {
      whatIsOpen: finding.title || 'A missing defense lock or exposed client detail was noticed.',
      hackerAngle: finding.explanation || 'An attacker inspects exposed client signals and missing locks to test for weak access or data leaks.',
      simpleFix: finding.remediation || 'Apply the recommended lock in your server configuration or backend validation code.'
    };
  }
}
