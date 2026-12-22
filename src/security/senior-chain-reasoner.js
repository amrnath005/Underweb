// src/security/senior-chain-reasoner.js
// 10-Year Veteran AppSec Threat-Chain Reasoner (Strictly Passive Synthesis).
// Correlates multiple independent weak signals across headers, storage, bundles, BaaS,
// auth, and API telemetry into realistic end-to-end "How It Can Get Hacked -> How to Fix" chains.

import { PlainEnglishTranslator } from './plain-english-translator.js';

export class SeniorChainReasoner {
  /**
   * Synthesize realistic cross-layer security chains from an assembled Underweb report.
   * @param {object} report
   * @param {object} [sessionSnapshot={}]
   * @param {Array<object>} [rawCookies=[]]
   * @returns {Array<object>} Prioritized multi-layer chains
   */
  static synthesize(report = {}, sessionSnapshot = {}, rawCookies = []) {
    const chains = [];
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const cookies = Array.isArray(rawCookies) ? rawCookies : [];
    const storage = (sessionSnapshot.runtime && sessionSnapshot.runtime.storage) || {};

    const hasWeakOrMissingCsp = !report.baseline?.cspActive ||
      findings.some(f => f.id === 'CSP_DIRECTIVE_UNSAFE_INLINE' || f.id === 'CSP_DIRECTIVE_UNSAFE_EVAL' || f.id === 'CSP_DATA_URI_SCRIPT' || f.id === 'CSP_REPORT_ONLY_ONLY');

    const hasReadableCookies = cookies.some(c => c && !c.httpOnly && /(?:sess|token|auth|jwt|sid)/i.test(c.name || ''));
    const hasLocalStorageKeys = (storage.localStorageCount || 0) > 0 || (storage.localStorageKeys || []).length > 0;
    const readableJwts = (report.tokens || []).filter(t => t && t.location && !t.location.includes('HttpOnly')).length;

    // 1. Chain: Weak/Missing CSP + Client Readable Session Storage/Cookies -> Account Takeover Risk
    if (hasWeakOrMissingCsp && (hasReadableCookies || hasLocalStorageKeys || readableJwts > 0)) {
      const storageEvidence = [
        hasReadableCookies ? 'session cookie missing HttpOnly' : null,
        readableJwts > 0 ? `${readableJwts} client-readable JWT(s)` : null,
        hasLocalStorageKeys ? `${Math.max(storage.localStorageCount || 0, (storage.localStorageKeys || []).length)} localStorage key(s)` : null
      ].filter(Boolean).join(' + ');

      chains.push({
        id: 'CHAIN_CSP_STORAGE_HIJACK',
        severity: readableJwts > 0 || hasReadableCookies ? 'HIGH' : 'MEDIUM',
        title: 'Weak Script Guard + Client Storage = High-Impact XSS / Session Hijack Chain',
        prerequisites: [
          report.baseline?.cspActive ? 'CSP permits unsafe-inline/eval or data: scripts' : 'Enforced CSP is missing or unenforced',
          `Sensitive browser storage accessible to JS (${storageEvidence})`
        ],
        howHackerExploits:
          'Even if the app has only one minor DOM/Markdown/URL XSS bug anywhere, the browser cannot block malicious JS from running. That script immediately reads tokens or cookies from JS-accessible storage, turning a UI bug into silent account takeover.',
        simpleStory:
          'Your JavaScript blocker rule is open (or missing), and data sits inside browser storage where scripts can grab it. One script bug lets attackers steal login keys.',
        howToFix: [
          'Lock script-src with nonces (removing unsafe-inline and unsafe-eval)',
          'Move session tokens out of localStorage into HttpOnly; Secure; SameSite=Lax cookies'
        ]
      });
    }

    // 2. Chain: Cloud BaaS Backend Exposed (or Master Secret) + Client State -> Direct DB Access Audit
    const baasBackends = (report.baasSurface && report.baasSurface.backends) || [];
    const baasLeaks = (report.baasSurface && report.baasSurface.privilegedLeaks) || [];
    if (baasBackends.length > 0 || baasLeaks.length > 0) {
      chains.push({
        id: 'CHAIN_BAAS_DIRECT_DATABASE_SURFACE',
        severity: baasLeaks.length > 0 ? 'CRITICAL' : 'HIGH',
        title: baasLeaks.length > 0
          ? 'Master BaaS Key Leaked in Bundle = Complete Database Lock Bypass'
          : `Direct Cloud BaaS Endpoint Visible (${baasBackends[0].provider}) = Direct Table/RLS Check Required`,
        prerequisites: [
          baasLeaks.length > 0
            ? `Privileged secret leaked in ${baasLeaks[0].source} (${baasLeaks[0].maskedValue})`
            : `Database/auth endpoint ${baasBackends[0].endpoint} visible to every visitor`,
          hasLocalStorageKeys || readableJwts > 0 ? 'Client browser manages auth session state' : 'Public browser client connects directly to BaaS'
        ],
        howHackerExploits:
          baasLeaks.length > 0
            ? 'Extracting a privileged admin key (e.g., Supabase service_role) from public JS gives full administrative bypass over Row Level Security rules directly against the cloud database API.'
            : 'Knowing the exact BaaS project URL lets attackers bypass your frontend UI pages entirely and test direct API queries for any table, storage bucket, or RPC missing strict Row Level Security (RLS).',
        simpleStory:
          baasLeaks.length > 0
            ? 'A master database key was left inside public website code—anyone inspecting code can unlock the whole database directly.'
            : `Your site openly shows its ${baasBackends[0].provider} database address—if even one table lacks strict RLS locks, outsiders can query it directly around your UI.`,
        howToFix: [
          baasLeaks.length > 0 ? 'Rotate compromised service keys immediately and remove NEXT_PUBLIC_/VITE_ prefixes' : `Enable Row Level Security (RLS) on every table inside ${baasBackends[0].provider}`,
          'Enforce user ownership checks (`auth.uid() = user_id`) and lock Storage bucket read/list policies'
        ]
      });
    }

    // 3. Chain: Hidden Routes / Client Privilege Flags -> Auth Gate Illusion
    const hiddenRoutes = (report.jsAstAudit && report.jsAstAudit.hiddenRoutes) || [];
    const featureFlags = (report.jsAstAudit && report.jsAstAudit.featureFlags) || [];
    const hydrationPriv = ((report.hydrationAudit && report.hydrationAudit.leakedPaths) || []).filter(p => p.type === 'PRIVILEGE_FLAG');
    if (hiddenRoutes.length > 0 || featureFlags.length > 0 || hydrationPriv.length > 0) {
      chains.push({
        id: 'CHAIN_HIDDEN_ADMIN_AUTH_ILLUSION',
        severity: hydrationPriv.length > 0 ? 'HIGH' : 'MEDIUM',
        title: 'Client Bundles Expose Admin Routes / Role Flags = Server Authorization Must Not Trust UI',
        prerequisites: [
          hiddenRoutes.length > 0 ? `${hiddenRoutes.length} hidden/internal route literal(s) in client JS` : null,
          (featureFlags.length > 0 || hydrationPriv.length > 0) ? 'Privilege/role flags serialized in client state' : null
        ].filter(Boolean),
        howHackerExploits:
          'Veteran testers extract unlinked routes (/admin, /internal, /metrics) from JS chunks and tamper with client-side role/admin flags to test whether backend API routes blindly trusted the UI instead of enforcing server RBAC.',
        simpleStory:
          'Hidden page links or admin flags sit in your website’s public code. If a backend endpoint forgets to double-check user role on the server, attackers walk straight in.',
        howToFix: [
          'Enforce role/admin verification inside every backend route and Server Action',
          'Strip internal admin routes and debug flags from public client bundles'
        ]
      });
    }

    // 4. Chain: Over-Fetched JSON/Hydration + IDOR Object IDs -> Sensitive Account Data Exposure
    const hasApi3 = (report.schemaProfiler && report.schemaProfiler.stats && report.schemaProfiler.stats.excessiveExposureCount > 0);
    const hasIdor = (report.idorStudio && report.idorStudio.stats && report.idorStudio.stats.totalCandidates > 0);
    const hasStack = (report.schemaProfiler && report.schemaProfiler.stats && report.schemaProfiler.stats.stackTraceCount > 0);
    if (hasApi3 || hasStack || (hasIdor && ((report.pageMetadata?.stats?.adminExposureCount || 0) > 0))) {
      chains.push({
        id: 'CHAIN_OVERFETCH_IDOR_LEAK',
        severity: hasApi3 ? 'CRITICAL' : 'HIGH',
        title: 'API Over-Serialization + Object References = Hidden PII / Internal Schema Leak',
        prerequisites: [
          hasApi3 ? 'API returns hidden sensitive database columns (OWASP API3)' : null,
          hasStack ? 'Backend exception stack trace leaked internal file layout' : null,
          hasIdor ? 'Object ID parameters observed on API endpoints' : null
        ].filter(Boolean),
        howHackerExploits:
          'When endpoints run unfiltered `select(*)` queries and pair with sequential ID parameters, a single valid session lets attackers enumerate neighboring objects and extract hidden emails, hashes, or metadata omitted from the UI.',
        simpleStory:
          'Your server returns entire database records even though only the title shows on screen, paired with ID numbers in API links.',
        howToFix: [
          'Use explicit DTO column projections on all backend/SSR queries (never return full ORM rows)',
          'Verify tenant/record ownership in every database WHERE clause and disable verbose prod stack traces'
        ]
      });
    }

    // 5. Chain: CSRF / Weak SameSite + CORS / PostMessage -> Forced Victim Account Action
    const csrfIssues = (report.csrfAudit && ((report.csrfAudit.stats?.vulnerableFormsCount || 0) + (report.csrfAudit.stats?.unprotectedMutationsCount || 0))) || 0;
    const wildcardPostMsg = (report.postMessage && report.postMessage.stats && report.postMessage.stats.wildcardCount > 0);
    const corsIssues = (report.cors && Array.isArray(report.cors.issues) && report.cors.issues.length > 0);
    if (csrfIssues > 0 || (corsIssues && csrfIssues === 0 && report.findings.some(f => f.severity === 'HIGH' && f.category === 'CORS'))) {
      chains.push({
        id: 'CHAIN_CROSS_ORIGIN_FORCED_ACTION',
        severity: 'HIGH',
        title: 'Missing CSRF / SameSite + Permissive Cross-Origin Trust = Forced Authenticated Actions',
        prerequisites: [
          csrfIssues > 0 ? `${csrfIssues} unprotected POST form(s) or weak-SameSite API mutation(s)` : null,
          corsIssues ? 'Permissive Cross-Origin Resource Sharing policy' : null,
          wildcardPostMsg ? 'Permissive window.postMessage listener/dispatch' : null
        ].filter(Boolean),
        howHackerExploits:
          'If a logged-in user clicks an external link controlled by an attacker, the third-party site triggers automatic form POSTs or cross-origin requests carrying ambient browser credentials to modify user settings.',
        simpleStory:
          'State-changing forms or API calls don’t verify an anti-forgery token or strict SameSite cookie—a bad site in another tab could trick the user’s browser into making changes.',
        howToFix: [
          'Enforce SameSite=Lax (or Strict) cookies plus per-session CSRF tokens on forms',
          'Lock CORS Access-Control-Allow-Origin to exact trusted domains and verify event.origin cleanly'
        ]
      });
    }

    // 6. Chain: Runtime Crash / HTTP 5xx + Stack Trace + Exposed Source Map -> Full Internal Architecture Map
    const bugStats = (report.runtimeBugs && report.runtimeBugs.stats) || {};
    const hasSourceMaps = Array.isArray(sessionSnapshot?.runtime?.sourceMapUrls) && sessionSnapshot.runtime.sourceMapUrls.length > 0;
    if ((bugStats.http5xxCount > 0 || bugStats.jsErrorCount > 0 || hasStack) && (hasSourceMaps || hasStack)) {
      chains.push({
        id: 'CHAIN_ERROR_STACK_SOURCEMAP_RECON',
        severity: (bugStats.http5xxCount > 0 && hasSourceMaps) ? 'HIGH' : 'MEDIUM',
        title: 'Live Crashes / 5xx Errors + Stack Traces / Source Maps = Internal Code Blueprint Leak',
        prerequisites: [
          bugStats.http5xxCount > 0 ? `${bugStats.http5xxCount} HTTP 5xx server crash(es)` : null,
          bugStats.jsErrorCount > 0 ? `${bugStats.jsErrorCount} uncaught client JS exception(s)` : null,
          hasStack ? 'Verbose backend stack trace leaked in response' : null,
          hasSourceMaps ? `${sessionSnapshot.runtime.sourceMapUrls.length} public .js.map source map(s)` : null
        ].filter(Boolean),
        howHackerExploits:
          'Combining unminified source maps with live exception traces hands attackers exact internal filenames, function names, ORM queries, and error-handling paths without needing blind guesswork.',
        simpleStory:
          'Your site leaks both crash error details and readable source blueprints—making it super easy for outsiders to map how your app works under the hood.',
        howToFix: [
          'Disable verbose production stack traces and return generic error JSON with a requestId',
          'Block public `.js.map` downloads on your CDN/server and upload maps privately to error tracking'
        ]
      });
    }

    // 7. Chain: Vulnerable Outdated Dependency + Weak/Missing CSP + Client Sink -> Gadget XSS Risk
    const depCount = Array.isArray(report.dependencies) ? report.dependencies.length : 0;
    const domFlowCount = (report.domXss && Array.isArray(report.domXss.flows)) ? report.domXss.flows.length : 0;
    if (depCount > 0 && (hasWeakOrMissingCsp || domFlowCount > 0)) {
      chains.push({
        id: 'CHAIN_OUTDATED_DEP_WEAK_CSP_GADGET',
        severity: 'HIGH',
        title: 'Vulnerable JS Library + Weak CSP = Ready-Made Client Exploitation Surface',
        prerequisites: [
          `${depCount} known vulnerable client library version(s) detected`,
          hasWeakOrMissingCsp ? 'Enforced strict CSP is missing or permits unsafe-inline/eval' : null,
          domFlowCount > 0 ? `${domFlowCount} DOM taint flow(s) observed in client JS` : null
        ].filter(Boolean),
        howHackerExploits:
          'Outdated libraries (such as prototype pollution or sanitizer-bypass versions) provide well-known gadgets. Without a strict nonce-based CSP, any DOM input reaching a sink turns into reliable script execution.',
        simpleStory:
          'An old library with a known bug is loaded while the browser’s script guard is weak—attackers don’t even have to invent a new bug.',
        howToFix: [
          'Upgrade every flagged library to its patched release and run `npm audit --production`',
          'Deploy a strict nonce-based Content-Security-Policy blocking inline/eval script execution'
        ]
      });
    }

    // 8. Chain: SSRF / AI Surface + Internal IP / Debug Leak -> Cloud Egress & Billing Abuse Risk
    const hasSsrf = (report.ssrfSurface && report.ssrfSurface.stats && report.ssrfSurface.stats.totalCandidates > 0) ||
      findings.some(f => f.cwe === 'CWE-918' || String(f.id || '').includes('SSRF'));
    const hasAi = (report.aiSurface && Array.isArray(report.aiSurface.findings) && report.aiSurface.findings.length > 0) ||
      findings.some(f => String(f.id || '').startsWith('AI_'));
    const hasInternalLeak = findings.some(f => String(f.id || '').includes('LEAK_INTERNAL_RFC1918') || String(f.id || '').includes('LEAK_DEBUG_MODE'));
    if ((hasSsrf || hasAi) && hasInternalLeak) {
      chains.push({
        id: 'CHAIN_SSRF_AI_INTERNAL_TOPOLOGY',
        severity: 'HIGH',
        title: 'Outbound Fetch / AI Surface + Internal Topology / Debug Leak = Cloud Egress Abuse Risk',
        prerequisites: [
          hasSsrf ? 'URL-fetching / SSRF-candidate parameter observed' : null,
          hasAi ? 'Client-visible AI / LLM prompt or endpoint surface' : null,
          hasInternalLeak ? 'Private RFC1918 IP address or debug flag exposed in client artifact' : null
        ].filter(Boolean),
        howHackerExploits:
          'Exposing internal private IPs alongside server-side URL fetch parameters or unproxied AI endpoints gives attackers concrete internal addresses to probe and unthrottled endpoints to abuse.',
        simpleStory:
          'Your site hints at internal server addresses right next to URL-fetch or AI features—giving attackers a clear target list.',
        howToFix: [
          'Allowlist approved HTTPS egress hostnames and block RFC1918/loopback/metadata IP ranges on all backend fetches',
          'Strip private IPs/debug flags from public builds and proxy LLM calls with backend auth + rate limits'
        ]
      });
    }

    // Attach plain-English explanation block cleanly to every prioritized finding as well
    for (const f of findings) {
      if (!f.plainEnglish) {
        f.plainEnglish = PlainEnglishTranslator.translateFinding(f);
      }
    }

    return chains;
  }
}
