// src/security/plain-english-translator.js
// Translates any technical finding or attack chain into plain everyday English
// ("Simple Mode": What Is Open / How Hackers Use It / Plain Fix) with zero jargon overload.

export class PlainEnglishTranslator {
  /**
   * Generate a plain-English summary object for any security finding.
   * @param {object} finding
   * @returns {{ whatIsOpen: string, hackerAngle: string, simpleFix: string }}
   */
  static translateFinding(finding = {}) {
    const id = String(finding.id || '').toUpperCase();
    const cwe = String(finding.cwe || '').toUpperCase();
    const cat = String(finding.category || '').toUpperCase();

    if (id.includes('BAAS_PRIVILEGED_SECRET') || cwe === 'CWE-798') {
      return {
        whatIsOpen: 'A master admin key was placed inside public browser website code.',
        hackerAngle: 'Anyone opening View Source or DevTools can copy that master key and bypass your database locks completely.',
        simpleFix: 'Revoke/rotate that key now, take it out of frontend NEXT_PUBLIC_ variables, and keep it only on your backend server.'
      };
    }

    if (id.includes('BAAS_BACKEND_ENDPOINT')) {
      return {
        whatIsOpen: `Your website tells the browser the direct address of your cloud database (${finding.parameter || 'BaaS'}).`,
        hackerAngle: 'Hackers don\'t have to break through your front page—they look straight at that database address to check if you forgot to lock any table or uploaded folder.',
        simpleFix: 'Check your cloud dashboard (e.g., Supabase RLS / Firebase Rules) and confirm every private table and file bucket blocks unauthenticated access.'
      };
    }

    if (id.includes('UNSAFE_INLINE') || id.includes('UNSAFE_EVAL') || cwe === 'CWE-1021' || cat === 'CSP') {
      return {
        whatIsOpen: 'Your website\'s browser guard rule for JavaScript is either missing or left half-open (\'unsafe-inline\' / \'unsafe-eval\').',
        hackerAngle: 'If a bug ever lets malicious text sneak onto your page (via a form, URL, or package), the browser won\'t stop that script from running and reading visitor storage.',
        simpleFix: 'Tighten Content-Security-Policy with per-request nonces and remove \'unsafe-inline\' / \'unsafe-eval\' after testing on localhost.'
      };
    }

    if (cwe === 'CWE-213' || id.includes('API3_') || id.includes('HYDRATION_')) {
      return {
        whatIsOpen: 'The server is sending extra hidden database fields or internal flags to the browser even though the screen doesn\'t display them.',
        hackerAngle: 'Inspecting background page traffic lets an attacker read emails, internal IDs, or admin flags directly from the raw data feed.',
        simpleFix: 'Filter database queries on the backend (`select` only the exact display fields) instead of returning full `select(*)` rows.'
      };
    }

    if (cwe === 'CWE-352' || id.includes('CSRF')) {
      return {
        whatIsOpen: 'A form or action on your site sends changes without checking a secret per-session anti-forgery token.',
        hackerAngle: 'If a logged-in user visits a shady link in another tab, that other site can trick the browser into submitting account changes silently.',
        simpleFix: 'Require a secret CSRF token on POST forms and lock session cookies with SameSite=Lax or Strict.'
      };
    }

    if (cwe === 'CWE-639' || id.includes('IDOR')) {
      return {
        whatIsOpen: 'API links use user/record numbers or IDs (`id=42`) to fetch account data.',
        hackerAngle: 'A logged-in bad user can change `42` to `41` in their own traffic to check whether your server forgot to verify "does this user own record 41?"',
        simpleFix: 'Always filter database reads/writes by BOTH the record ID AND the currently logged-in user/tenant ID on the server.'
      };
    }

    if (id.includes('COOKIE') || cwe === 'CWE-1004' || id.includes('LOCALSTORAGE')) {
      return {
        whatIsOpen: 'Session cookies or tokens are stored where browser JavaScript can read them (`localStorage` or missing `HttpOnly`).',
        hackerAngle: 'If any malicious script runs on your page, it can immediately copy those login keys to hijack user accounts.',
        simpleFix: 'Store login sessions inside locked `HttpOnly; Secure; SameSite=Lax` cookies so page JavaScript can never read them.'
      };
    }

    if (cwe === 'CWE-918' || id.includes('SSRF')) {
      return {
        whatIsOpen: 'A URL parameter asks your backend server to fetch an external or internal web address.',
        hackerAngle: 'Attackers try replacing that URL with internal cloud addresses (`169.254.169.254`) to make your server leak internal config or cloud keys.',
        simpleFix: 'Allow only specific approved HTTPS websites on server fetches and block all internal/localhost/private IP ranges.'
      };
    }

    if (cwe === 'CWE-601' || id.includes('REDIRECT')) {
      return {
        whatIsOpen: 'A page link uses a `redirect` or `next` parameter that could send visitors off-site.',
        hackerAngle: 'Phishers use trusted domain links that silently forward the user to a fake login clone after clicking.',
        simpleFix: 'Only permit relative paths starting with `/` (never external `https://` URLs) or check an explicit hostname allowlist.'
      };
    }

    if (id.startsWith('PROTO_POLLUTION') || cwe === 'CWE-1321') {
      return {
        whatIsOpen: 'JavaScript object merge code lets URL/input keys tamper with shared browser object templates (`__proto__`).',
        hackerAngle: 'Tampering with default object properties can flip client flags or turn normal UI widgets into script-execution bugs.',
        simpleFix: 'Block `__proto__`, `constructor`, and `prototype` keys inside recursive merge helpers or use `Map` / `Object.create(null)`.'
      };
    }

    return {
      whatIsOpen: finding.title || 'A missing defense lock or exposed client detail was noticed.',
      hackerAngle: finding.explanation || 'An attacker inspects exposed client signals and missing locks to test for weak access or data leaks.',
      simpleFix: finding.remediation || 'Apply the recommended lock in your server configuration or backend validation code.'
    };
  }
}
