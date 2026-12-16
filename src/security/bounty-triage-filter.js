// src/security/bounty-triage-filter.js
// Signal-First Bug Bounty Triage Classifier.
// Prevents beginner signal loss on HackerOne/Bugcrowd by separating genuine high-signal leads
// (leaked secrets, unguarded postMessage, multi-hop unsanitized XSS, CORS+creds, cross-tab IDOR)
// from commonly Out-of-Scope / Informative hardening headers and low-value recon notes.

export const BOUNTY_TRIAGE_TIERS = {
  TIER_1_SUBMITTABLE_LEAD: 'TIER_1_SUBMITTABLE_LEAD',
  TIER_2_MANUAL_VERIFY: 'TIER_2_MANUAL_VERIFY',
  TIER_3_HARDENING_NOISE: 'TIER_3_HARDENING_NOISE'
};

export const BOUNTY_TRIAGE_MODES = {
  SIGNAL_FIRST: 'SIGNAL_FIRST', // Tier 1 + Tier 2 (hides Tier 3 out-of-scope hardening noise)
  LEADS_ONLY: 'LEADS_ONLY',     // Tier 1 only
  ALL: 'ALL'                    // Everything including informational/hardening
};

const TIER_3_IDS = new Set([
  'MISSING_CSP',
  'MISSING_HSTS',
  'MISSING_XFO',
  'MISSING_X_FRAME_OPTIONS',
  'MISSING_XCTO',
  'MISSING_X_CONTENT_TYPE_OPTIONS',
  'MISSING_REFERRER_POLICY',
  'MISSING_PERMISSIONS_POLICY',
  'MISSING_COOP',
  'MISSING_COEP',
  'REVERSE_TABNABBING_UNSAFE_LINKS',
  'TPL_VERCEL_DEBUG_HEADER_EXPOSURE',
  'JS_AST_HIDDEN_ADMIN_ROUTES',
  'PUBLIC_SEO_ATTRIBUTION',
  'METADATA_HTML_COMMENTS',
  'EXPOSED_SOURCEMAP',
  'SOURCEMAP_EXPOSED',
  'MISSING_SRI',
  'FINGERPRINTING_DETECTED'
]);

const TIER_1_ID_PREFIXES = [
  'LEAK_',
  'TPL_EXPOSED_ENV_FILE_VARS',
  'TPL_EXPOSED_GIT_CONFIG',
  'TPL_CORS_NULL_ORIGIN_CREDENTIALS',
  'TPL_AUTHENTICATED_PUBLIC_CACHE',
  'TPL_SPRING_ACTUATOR_EXPOSURE',
  'TPL_NEXTJS_SERVER_SECRET_HINT',
  'INSECURE_CORS_WILDCARD_CREDENTIALS',
  'AST_HARDCODED_SENSITIVE_ASSIGN',
  'IDOR_CROSS_SESSION_LEAK',
  'BAAS_PRIVILEGED_SECRET',
  'RUNTIME_DOM_SINK_'
];

export class BountyTriageFilter {
  /**
   * Classify a standardized finding into TIER_1, TIER_2, or TIER_3 for bounty submission hygiene.
   * @param {object} finding
   * @returns {object} { tier, label, reason, submittableLikelihood }
   */
  static classifyFinding(finding = {}) {
    const id = String(finding.id || '').toUpperCase();
    const cat = String(finding.category || '').toUpperCase();
    const sev = String(finding.severity || 'LOW').toUpperCase();
    const status = String(finding.verificationStatus || '').toLowerCase();
    const cwe = String(finding.cwe || '').toUpperCase();

    // Explicit Tier 3 hardening / out-of-scope noise
    if (
      TIER_3_IDS.has(id) ||
      sev === 'INFO' ||
      finding.findingType === 'INFORMATIONAL' ||
      status === 'inconclusive' ||
      (cat === 'HEADERS' && (sev === 'LOW' || sev === 'INFO' || finding.isControlMissing)) ||
      (id.includes('MISSING_') && !id.includes('PKCE') && !id.includes('STATE') && !id.includes('CSRF'))
    ) {
      return {
        tier: BOUNTY_TRIAGE_TIERS.TIER_3_HARDENING_NOISE,
        label: 'Hardening / Informative (Usually OOS)',
        reason: 'Missing defense-in-depth header or informational artifact; typically non-bounty unless chained with an active exploit.',
        submittableLikelihood: 'LOW'
      };
    }

    // Explicit Tier 1 high-signal bounty leads
    const matchesTier1Prefix = TIER_1_ID_PREFIXES.some(p => id.startsWith(p));
    const isHighXssAst = cat === 'XSS' && (sev === 'CRITICAL' || sev === 'HIGH') && (finding.confidence === 'HIGH' || !!finding.taintTrace);
    const isHighPostMessage = cat === 'POSTMESSAGE' && (sev === 'CRITICAL' || sev === 'HIGH');
    const isHighOAuth = cat === 'OAUTH' && (sev === 'CRITICAL' || sev === 'HIGH');
    const isCriticalLeak = cat === 'LEAKS' || cwe === 'CWE-798' || (sev === 'CRITICAL');

    if (matchesTier1Prefix || isHighXssAst || isHighPostMessage || isHighOAuth || isCriticalLeak) {
      return {
        tier: BOUNTY_TRIAGE_TIERS.TIER_1_SUBMITTABLE_LEAD,
        label: 'High-Signal Bounty Lead',
        reason: 'Concrete secret/PII leak, verified insecure CORS/PostMessage/OAuth flaw, or unsanitized multi-hop AST execution flow.',
        submittableLikelihood: 'HIGH'
      };
    }

    // Remaining actionable weaknesses that need target-scoped manual confirmation
    return {
      tier: BOUNTY_TRIAGE_TIERS.TIER_2_MANUAL_VERIFY,
      label: 'Requires Manual Verification',
      reason: 'Strong structural lead (IDOR param, SSRF/redirect sink, CSRF mutation, GraphQL/JWT exposure); verify server impact before submitting.',
      submittableLikelihood: 'MEDIUM'
    };
  }

  /**
   * Filter findings list cleanly by Signal Mode and compute tier distribution stats.
   * @param {Array<object>} findings
   * @param {string} [mode='SIGNAL_FIRST']
   * @returns {{ filtered: Array<object>, stats: object }}
   */
  static filter(findings = [], mode = BOUNTY_TRIAGE_MODES.SIGNAL_FIRST) {
    const list = Array.isArray(findings) ? findings : [];
    const stats = {
      total: list.length,
      tier1Count: 0,
      tier2Count: 0,
      tier3Count: 0
    };

    const annotated = list.map(f => {
      const bountyTriage = f.bountyTriage || this.classifyFinding(f);
      if (bountyTriage.tier === BOUNTY_TRIAGE_TIERS.TIER_1_SUBMITTABLE_LEAD) stats.tier1Count++;
      else if (bountyTriage.tier === BOUNTY_TRIAGE_TIERS.TIER_2_MANUAL_VERIFY) stats.tier2Count++;
      else stats.tier3Count++;
      return { ...f, bountyTriage };
    });

    let filtered = annotated;
    if (mode === BOUNTY_TRIAGE_MODES.LEADS_ONLY) {
      filtered = annotated.filter(f => f.bountyTriage.tier === BOUNTY_TRIAGE_TIERS.TIER_1_SUBMITTABLE_LEAD);
    } else if (mode === BOUNTY_TRIAGE_MODES.SIGNAL_FIRST) {
      filtered = annotated.filter(f => f.bountyTriage.tier !== BOUNTY_TRIAGE_TIERS.TIER_3_HARDENING_NOISE);
    }

    return { filtered, stats };
  }
}
