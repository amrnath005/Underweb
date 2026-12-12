// src/security/csp-analyzer.js
// Advanced Content-Security-Policy (CSP) Parsing, Multi-Policy Evaluation,
// Nonce Freshness Analysis, and Policy Integrity Engine.
// Evaluates directives, detects bypass vectors, differentiates theoretical weakness from demonstrated bypass,
// and produces actionable remediation guidance.

import { Parsers } from '../utils/parsers.js';
import { FindingModel, VERIFICATION_STATUS, FINDING_CATEGORIES } from './finding-model.js';

export const CSP_DIRECTIVES = [
  'default-src',
  'script-src',
  'script-src-elem',
  'script-src-attr',
  'style-src',
  'img-src',
  'connect-src',
  'font-src',
  'object-src',
  'media-src',
  'frame-src',
  'child-src',
  'worker-src',
  'frame-ancestors',
  'form-action',
  'base-uri',
  'upgrade-insecure-requests'
];

export const RISKY_ALLOWLIST_PATTERNS = [
  { domain: 'cdnjs.cloudflare.com', reason: 'Open CDN hosting thousands of libraries with known gadget bypasses' },
  { domain: 'cdn.jsdelivr.net', reason: 'Open CDN allows hosting and loading arbitrary npm/GitHub packages' },
  { domain: 'unpkg.com', reason: 'Open CDN allowing execution of arbitrary npm packages' },
  { domain: 'raw.githubusercontent.com', reason: 'User-controlled raw repository content host' },
  { domain: 'googleapis.com', reason: 'Hosts Angular and JSONP endpoints frequently utilized in CSP bypass gadgets' }
];

export class CspAnalyzer {
  /**
   * Parse and analyze all CSP policies on a document (headers and meta tags).
   * @param {Array<string>|string} rawCspHeaders - Array of CSP header strings or single string
   * @param {string} [reportOnlyHeader=''] - Content-Security-Policy-Report-Only header
   * @param {Array<string>|string} [metaCsp=''] - CSP declared via <meta> tags
   * @param {string} [targetUrl=''] - Main document URL
   * @returns {object} Comprehensive CSP Evaluation Dossier
   */
  static analyze(rawCspHeaders = [], reportOnlyHeader = '', metaCsp = [], targetUrl = '') {
    const headerPolicies = Array.isArray(rawCspHeaders)
      ? rawCspHeaders.filter(Boolean)
      : (rawCspHeaders ? [rawCspHeaders] : []);

    const metaPolicies = Array.isArray(metaCsp)
      ? metaCsp.filter(Boolean)
      : (metaCsp ? [metaCsp] : []);

    const reportOnlyPolicies = reportOnlyHeader ? [reportOnlyHeader] : [];

    const allPolicies = [
      ...headerPolicies.map(p => ({ raw: p, source: 'HEADER', type: 'ENFORCED' })),
      ...metaPolicies.map(p => ({ raw: p, source: 'META_TAG', type: 'ENFORCED' })),
      ...reportOnlyPolicies.map(p => ({ raw: p, source: 'HEADER', type: 'REPORT_ONLY' }))
    ];

    const findings = [];
    const parsedPolicies = [];

    // Parse each policy
    for (const pol of allPolicies) {
      const parsed = Parsers.parseCsp(pol.raw);
      parsedPolicies.push({
        source: pol.source,
        type: pol.type,
        raw: pol.raw,
        directives: Object.fromEntries(parsed)
      });
    }

    if (allPolicies.length === 0) {
      findings.push(FindingModel.normalize({
        id: 'CSP_COMPREHENSIVE_MISSING',
        title: 'Missing Content-Security-Policy (CSP) Defense-in-Depth',
        category: FINDING_CATEGORIES.CSP,
        severity: 'HIGH',
        confidence: 'HIGH',
        verificationStatus: VERIFICATION_STATUS.POTENTIAL,
        affectedUrl: targetUrl,
        evidence: 'No Content-Security-Policy response headers or meta elements observed.',
        explanation: 'The application does not enforce a Content-Security-Policy. Without CSP, modern browsers have no defense-in-depth barrier if an injection vector occurs.',
        remediation: "Deploy an enforced Content-Security-Policy header with strict script-src using nonces and object-src 'none'.",
        limitations: 'Absence of CSP represents a missing defense control; it does not prove active exploitability without an injection bug.',
        cwe: 'CWE-1021',
        cvss: 0.0 // Missing defense-in-depth does NOT inflate CVSS score
      }));

      return {
        hasPolicy: false,
        isEnforced: false,
        policyCount: 0,
        policies: [],
        findings,
        effectiveEvaluation: { strong: false, noncesUsed: false, bypassRisk: 'HIGH' }
      };
    }

    // Evaluate each enforced policy
    const enforcedPolicies = parsedPolicies.filter(p => p.type === 'ENFORCED');
    if (enforcedPolicies.length === 0 && parsedPolicies.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'CSP_REPORT_ONLY_ONLY',
        title: 'Content-Security-Policy Deployed in Report-Only Mode Only (Unenforced)',
        category: FINDING_CATEGORIES.CSP,
        severity: 'MEDIUM',
        confidence: 'HIGH',
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        evidence: 'Only Content-Security-Policy-Report-Only header detected; no enforcing CSP header or meta tag is active.',
        explanation: 'Report-Only CSP logs telemetry violations without blocking malicious script execution or framing.',
        remediation: 'Promote validated Report-Only directives to an enforced Content-Security-Policy header.',
        limitations: 'Configuration observation; site monitors violations without blocking.',
        cwe: 'CWE-1021',
        cvss: 0.0
      }));
    }

    let hasStrictScriptSrc = false;
    let hasNonce = false;
    let hasHash = false;
    let hasObjectNone = false;
    let hasBaseUri = false;
    let hasFrameAncestors = false;
    const detectedRiskyCDNs = [];

    for (const p of enforcedPolicies) {
      const dirs = p.directives;
      const scriptSrc = dirs['script-src'] || dirs['default-src'] || [];
      const objectSrc = dirs['object-src'] || dirs['default-src'] || [];
      const baseUri = dirs['base-uri'] || [];
      const frameAncestors = dirs['frame-ancestors'] || [];

      // 1. Unsafe inline check
      if (scriptSrc.includes("'unsafe-inline'")) {
        findings.push(FindingModel.normalize({
          id: 'CSP_DIRECTIVE_UNSAFE_INLINE',
          title: "Content-Security-Policy Allows 'unsafe-inline' Script Execution",
          category: FINDING_CATEGORIES.CSP,
          severity: 'MEDIUM',
          confidence: 'HIGH',
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: targetUrl,
          evidence: `'unsafe-inline' present in ${dirs['script-src'] ? 'script-src' : 'default-src'} directive`,
          explanation: "Allowing 'unsafe-inline' disables browser protections against inline script tags and inline event handlers.",
          remediation: "Remove 'unsafe-inline' and migrate inline scripts to cryptographic nonces ('nonce-...') or SHA-256 hashes.",
          limitations: "Theoretical policy weakness; does not represent a confirmed exploit unless input is injected into HTML markup.",
          cwe: 'CWE-79',
          cvss: 0.0
        }));
      }

      // 2. Unsafe eval check
      if (scriptSrc.includes("'unsafe-eval'")) {
        findings.push(FindingModel.normalize({
          id: 'CSP_DIRECTIVE_UNSAFE_EVAL',
          title: "Content-Security-Policy Allows 'unsafe-eval' Code Compilation",
          category: FINDING_CATEGORIES.CSP,
          severity: 'LOW',
          confidence: 'HIGH',
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: targetUrl,
          evidence: `'unsafe-eval' present in script directives`,
          explanation: "Allows execution of strings as code via eval() and new Function(), expanding exploit surface if user input reaches dynamic evaluation.",
          remediation: "Refactor dynamic evaluation constructs (eval, new Function, string timers) and remove 'unsafe-eval'.",
          limitations: "Configuration weakness; does not demonstrate eval() invocation on unvalidated data.",
          cwe: 'CWE-95',
          cvss: 0.0
        }));
      }

      // 3. Wildcard script-src check
      if (scriptSrc.includes('*') || scriptSrc.includes('http:') || scriptSrc.includes('https:')) {
        findings.push(FindingModel.normalize({
          id: 'CSP_DIRECTIVE_WILDCARD_SCRIPT',
          title: 'Content-Security-Policy Uses Wildcard in Script Directive',
          category: FINDING_CATEGORIES.CSP,
          severity: 'HIGH',
          confidence: 'HIGH',
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: targetUrl,
          evidence: `Wildcard or broad scheme (*, http:, https:) detected in script-src: [${scriptSrc.join(' ')}]`,
          explanation: 'Wildcard or broad scheme allowlists allow scripts to be loaded from any origin, effectively nullifying domain origin boundaries.',
          remediation: "Replace wildcard with explicit origin allowlists or preferably a nonce-based policy ('strict-dynamic').",
          limitations: 'Theoretical weakness; requires ability to inject an external script tag pointing to attacker host.',
          cwe: 'CWE-79',
          cvss: 0.0
        }));
      }

      // 4. Missing object-src 'none'
      if (objectSrc.includes("'none'")) {
        hasObjectNone = true;
      } else {
        findings.push(FindingModel.normalize({
          id: 'CSP_MISSING_OBJECT_SRC',
          title: "Missing object-src 'none' in Content-Security-Policy",
          category: FINDING_CATEGORIES.CSP,
          severity: 'LOW',
          confidence: 'HIGH',
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: targetUrl,
          evidence: `object-src is missing or allows plugins: [${objectSrc.join(' ')}]`,
          explanation: "Missing object-src 'none' allows legacy plugins or Flash objects to execute code if object/embed tags can be injected.",
          remediation: "Add object-src 'none' to your Content-Security-Policy header.",
          limitations: 'Defense-in-depth omission; modern browsers have largely deprecated legacy plugin architectures.',
          cwe: 'CWE-1021',
          cvss: 0.0
        }));
      }

      // 5. Missing base-uri
      if (baseUri.includes("'self'") || baseUri.includes("'none'")) {
        hasBaseUri = true;
      } else {
        findings.push(FindingModel.normalize({
          id: 'CSP_MISSING_BASE_URI',
          title: 'Missing base-uri Directive in Content-Security-Policy',
          category: FINDING_CATEGORIES.CSP,
          severity: 'LOW',
          confidence: 'HIGH',
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: targetUrl,
          evidence: 'base-uri directive is absent in CSP',
          explanation: "Without base-uri, an attacker capable of injecting a <base href=...> tag can hijack relative script URLs to fetch code from a malicious host.",
          remediation: "Specify base-uri 'self' or base-uri 'none' in your Content-Security-Policy.",
          limitations: 'Theoretical attack vector; relies on ability to inject HTML before relative script tags execute.',
          cwe: 'CWE-1021',
          cvss: 0.0
        }));
      }

      // 6. Check nonces and hashes
      for (const token of scriptSrc) {
        if (token.startsWith("'nonce-")) {
          hasNonce = true;
          const nonceVal = token.slice(7, -1);
          // Check nonce entropy
          if (nonceVal.length < 16) {
            findings.push(FindingModel.normalize({
              id: 'CSP_SHORT_NONCE',
              title: 'Short or Low-Entropy CSP Nonce Detected',
              category: FINDING_CATEGORIES.CSP,
              severity: 'MEDIUM',
              confidence: 'HIGH',
              verificationStatus: VERIFICATION_STATUS.POTENTIAL,
              affectedUrl: targetUrl,
              evidence: `Observed nonce length (${nonceVal.length} chars) is below recommended 128-bit base64 (minimum 16-24 chars).`,
              explanation: 'A short or predictable nonce can be brute-forced or guessed by an adversary.',
              remediation: 'Generate cryptographically random CSP nonces of at least 128 bits (16 bytes, base64-encoded to ~24 characters).',
              limitations: 'Evaluates format length; does not compute PRNG distribution entropy across time.',
              cwe: 'CWE-330',
              cvss: 0.0
            }));
          }
        }
        if (token.startsWith("'sha256-") || token.startsWith("'sha384-") || token.startsWith("'sha512-")) {
          hasHash = true;
        }
      }

      // 7. Check Risky CDN Allowlists, Data URIs, Multi-Tenant Wildcards & Missing form-action
      if (scriptSrc.some(token => /^(?:data:|blob:|filesystem:)$/i.test(token))) {
        findings.push(FindingModel.normalize({
          id: 'CSP_DATA_URI_SCRIPT',
          title: 'Content-Security-Policy Permits data: or blob: Script Sources',
          category: FINDING_CATEGORIES.CSP,
          severity: 'HIGH',
          confidence: 'HIGH',
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: targetUrl,
          evidence: `Unsafe URI scheme allowed in script directives: [${scriptSrc.join(' ')}]`,
          explanation: 'Permitting data: or blob: in script-src lets injected scripts execute arbitrary base64 or dynamic payloads while staying within CSP.',
          remediation: 'Remove data:, blob:, and filesystem: from script-src and default-src.',
          limitations: 'Policy analysis finding; requires an injection vector to leverage the permissive scheme.',
          cwe: 'CWE-79',
          cvss: 0.0
        }));
      }

      const TENANT_CDN_WILDCARDS = /\*\.(?:amazonaws\.com|cloudfront\.net|herokuapp\.com|azurewebsites\.net|firebaseapp\.com|workers\.dev|netlify\.app|vercel\.app|github\.io)/i;
      const matchedTenantWildcard = scriptSrc.find(token => TENANT_CDN_WILDCARDS.test(token));
      if (matchedTenantWildcard) {
        findings.push(FindingModel.normalize({
          id: 'CSP_WILDCARD_SUBDOMAIN_HOST',
          title: `Over-Broad Multi-Tenant Cloud Wildcard in CSP (${matchedTenantWildcard})`,
          category: FINDING_CATEGORIES.CSP,
          severity: 'HIGH',
          confidence: 'HIGH',
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: targetUrl,
          evidence: `Multi-tenant wildcard host "${matchedTenantWildcard}" allowlisted in script-src.`,
          explanation: 'Any attacker can host arbitrary JavaScript on a free subdomain of a shared PaaS/CDN provider when the parent wildcard is allowlisted.',
          remediation: 'Pin exact first-party or dedicated subdomain origins, or migrate to CSP nonces with strict-dynamic.',
          limitations: 'Policy analysis finding; external script injection point would still be needed.',
          cwe: 'CWE-79',
          cvss: 0.0
        }));
      }

      if (!dirs['form-action']) {
        findings.push(FindingModel.normalize({
          id: 'CSP_MISSING_FORM_ACTION',
          title: 'Missing form-action Directive in Content-Security-Policy',
          category: FINDING_CATEGORIES.CSP,
          severity: 'LOW',
          confidence: 'HIGH',
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: targetUrl,
          evidence: 'CSP omits explicit form-action directive.',
          explanation: 'Even with strict script-src, omitting form-action lets injected HTML markup change a form submission target to an external server.',
          remediation: "Add form-action 'self'; (plus explicit trusted checkout/SSO origins) to Content-Security-Policy.",
          limitations: 'Defense-in-depth hardening recommendation.',
          cwe: 'CWE-1021',
          cvss: 0.0
        }));
      }

      for (const risky of RISKY_ALLOWLIST_PATTERNS) {
        if (scriptSrc.some(token => token.includes(risky.domain))) {
          detectedRiskyCDNs.push(risky.domain);
          findings.push(FindingModel.normalize({
            id: `CSP_RISKY_ALLOWLIST_${risky.domain.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
            title: `Risky CDN Allowlist in CSP (${risky.domain})`,
            category: FINDING_CATEGORIES.CSP,
            severity: 'LOW',
            confidence: 'HIGH',
            verificationStatus: VERIFICATION_STATUS.POTENTIAL,
            affectedUrl: targetUrl,
            evidence: `Domain "${risky.domain}" is allowlisted in script directives: ${risky.reason}`,
            explanation: `Allowlisting ${risky.domain} opens potential CSP script gadget bypasses, as attackers can point script tags to vulnerable library versions or JSONP endpoints hosted on the CDN.`,
            remediation: "Avoid allowlisting open public CDNs. Host required libraries first-party and use CSP nonces or hashes.",
            limitations: "Investigative lead only; does NOT prove a working CSP bypass without demonstrating an available gadget.",
            cwe: 'CWE-79',
            cvss: 0.0
          }));
        }
      }

      if (frameAncestors.length > 0) hasFrameAncestors = true;
    }

    // Resilience score calculation (0 - 100)
    let resilienceScore = 20; // baseline if policy exists
    if (hasNonce || hasHash) resilienceScore += 30;
    if (hasObjectNone) resilienceScore += 15;
    if (hasBaseUri) resilienceScore += 15;
    if (!findings.some(f => f.id === 'CSP_DIRECTIVE_UNSAFE_INLINE')) resilienceScore += 20;

    return {
      hasPolicy: true,
      isEnforced: enforcedPolicies.length > 0,
      policyCount: allPolicies.length,
      policies: parsedPolicies,
      findings,
      resilienceScore: Math.min(100, resilienceScore),
      effectiveEvaluation: {
        strong: hasNonce && hasObjectNone && hasBaseUri && !findings.some(f => f.id === 'CSP_DIRECTIVE_UNSAFE_INLINE'),
        noncesUsed: hasNonce,
        hashesUsed: hasHash,
        objectNoneConfigured: hasObjectNone,
        baseUriConfigured: hasBaseUri,
        frameAncestorsConfigured: hasFrameAncestors,
        riskyAllowlists: detectedRiskyCDNs,
        bypassRisk: detectedRiskyCDNs.length > 0 ? 'MODERATE' : 'LOW'
      }
    };
  }

  /**
   * Safe multi-request nonce freshness verification in authorized environments.
   * Tests whether successive HTTP responses generate unique nonces or reuse static nonces.
   * @param {string} targetUrl
   * @param {Array<string>} observedNonces - Array of nonces observed across responses
   * @returns {object} Freshness Evaluation
   */
  static verifyNonceFreshness(targetUrl, observedNonces = []) {
    if (!Array.isArray(observedNonces) || observedNonces.length < 2) {
      return {
        tested: false,
        fresh: true,
        reused: false,
        details: 'Insufficient observed nonces (< 2) to evaluate replay freshness.'
      };
    }

    const uniqueNonces = new Set(observedNonces);
    const hasReuse = uniqueNonces.size < observedNonces.length;

    let finding = null;
    if (hasReuse) {
      finding = FindingModel.normalize({
        id: 'CSP_STATIC_NONCE_REUSE',
        title: 'Static Nonce Reuse Across Responses (CSP Bypass Risk)',
        category: FINDING_CATEGORIES.CSP,
        severity: 'HIGH',
        confidence: 'HIGH',
        verificationStatus: VERIFICATION_STATUS.VERIFIED,
        affectedUrl: targetUrl,
        evidence: `Observed identical CSP nonce "${observedNonces[0]}" reused across ${observedNonces.length} separate responses.`,
        explanation: 'CSP nonces must be cryptographically generated per-request. Static nonce reuse allows attackers to replay the observed nonce in injected payloads, bypassing CSP.',
        remediation: 'Generate a new cryptographically random nonce on every single HTTP response.',
        limitations: 'Verified across observed consecutive HTTP response headers.',
        cwe: 'CWE-323',
        cvss: 6.5,
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N'
      });
    }

    return {
      tested: true,
      fresh: !hasReuse,
      reused: hasReuse,
      sampleSize: observedNonces.length,
      uniqueCount: uniqueNonces.size,
      finding
    };
  }
}
