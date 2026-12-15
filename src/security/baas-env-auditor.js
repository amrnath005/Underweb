// src/security/baas-env-auditor.js
// Cloud BaaS, Serverless Backend & Public Env Exposure Auditor (CWE-200 / CWE-798 / CWE-285).
// Passively detects Supabase, Firebase, Convex, Appwrite, PocketBase, Clerk, Auth0, and Stripe
// backends from CSP connect-src directives, client JS bundles, hydration state, and live traffic.
// Strictly defensive: masks secrets cleanly and flags admin key exposure or missing backend lock risks.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

const BAAS_URL_PATTERNS = [
  { provider: 'Supabase', regex: /https?:\/\/([a-z0-9-]+)\.supabase\.co/gi, lockCheck: 'Enable Row Level Security (RLS) on every PostgreSQL table & restrict Storage bucket policies' },
  { provider: 'Firebase RealtimeDB / Firestore', regex: /https?:\/\/([a-z0-9-]+)\.(?:firebaseio\.com|firebaseapp\.com)/gi, lockCheck: 'Enforce authenticated Firebase Security Rules instead of wildcard read/write' },
  { provider: 'Convex', regex: /https?:\/\/([a-z0-9-]+)\.convex\.cloud/gi, lockCheck: 'Require ctx.auth.getUserIdentity() inside all private Convex queries/mutations' },
  { provider: 'Appwrite', regex: /https?:\/\/(?:cloud\.)?appwrite\.io\/v1/gi, lockCheck: 'Enforce strict document/collection permissions on Appwrite resources' },
  { provider: 'Auth0', regex: /https?:\/\/([a-z0-9.-]+\.(?:auth0\.com|us\.auth0\.com|eu\.auth0\.com))/gi, lockCheck: 'Verify Allowed Callback URLs, PKCE S256, and tenant token claims' },
  { provider: 'Clerk', regex: /https?:\/\/(?:clerk\.[a-z0-9.-]+|[a-z0-9-]+\.clerk\.accounts\.dev)/gi, lockCheck: 'Verify server-side session verification on protected App Router / API routes' }
];

const PRIVILEGED_BAAS_KEY_PATTERNS = [
  { provider: 'Supabase service_role Key', regex: /\b(?:SUPABASE_SERVICE_ROLE_KEY|service_role)\s*[:=]\s*['"`](eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})['"`]/gi },
  { provider: 'Firebase Admin Private Key', regex: /"type"\s*:\s*"service_account"[^}]{0,250}"private_key_id"\s*:\s*"([a-f0-9]{16,})"/gi },
  { provider: 'Client NEXT_PUBLIC / VITE Secret Exposure', regex: /\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|ADMIN_KEY|DB_PASS)[A-Z0-9_]*\s*[:=]\s*['"`]([^'"`\s]{8,})['"`]/gi }
];

function maskValue(raw = '') {
  const s = String(raw);
  if (s.length <= 8) return '[REDACTED]';
  return `${s.slice(0, 4)}...${s.slice(-4)}`;
}

export class BaaSEnvAuditor {
  /**
   * Passively audit BaaS integrations and client env exposures across headers, bundles, and traffic.
   * @param {object} sessionSnapshot
   * @param {object} [headerReport={}]
   * @returns {object} { backends, privilegedLeaks, findings, stats }
   */
  static audit(sessionSnapshot = {}, headerReport = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];

    const corpus = [];
    if (headerReport && headerReport.csp && headerReport.csp.raw) {
      corpus.push({ source: 'CSP connect-src Header', text: String(headerReport.csp.raw) });
    }
    const secHeaders = (sessionSnapshot.security && sessionSnapshot.security.headers) || {};
    if (secHeaders['content-security-policy']) {
      corpus.push({ source: 'Main CSP Header', text: String(secHeaders['content-security-policy']) });
    }
    for (const r of requests) {
      if (r && r.url) corpus.push({ source: 'Network Request', text: r.url });
      if (r && r.responseHeaders && r.responseHeaders['content-security-policy']) {
        corpus.push({ source: `CSP Header (${r.url.split('?')[0]})`, text: String(r.responseHeaders['content-security-policy']) });
      }
    }
    if (Array.isArray(runtime.inlineScripts)) {
      runtime.inlineScripts.forEach((c, idx) => {
        if (typeof c === 'string') corpus.push({ source: `inline-${idx + 1}`, text: c });
      });
    }
    if (Array.isArray(runtime.fetchedScripts)) {
      runtime.fetchedScripts.forEach(s => {
        if (s && typeof s.code === 'string') corpus.push({ source: s.source || 'bundle.js', text: s.code });
      });
    }

    const backendMap = new Map();
    const privilegedLeaks = [];
    const seenLeaks = new Set();

    for (const entry of corpus) {
      for (const pat of BAAS_URL_PATTERNS) {
        pat.regex.lastIndex = 0;
        let m;
        while ((m = pat.regex.exec(entry.text)) !== null) {
          const endpoint = m[0];
          if (!backendMap.has(endpoint)) {
            backendMap.set(endpoint, {
              provider: pat.provider,
              endpoint,
              projectRef: m[1] || endpoint,
              discoveredIn: entry.source,
              lockCheck: pat.lockCheck
            });
          }
        }
      }

      // Skip privileged secret regex scan inside pure header URLs unless bundle/inline script
      if (entry.source.includes('inline-') || entry.source.includes('.js') || entry.source === 'bundle.js') {
        for (const secPat of PRIVILEGED_BAAS_KEY_PATTERNS) {
          secPat.regex.lastIndex = 0;
          let m;
          while ((m = secPat.regex.exec(entry.text)) !== null) {
            const masked = maskValue(m[1] || m[0]);
            const sig = `${secPat.provider}:${entry.source}:${masked}`;
            if (!seenLeaks.has(sig)) {
              seenLeaks.add(sig);
              privilegedLeaks.push({
                provider: secPat.provider,
                source: entry.source,
                maskedValue: masked
              });
            }
          }
        }
      }
    }

    const backends = Array.from(backendMap.values());

    if (privilegedLeaks.length > 0) {
      const sample = privilegedLeaks[0];
      findings.push(FindingModel.normalize({
        id: 'BAAS_PRIVILEGED_SECRET_IN_BUNDLE',
        title: `Privileged BaaS / Env Secret Exposed in Client Code (${sample.provider})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.CRITICAL,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: sample.source.startsWith('http') ? sample.source : targetUrl,
        parameter: sample.provider,
        evidence: `Client script "${sample.source}" contains ${sample.provider} (${sample.maskedValue}).`,
        explanation: 'Embedding privileged service_role keys or private server environment variables in browser bundles bypasses database access controls (RLS / Security Rules) completely (CWE-798).',
        remediation: 'Rotate the leaked secret immediately, remove NEXT_PUBLIC_/VITE_ prefixes from server secrets, and move database admin logic strictly to server API routes.',
        limitations: 'Passive script inspection; secret values are automatically masked.',
        cwe: 'CWE-798',
        cvss: 9.1
      }));
    }

    if (backends.length > 0) {
      const first = backends[0];
      findings.push(FindingModel.normalize({
        id: 'BAAS_BACKEND_ENDPOINT_EXPOSED',
        title: `Cloud BaaS / Auth Endpoint Observed (${backends.map(b => b.provider).join(', ')})`,
        category: FINDING_CATEGORIES.ENDPOINT,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: first.endpoint,
        parameter: first.provider,
        evidence: `${first.provider} URL "${first.endpoint}" observed in ${first.discoveredIn}.`,
        explanation: `Exposing BaaS URLs (like Supabase/Firebase) to browsers is normal by architecture, but reveals the exact direct backend database host. Any table, storage bucket, or RPC without strict RLS/Security Rules can be accessed directly outside your UI (CWE-285).`,
        remediation: `${first.lockCheck}; audit every table and storage bucket for missing RLS rules.`,
        limitations: 'Passive discovery of backend integration URL; does not query or verify backend RLS policies.',
        cwe: 'CWE-285',
        cvss: 4.3
      }));
    }

    return {
      backends,
      privilegedLeaks,
      findings,
      stats: {
        backendsCount: backends.length,
        privilegedLeaksCount: privilegedLeaks.length
      }
    };
  }
}
