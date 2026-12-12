// src/security/page-metadata-auditor.js
// Masked Page Metadata, HTML Comment & User-Enumeration Hygiene Auditor (CWE-200 / CWE-615).
// Strictly defensive: NEVER probes endpoints, NEVER scrapes databases, NEVER exports raw PII.
// Distinguishes intentional public SEO author markup from unintended internal user/admin metadata.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

const EMAIL_REGEX = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const PHONE_REGEX = /(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}/g;
const SENSITIVE_COMMENT_HINT = /\b(?:todo|fixme|hack|internal|staging|admin|debug|password|secret|token|localhost|dev\.|@|ticket|jira|author_?id|user_?id)\b/i;
const ADMIN_USER_ENDPOINT_REGEX = /\/(?:wp-json\/wp\/v2\/users|api\/(?:v\d+\/)?(?:users|authors|admins|members|staff))\b/i;
const ADMIN_PRIVATE_KEY_REGEX = /^(?:email|user_?email|phone|role|roles|is_?admin|is_?super_?admin|capabilities|permissions|author_?id|user_?id|internal_?id|last_?login_?ip)$/i;

/** Mask an email address cleanly without storing raw PII. */
function maskEmail(email) {
  const parts = String(email).split('@');
  if (parts.length !== 2) return '[EMAIL_REDACTED]';
  const local = parts[0];
  const domainParts = parts[1].split('.');
  const maskedLocal = local.length <= 2 ? '**' : `${local[0]}***${local[local.length - 1]}`;
  const maskedDomain = domainParts.length >= 2
    ? `${domainParts[0][0] || '*'}***.${domainParts.slice(1).join('.')}`
    : '[DOMAIN]';
  return `${maskedLocal}@${maskedDomain}`;
}

/** Redact emails, phones, and raw secret-like tokens inside text snippets. */
function sanitizeSnippet(text = '') {
  return String(text)
    .replace(EMAIL_REGEX, (m) => maskEmail(m))
    .replace(PHONE_REGEX, '[PHONE_REDACTED]')
    .replace(/(bearer\s+[A-Za-z0-9._-]+|sk_[a-zA-Z0-9_-]{8,}|ghp_[A-Za-z0-9]{8,})/gi, '[TOKEN_REDACTED]')
    .slice(0, 140)
    .replace(/\s+/g, ' ')
    .trim();
}

/** Partially mask a primitive scalar value before attaching to metadata exposure reports. */
function maskScalarValue(val) {
  const s = String(val ?? '');
  if (!s) return '***';
  if (EMAIL_REGEX.test(s)) {
    EMAIL_REGEX.lastIndex = 0;
    return maskEmail(s);
  }
  if (/^\d+$/.test(s)) return s.length > 2 ? `#***${s.slice(-1)}` : '#***';
  if (s.length <= 3) return '***';
  return `${s.slice(0, 2)}***(${s.length})`;
}

export class PageMetadataAuditor {
  /**
   * Audit page SEO markup, HTML developer comments, and observed CMS/API user metadata passively.
   * All sensitive emails, phone numbers, and internal IDs are masked before output.
   * @param {object} sessionSnapshot
   * @returns {object} { publicAttribution, commentLeaks, adminMetadataLeaks, findings, stats }
   */
  static audit(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const domMetrics = runtime.domMetrics || {};
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const apis = Array.isArray(runtime.apis) ? runtime.apis : [];

    // 1. Intentional Public SEO Attribution (non-finding informational record)
    const seo = domMetrics.seoMetadata || {};
    const publicAttribution = [];
    if (seo.authorMeta) publicAttribution.push({ source: 'meta[name=author]', name: String(seo.authorMeta).slice(0, 80) });
    if (seo.ogAuthor) publicAttribution.push({ source: 'meta[property=article:author]', name: String(seo.ogAuthor).slice(0, 80) });
    if (Array.isArray(seo.jsonLdAuthors)) {
      seo.jsonLdAuthors.slice(0, 10).forEach(a => {
        if (a) publicAttribution.push({ source: 'Schema.org JSON-LD', name: String(a).slice(0, 80) });
      });
    }

    // 2. HTML Comment Developer / Internal Leakage (CWE-615)
    const commentLeaks = [];
    const comments = Array.isArray(domMetrics.htmlComments) ? domMetrics.htmlComments : [];
    for (const rawComment of comments) {
      if (typeof rawComment !== 'string') continue;
      if (SENSITIVE_COMMENT_HINT.test(rawComment) || EMAIL_REGEX.test(rawComment)) {
        EMAIL_REGEX.lastIndex = 0;
        commentLeaks.push({
          preview: sanitizeSnippet(rawComment),
          hasEmail: EMAIL_REGEX.test(rawComment)
        });
        EMAIL_REGEX.lastIndex = 0;
      }
    }

    // 3. Observed CMS User-Enumeration / Admin Metadata Leakage (CWE-200)
    const adminMetadataLeaks = [];
    const seenSources = new Set();

    const responseCorpus = [
      ...apis.filter(a => a && a.response).map(a => ({ source: a.url || 'runtime.api', body: String(a.response) })),
      ...requests.filter(r => r && r.responseBody).map(r => ({ source: r.url || 'network', body: String(r.responseBody) }))
    ];

    // Check hydration states and API JSON responses for exposed author/admin records
    if (runtime.hydrationStates && typeof runtime.hydrationStates === 'object') {
      const foundKeys = [];
      this._scanObjectForAdminLeak(runtime.hydrationStates, 'hydration', 0, foundKeys);
      if (foundKeys.length > 0) {
        adminMetadataLeaks.push({
          source: 'SSR Hydration State',
          fields: foundKeys.slice(0, 10)
        });
      }
    }

    for (const item of responseCorpus) {
      const trimmed = item.body.trim();
      if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) continue;
      try {
        const parsed = JSON.parse(trimmed);
        const foundKeys = [];
        this._scanObjectForAdminLeak(parsed, '', 0, foundKeys);
        const isUserEnumRoute = ADMIN_USER_ENDPOINT_REGEX.test(item.source);
        if ((foundKeys.length > 0 || isUserEnumRoute) && !seenSources.has(item.source)) {
          seenSources.add(item.source);
          adminMetadataLeaks.push({
            source: item.source,
            isUserEnumEndpoint: isUserEnumRoute,
            fields: foundKeys.slice(0, 10)
          });
        }
      } catch {}
    }

    if (commentLeaks.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'HTML_COMMENT_INTERNAL_LEAK',
        title: `HTML Comments Expose Internal Notes or Redacted Contact Details (${commentLeaks.length})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: commentLeaks.some(c => c.hasEmail) ? SEVERITY_LEVELS.MEDIUM : SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: 'HTML <!-- comment -->',
        evidence: `Observed ${commentLeaks.length} sensitive HTML comment(s). Sample: "${commentLeaks[0].preview}"`,
        explanation: 'Production HTML comments frequently retain internal developer notes, staging URLs, ticket IDs, or email addresses that widen organizational reconnaissance (CWE-615).',
        remediation: 'Enable HTML minifier comment stripping in your build pipeline (e.g., removeComments: true) and strip internal debug comments before publishing templates.',
        limitations: 'Passive inspection of rendered DOM comment nodes; sensitive strings are automatically redacted.',
        cwe: 'CWE-615',
        cvss: 3.7
      }));
    }

    if (adminMetadataLeaks.length > 0) {
      const first = adminMetadataLeaks[0];
      const fieldList = first.fields.map(f => `${f.key} (${f.masked})`).join(', ') || 'User/Author Account Enumeration';
      findings.push(FindingModel.normalize({
        id: 'PAGE_ADMIN_USER_METADATA_EXPOSED',
        title: `Page / CMS Response Exposes Internal User or Admin Metadata (${adminMetadataLeaks.length})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: first.fields.some(f => /email|phone|is_?admin|role|last_?login_?ip/i.test(f.key)) ? SEVERITY_LEVELS.HIGH : SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: first.source.startsWith('http') ? first.source : targetUrl,
        parameter: first.fields[0]?.key || 'users_endpoint',
        evidence: `Source "${first.source}" serialized user/admin metadata fields (masked): ${fieldList}.`,
        explanation: 'Article pages and CMS APIs often over-serialize author emails, roles, privilege booleans, or user enumeration endpoints alongside public content (CWE-200).',
        remediation: 'Return only public display names/avatars in article serializers, disable unauthenticated CMS user endpoints (e.g., /wp-json/wp/v2/users), and move admin attributes server-side.',
        limitations: 'Passive observation only; Underweb never queries unvisited endpoints and automatically masks all detected emails, IDs, and tokens.',
        cwe: 'CWE-200',
        cvss: 5.3
      }));
    }

    return {
      publicAttribution,
      commentLeaks,
      adminMetadataLeaks,
      findings,
      stats: {
        publicAuthorsCount: publicAttribution.length,
        commentLeaksCount: commentLeaks.length,
        adminExposureCount: adminMetadataLeaks.length
      }
    };
  }

  static _scanObjectForAdminLeak(obj, prefix, depth, out) {
    if (!obj || typeof obj !== 'object' || depth > 5 || out.length >= 12) return;
    if (Array.isArray(obj)) {
      for (let i = 0; i < Math.min(obj.length, 6); i++) {
        this._scanObjectForAdminLeak(obj[i], `${prefix}[${i}]`, depth + 1, out);
      }
      return;
    }

    const keys = Object.keys(obj);
    const hasAuthorOrUserContext = keys.some(k => /^(author|admin|creator|editor|user|owner|moderator|username|slug)$/i.test(k)) ||
      /author|user|admin|profile|editor/i.test(prefix);

    for (const key of keys) {
      const fullPath = prefix ? `${prefix}.${key}` : key;
      const val = obj[key];
      if (ADMIN_PRIVATE_KEY_REGEX.test(key) && (hasAuthorOrUserContext || /email|is_?admin|last_?login_?ip|capabilities/i.test(key))) {
        if (val !== null && val !== undefined && typeof val !== 'object') {
          out.push({ key, path: fullPath, masked: maskScalarValue(val) });
        } else if (Array.isArray(val) && val.length > 0 && /^(roles|capabilities|permissions)$/i.test(key)) {
          out.push({ key, path: fullPath, masked: `[${val.length} role(s)]` });
        }
      }
      if (val && typeof val === 'object') {
        this._scanObjectForAdminLeak(val, fullPath, depth + 1, out);
      }
    }
  }
}
