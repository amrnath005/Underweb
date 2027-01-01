// src/security/content-exposure-auditor.js
// Passive Public Content, Debug Flag & JSON-LD PII Exposure Auditor (Category 50).
// Checks:
// 1. Bulk plaintext email harvesting exposure (>= 5 unique non-example emails in HTML/JSON; masked in evidence)
// 2. Debug/impersonation/mock query flags observed in live URLs (debug=true, admin=true, impersonate=...)
// 3. HTML comments referencing internal hosts, staging URLs, or credentials hints (redacted)
// 4. Inline application/ld+json blocks carrying email/telephone contact fields

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

const EMAIL_RE = /\b([a-zA-Z0-9._%+-]{1,40})@([a-zA-Z0-9.-]{2,60}\.[a-zA-Z]{2,12})\b/g;
const IGNORED_EMAIL_DOMAINS = /^(?:example\.(?:com|org|net)|test\.com|domain\.com|yourdomain\.com|sentry\.io|w3\.org)$/i;
const DEBUG_QUERY_RE = /[?&](debug|test|mock|bypass|impersonate|admin_override|dev_mode|preview_secret)=([^&#]+)/i;
const COMMENT_HINT_RE = /<!--([\s\S]{0,600}?)-->/g;
const INTERNAL_HINT_RE = /\b(localhost:\d+|127\.0\.0\.1|staging\.|internal\.|password\s*[:=]|api[_-]?key\s*[:=]|secret\s*[:=]|TODO[:\s]+.*(?:auth|security|bypass))/i;
const JSON_LD_RE = /<script[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;

function maskEmail(local, domain) {
  const head = local.slice(0, 2);
  return `${head}***@${domain}`;
}

export class ContentExposureAuditor {
  /**
   * Audit already-captured HTML/JSON content and URLs for passive exposure signals.
   * @param {object} [sessionSnapshot={}]
   * @returns {object} { emailCount, maskedEmails, debugParams, commentHints, jsonLdPii, findings, stats }
   */
  static analyze(sessionSnapshot = {}) {
    const mainUrl = String(sessionSnapshot?.url || '');
    const requests = Array.isArray(sessionSnapshot?.requests) ? sessionSnapshot.requests : [];
    const findings = [];

    const emailSet = new Set();
    const maskedEmails = [];
    const debugParams = [];
    const commentHints = [];
    const jsonLdPii = [];

    const inspectUrl = (url) => {
      const m = String(url || '').match(DEBUG_QUERY_RE);
      if (m) {
        debugParams.push({ url: String(url).split('?')[0], param: m[1] });
      }
    };

    if (mainUrl) inspectUrl(mainUrl);
    for (const r of requests) {
      if (!r || !r.url) continue;
      inspectUrl(r.url);
      const ct = String(r.responseHeaders?.['content-type'] || '').toLowerCase();
      const body = typeof r.responseBody === 'string' ? r.responseBody : '';
      if (!body || body.length > 1024 * 1024) continue;

      if (ct.includes('html') || ct.includes('json') || r.type === 'main_frame') {
        for (const m of body.matchAll(EMAIL_RE)) {
          const dom = m[2].toLowerCase();
          if (IGNORED_EMAIL_DOMAINS.test(dom) || /\.(?:png|jpg|jpeg|svg|webp|gif|css|js)$/i.test(dom)) continue;
          const key = `${m[1].toLowerCase()}@${dom}`;
          if (!emailSet.has(key)) {
            emailSet.add(key);
            if (maskedEmails.length < 6) maskedEmails.push(maskEmail(m[1], dom));
          }
        }
      }

      if (ct.includes('html') || r.type === 'main_frame') {
        for (const cm of body.matchAll(COMMENT_HINT_RE)) {
          const txt = cm[1].trim();
          const hit = txt.match(INTERNAL_HINT_RE);
          if (hit && commentHints.length < 5) {
            commentHints.push({ url: r.url, keyword: hit[1].replace(/[:=].*$/, '') });
          }
        }
        for (const jm of body.matchAll(JSON_LD_RE)) {
          try {
            const ld = JSON.parse(jm[1]);
            const rawStr = JSON.stringify(ld);
            const hasEmail = /"email"\s*:\s*"[^"]+@[^"]+"/i.test(rawStr);
            const hasPhone = /"telephone"\s*:\s*"[^"]+"/i.test(rawStr);
            if ((hasEmail || hasPhone) && jsonLdPii.length < 5) {
              jsonLdPii.push({ url: r.url, fields: [hasEmail ? 'email' : null, hasPhone ? 'telephone' : null].filter(Boolean) });
            }
          } catch {
            // ignore malformed JSON-LD
          }
        }
      }
    }

    if (debugParams.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'EXPOSURE_DEBUG_QUERY_PARAMS',
        title: `Debug / Override Query Flag Observed (${debugParams.map(d => d.param).slice(0, 3).join(', ')})`,
        category: FINDING_CATEGORIES.PARAMETER,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: debugParams[0].url,
        parameter: debugParams[0].param,
        evidence: debugParams.slice(0, 4).map(d => `${d.param}=<redacted> on ${d.url}`).join(' | '),
        explanation: 'Query flags such as `debug`, `mock`, `test`, `bypass`, or `impersonate` in production URLs can indicate leftover development switches.',
        remediation: 'Remove debug/mock/bypass parameters from production builds and enforce feature flags strictly server-side with authorization checks.',
        limitations: 'Verify whether the parameter changes server behavior or is purely benign UI state.',
        cwe: 'CWE-489',
        cvss: 3.1,
        findingType: 'POTENTIAL',
        isControlMissing: false
      }));
    }

    if (commentHints.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'EXPOSURE_HTML_COMMENT_INTERNAL_HINT',
        title: `HTML Comment Contains Internal / Security Hint (${commentHints[0].keyword})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: commentHints[0].url,
        parameter: 'HTML comment',
        evidence: commentHints.slice(0, 4).map(c => `Hint keyword "${c.keyword}" on ${c.url}`).join(' | '),
        explanation: 'Production HTML comments mentioning staging hosts, localhost ports, credential labels, or unfinished security TODOs help scanners map internal surfaces.',
        remediation: 'Strip development HTML comments during build/minification and avoid placing internal hostnames or security notes in templates.',
        limitations: 'Only matched keywords are surfaced; comment content is redacted.',
        cwe: 'CWE-615',
        cvss: 2.6,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    if (emailSet.size >= 5) {
      findings.push(FindingModel.normalize({
        id: 'EXPOSURE_BULK_EMAIL_ADDRESSES',
        title: `Bulk Plaintext Email Addresses Exposed in Response (${emailSet.size} unique, masked)`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.INFO,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: mainUrl,
        parameter: 'email addresses',
        evidence: maskedEmails.slice(0, 4).join(', '),
        explanation: 'Exposing five or more unique plaintext email addresses in public HTML/JSON responses increases automated scraping, spam, and targeted phishing risk.',
        remediation: 'Replace public raw email lists with authenticated contact forms, role-based aliases, or server-side messaging endpoints.',
        limitations: 'Public directories may intentionally list contact addresses; all addresses are masked in Underweb evidence.',
        cwe: 'CWE-200',
        cvss: 0.0,
        findingType: 'INFORMATIONAL',
        isControlMissing: false
      }));
    }

    if (jsonLdPii.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'EXPOSURE_JSON_LD_CONTACT_FIELDS',
        title: `Structured JSON-LD Exposes Direct Contact Fields (${jsonLdPii[0].fields.join(', ')})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.INFO,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: jsonLdPii[0].url,
        parameter: 'application/ld+json',
        evidence: jsonLdPii.slice(0, 3).map(j => `${j.url}: [${j.fields.join(', ')}]`).join(' | '),
        explanation: 'Embedded `application/ld+json` metadata makes contact emails and phone numbers trivially harvestable by crawlers.',
        remediation: 'Confirm only intentional public business contact aliases (e.g., `support@`, not personal employee addresses) appear in JSON-LD.',
        limitations: 'Informational privacy/scraping hygiene signal.',
        cwe: 'CWE-200',
        cvss: 0.0,
        findingType: 'INFORMATIONAL',
        isControlMissing: false
      }));
    }

    return {
      emailCount: emailSet.size,
      maskedEmails,
      debugParams,
      commentHints,
      jsonLdPii,
      findings,
      stats: {
        emailCount: emailSet.size,
        debugParamsCount: debugParams.length,
        commentHintsCount: commentHints.length,
        jsonLdPiiCount: jsonLdPii.length
      }
    };
  }
}
