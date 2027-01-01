// src/security/well-known-auditor.js
// Passive Discovery & Policy File Auditor (Category 45).
// Inspects already-observed responses for /.well-known/security.txt, /robots.txt,
// and /manifest.json (or .webmanifest) without making any outbound requests.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

const SENSITIVE_ROBOTS_PATH_RE = /^disallow:\s*(\/(?:admin|internal|private|backup|backups|staging|dev|debug|graphql|wp-admin|config|secret|\.env|\.git)[^\s#]*)/i;

export class WellKnownAuditor {
  /**
   * Passively audit captured well-known, robots.txt, and PWA manifest payloads.
   * @param {object} [sessionSnapshot={}]
   * @returns {object} { securityTxt, robotsSensitivePaths, manifestIssues, findings, stats }
   */
  static analyze(sessionSnapshot = {}) {
    const mainUrl = String(sessionSnapshot?.url || '');
    const requests = Array.isArray(sessionSnapshot?.requests) ? sessionSnapshot.requests : [];
    const findings = [];

    let securityTxt = { observed: false, hasContact: false, expired: false, expiresAt: null };
    const robotsSensitivePaths = [];
    const manifestIssues = [];

    for (const r of requests) {
      if (!r || !r.url) continue;
      const urlLower = String(r.url).toLowerCase().split('?')[0];
      const body = typeof r.responseBody === 'string' ? r.responseBody : (typeof r.body === 'string' ? r.body : '');
      const status = Number(r.status || 200);
      if (status >= 400 || !body) continue;

      // 1. /.well-known/security.txt (RFC 9116)
      if (urlLower.endsWith('/.well-known/security.txt') || urlLower.endsWith('/security.txt')) {
        securityTxt.observed = true;
        securityTxt.hasContact = /^contact\s*:/im.test(body);
        const expMatch = body.match(/^expires\s*:\s*(.+)$/im);
        if (expMatch) {
          const parsed = Date.parse(expMatch[1].trim());
          if (!Number.isNaN(parsed)) {
            securityTxt.expiresAt = new Date(parsed).toISOString();
            securityTxt.expired = parsed < Date.now();
          }
        }
        if (!securityTxt.hasContact) {
          findings.push(FindingModel.normalize({
            id: 'WELLKNOWN_SECURITY_TXT_MISSING_CONTACT',
            title: 'security.txt Missing Required Contact Field (RFC 9116)',
            category: FINDING_CATEGORIES.HEADERS,
            severity: SEVERITY_LEVELS.LOW,
            confidence: CONFIDENCE_LEVELS.HIGH,
            verificationStatus: VERIFICATION_STATUS.OBSERVED,
            affectedUrl: r.url,
            parameter: 'security.txt',
            evidence: body.slice(0, 140),
            explanation: 'Observed security.txt file lacks a `Contact:` directive, slowing coordinated vulnerability reporting.',
            remediation: 'Add `Contact: mailto:security@yourdomain.com` and an upcoming `Expires:` ISO-8601 timestamp.',
            limitations: 'Checked passively only when security.txt was requested during capture.',
            cwe: 'CWE-200',
            cvss: 0.0,
            findingType: 'INFORMATIONAL',
            isControlMissing: true
          }));
        }
        if (securityTxt.expired) {
          findings.push(FindingModel.normalize({
            id: 'WELLKNOWN_SECURITY_TXT_EXPIRED',
            title: `security.txt Expired (${securityTxt.expiresAt})`,
            category: FINDING_CATEGORIES.HEADERS,
            severity: SEVERITY_LEVELS.INFO,
            confidence: CONFIDENCE_LEVELS.HIGH,
            verificationStatus: VERIFICATION_STATUS.OBSERVED,
            affectedUrl: r.url,
            parameter: 'Expires',
            evidence: `Expires: ${securityTxt.expiresAt}`,
            explanation: 'RFC 9116 advises renewing `security.txt` before expiry so researchers know disclosure contacts are actively monitored.',
            remediation: 'Update the `Expires:` timestamp to a future date (typically <= 1 year ahead).',
            limitations: 'Evaluated against local system clock.',
            cwe: 'CWE-200',
            cvss: 0.0,
            findingType: 'INFORMATIONAL',
            isControlMissing: true
          }));
        }
      }

      // 2. /robots.txt sensitive Disallow hints
      if (urlLower.endsWith('/robots.txt')) {
        const lines = body.split(/\r?\n/);
        for (const line of lines) {
          const m = line.trim().match(SENSITIVE_ROBOTS_PATH_RE);
          if (m && !robotsSensitivePaths.includes(m[1])) {
            robotsSensitivePaths.push(m[1]);
          }
        }
        if (robotsSensitivePaths.length > 0) {
          findings.push(FindingModel.normalize({
            id: 'WELLKNOWN_ROBOTS_SENSITIVE_DISALLOW',
            title: `robots.txt Advertises Sensitive Disallowed Path(s) (${robotsSensitivePaths.length})`,
            category: FINDING_CATEGORIES.ENDPOINT,
            severity: SEVERITY_LEVELS.LOW,
            confidence: CONFIDENCE_LEVELS.HIGH,
            verificationStatus: VERIFICATION_STATUS.OBSERVED,
            affectedUrl: r.url,
            parameter: 'robots.txt',
            evidence: robotsSensitivePaths.slice(0, 5).join(', '),
            explanation: '`robots.txt` is public; listing admin, backup, staging, or config paths tells automated scanners where to look without protecting access.',
            remediation: 'Protect sensitive endpoints with real server-side authentication and `X-Robots-Tag: noindex, nofollow` rather than advertising them in `robots.txt`.',
            limitations: 'Listing a path in robots.txt does not confirm it is accessible without auth.',
            cwe: 'CWE-200',
            cvss: 2.6,
            findingType: 'CONFIRMED',
            isControlMissing: false
          }));
        }
      }

      // 3. PWA manifest.json / .webmanifest scope & scheme check
      if (urlLower.endsWith('/manifest.json') || urlLower.endsWith('.webmanifest')) {
        try {
          const manifest = JSON.parse(body);
          const startUrl = String(manifest?.start_url || '');
          const scope = String(manifest?.scope || '');
          const isHttpStart = startUrl.toLowerCase().startsWith('http://');
          const isHttpScope = scope.toLowerCase().startsWith('http://');
          const isCrossOriginScope = /^https?:\/\//i.test(scope) && mainUrl && !scope.startsWith(new URL(mainUrl).origin);
          if (isHttpStart || isHttpScope || isCrossOriginScope) {
            manifestIssues.push({ url: r.url, startUrl, scope, reason: isHttpStart || isHttpScope ? 'cleartext http' : 'cross-origin scope' });
          }
        } catch {
          // ignore non-JSON responses
        }
      }
    }

    if (manifestIssues.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'WELLKNOWN_MANIFEST_OVERBROAD_SCOPE',
        title: `PWA Web Manifest Uses Insecure or Overbroad Scope (${manifestIssues.length})`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: manifestIssues[0].url,
        parameter: 'manifest.json',
        evidence: manifestIssues.slice(0, 3).map(m => `${m.reason}: start_url=${m.startUrl}, scope=${m.scope}`).join(' | '),
        explanation: 'Using cleartext `http://` or cross-origin scopes in a PWA manifest weakens transport integrity and installation isolation.',
        remediation: 'Use same-origin relative HTTPS paths such as `"start_url": "/"` and `"scope": "/"`.',
        limitations: 'Assessed passively from captured manifest body.',
        cwe: 'CWE-319',
        cvss: 3.1,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    return {
      securityTxt,
      robotsSensitivePaths,
      manifestIssues,
      findings,
      stats: {
        securityTxtObserved: securityTxt.observed,
        robotsSensitiveCount: robotsSensitivePaths.length,
        manifestIssuesCount: manifestIssues.length
      }
    };
  }
}
