// src/security/sensitive-schema-profiler.js
// OWASP API3:2023 Excessive Data Exposure & Verbose Backend Stack Trace Profiler.
// Inspects captured live fetch/XHR JSON responses for over-fetched sensitive credentials/PII,
// verbose server exception traces (CWE-209), and GraphQL schema hints.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

const EXCESSIVE_KEYS_REGEX = /^(password|passwd|password_?hash|pwd_?hash|salt|totp_?secret|two_?factor_?secret|mfa_?secret|otp_?secret|backup_?codes|private_?key|api_?secret|secret_?key|client_?secret|aws_?secret|db_?url|license_?key|access_?token|refresh_?token|id_?token|session_?token|ssn|social_?security|tax_?id|credit_?card|card_?number|iban|routing_?number|bank_?account)$/i;

const STACK_TRACE_PATTERNS = [
  { engine: 'Python / Django / Flask', regex: /Traceback \(most recent call last\):|Werkzeug Debugger/i },
  { engine: 'Node.js / Express', regex: /at\s+(?:Object\.|Module\.|Function\.)?[^\s]+\s+\([^)]*\.[cm]?js:\d+:\d+\)/i },
  { engine: 'PHP / Laravel', regex: /Fatal error:\s+Uncaught\s+(?:Exception|Error|PDOException)|Laravel\\Ignition|Whoops! There was an error\./i },
  { engine: '.NET / ASP.NET', regex: /System\.(?:NullReferenceException|InvalidOperationException|Data\.SqlClient)/i },
  { engine: 'Java / Spring', regex: /(?:java\.lang\.\w+Exception|org\.springframework\.[a-zA-Z0-9_.]+Exception)/i },
  { engine: 'Ruby / Rails', regex: /(?:ActionController::\w+Error|ActiveRecord::\w+Error|\.rb:\d+:in `)/i },
  { engine: 'Go Runtime', regex: /(?:panic:\s+runtime error:|goroutine\s+\d+\s+\[running\]:)/i },
  { engine: 'ORM (Prisma / Sequelize / Mongoose)', regex: /(?:PrismaClient(?:Known|Unknown|Validation)RequestError|SequelizeDatabaseError|MongoServerError:)/i },
  { engine: 'GraphQL Resolver Stack', regex: /"extensions"\s*:\s*\{[\s\S]{0,180}"stacktrace"\s*:/i }
];

export class SensitiveSchemaProfiler {
  /**
   * Profile live API responses for API3 excessive data exposure and verbose stack traces.
   * @param {object} sessionSnapshot
   * @returns {object} { excessiveExposures, stackTraces, graphqlHints, findings, stats }
   */
  static profile(sessionSnapshot = {}) {
    const findings = [];
    const excessiveExposures = [];
    const stackTraces = [];
    const graphqlHints = [];

    const apis = Array.isArray(sessionSnapshot.runtime?.apis) ? sessionSnapshot.runtime.apis : [];
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];

    const responseCorpus = [
      ...apis.filter(a => a && a.response).map(a => ({ url: a.url || '', body: String(a.response) })),
      ...requests.filter(r => r && r.responseBody).map(r => ({ url: r.url || '', body: String(r.responseBody) }))
    ];

    const seenStacks = new Set();
    const seenExposureUrls = new Set();

    for (const item of responseCorpus) {
      const { url, body } = item;
      if (!body) continue;

      // 1. Verbose Backend Stack Traces (CWE-209)
      for (const sp of STACK_TRACE_PATTERNS) {
        if (sp.regex.test(body) && !seenStacks.has(`${url}:${sp.engine}`)) {
          seenStacks.add(`${url}:${sp.engine}`);
          stackTraces.push({ url, engine: sp.engine, sample: body.slice(0, 140).replace(/\s+/g, ' ') });
        }
      }

      // 2. GraphQL Introspection / Field Hint Disclosure
      if (/(__schema|__type|Did you mean\s+["'])/i.test(body)) {
        graphqlHints.push({ url, indicator: body.includes('__schema') ? '__schema Introspection Exposed' : 'GraphQL Field Suggestion Hint' });
      }

      // 3. OWASP API3:2023 Excessive JSON Field Exposure
      if (body.trim().startsWith('{') || body.trim().startsWith('[')) {
        try {
          const parsed = JSON.parse(body);
          const leakedKeys = [];
          this._findExcessiveKeys(parsed, '', 0, leakedKeys);
          if (leakedKeys.length > 0 && !seenExposureUrls.has(url)) {
            seenExposureUrls.add(url);
            excessiveExposures.push({
              url,
              keys: leakedKeys.slice(0, 10)
            });
          }
        } catch {}
      }
    }

    if (excessiveExposures.length > 0) {
      const first = excessiveExposures[0];
      findings.push(FindingModel.normalize({
        id: 'API3_EXCESSIVE_DATA_EXPOSURE',
        title: `OWASP API3: Excessive Sensitive Fields Returned in API Response (${first.keys.map(k => k.key).join(', ')})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.CRITICAL,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: first.url,
        parameter: first.keys[0].key,
        evidence: `API "${first.url}" returned sensitive keys in live response JSON: ${first.keys.map(k => `${k.path} (${k.masked})`).join(', ')}.`,
        explanation: 'The backend serializes internal credentials, password hashes, MFA secrets, or sensitive PII directly in JSON responses even if the UI does not display them (OWASP API3:2023 / CWE-213).',
        remediation: 'Apply strict response DTO projections/serializers on the backend so sensitive columns (password_hash, salt, MFA secrets, SSN) are never returned in API JSON.',
        limitations: 'Observed in live browser API response telemetry; sensitive values are automatically masked.',
        cwe: 'CWE-213',
        cvss: 8.2
      }));
    }

    if (stackTraces.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'API_VERBOSE_STACK_TRACE_LEAK',
        title: `Verbose Backend Stack Trace Exposed in API Response (${stackTraces[0].engine})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: stackTraces[0].url,
        parameter: stackTraces[0].engine,
        evidence: `Observed ${stackTraces[0].engine} stack trace at "${stackTraces[0].url}": ${stackTraces[0].sample}`,
        explanation: 'Detailed exception traces expose internal server file paths, framework versions, and database logic to attackers (CWE-209).',
        remediation: 'Disable debug mode in production and return sanitized error codes/IDs while logging detailed traces internally.',
        limitations: 'Observed in live HTTP response body.',
        cwe: 'CWE-209',
        cvss: 5.3
      }));
    }

    return {
      excessiveExposures,
      stackTraces,
      graphqlHints,
      findings,
      stats: {
        responsesInspected: responseCorpus.length,
        excessiveExposureCount: excessiveExposures.length,
        stackTraceCount: stackTraces.length,
        graphqlHintsCount: graphqlHints.length
      }
    };
  }

  static _findExcessiveKeys(node, path, depth, out) {
    if (depth > 5 || out.length >= 15 || !node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (let i = 0; i < Math.min(node.length, 5); i++) {
        this._findExcessiveKeys(node[i], `${path}[${i}]`, depth + 1, out);
      }
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      if (out.length >= 15) break;
      const p = path ? `${path}.${k}` : k;
      if (EXCESSIVE_KEYS_REGEX.test(k) && v !== null && v !== undefined && v !== '') {
        const s = String(v);
        const masked = s.length > 6 ? `${s.slice(0, 2)}***${s.slice(-2)}` : '***';
        out.push({ key: k, path: p, masked });
      }
      if (typeof v === 'object' && v !== null) {
        this._findExcessiveKeys(v, p, depth + 1, out);
      }
    }
  }
}
