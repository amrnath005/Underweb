// src/security/api-response-hygiene-auditor.js
// Passive REST/JSON API Response, Method & JSONP Hygiene Auditor (Category 49).
// Checks:
// 1. Unbounded collection dumps (>= 200 items in a single JSON array payload, CWE-770)
// 2. Debug/trace/env keys leaked in JSON API error payloads (CWE-209)
// 3. Risky HTTP methods advertised via Allow / Access-Control-Allow-Methods (TRACE/TRACK/DEBUG)
// 4. JSONP callback endpoints (?callback= / ?jsonp=) reflecting wrapped JS (CWE-94 / XSSI)

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { Parsers } from '../utils/parsers.js';

const RISKY_METHOD_RE = /\b(TRACE|TRACK|DEBUG|CONNECT)\b/i;
const JSONP_PARAM_RE = /[?&](?:callback|jsonp|cb)=([A-Za-z0-9_$.]{1,60})/i;
const DEBUG_ERROR_KEYS = ['stack', 'stacktrace', 'traceback', 'sql', 'query', 'env', 'exception', 'debug'];

export class ApiResponseHygieneAuditor {
  /**
   * Passively audit captured JSON/REST API responses, Allow headers, and JSONP endpoints.
   * @param {object} [sessionSnapshot={}]
   * @returns {object} { unboundedCollections, verboseErrorKeys, riskyMethods, jsonpEndpoints, findings, stats }
   */
  static analyze(sessionSnapshot = {}) {
    const requests = Array.isArray(sessionSnapshot?.requests) ? sessionSnapshot.requests : [];
    const findings = [];

    const unboundedCollections = [];
    const verboseErrorKeys = [];
    const riskyMethods = [];
    const jsonpEndpoints = [];

    for (const r of requests) {
      if (!r || !r.url) continue;
      const url = String(r.url);
      const status = Number(r.status || 0);
      const hdrMap = Parsers.normalizeHeaders(r.responseHeaders || {});
      const ct = String(hdrMap.get('content-type') || '').toLowerCase();
      const body = typeof r.responseBody === 'string' ? r.responseBody : (typeof r.response === 'string' ? r.response : '');

      // 1. Risky HTTP methods in Allow / Access-Control-Allow-Methods
      const allow = String(hdrMap.get('allow') || '');
      const acam = String(hdrMap.get('access-control-allow-methods') || '');
      const methodHit = allow.match(RISKY_METHOD_RE) || acam.match(RISKY_METHOD_RE);
      if (methodHit) {
        riskyMethods.push({ url, method: methodHit[1].toUpperCase(), header: allow.match(RISKY_METHOD_RE) ? 'Allow' : 'Access-Control-Allow-Methods' });
      }

      // 2. JSONP callback reflection
      const jsonpMatch = url.match(JSONP_PARAM_RE);
      if (jsonpMatch && body) {
        const cbName = jsonpMatch[1];
        if (body.trimStart().startsWith(`${cbName}(`)) {
          jsonpEndpoints.push({ url: url.split('?')[0], callbackParam: cbName });
        }
      }

      // 3. JSON response analysis (unbounded collections & verbose error objects)
      if (!body || (!ct.includes('json') && !body.trimStart().startsWith('{') && !body.trimStart().startsWith('['))) {
        continue;
      }
      if (body.length > 2 * 1024 * 1024) continue;
      let parsed;
      try {
        parsed = JSON.parse(body);
      } catch {
        continue;
      }

      if (Array.isArray(parsed) && parsed.length >= 200) {
        unboundedCollections.push({ url: url.split('?')[0], count: parsed.length });
      } else if (parsed && typeof parsed === 'object') {
        for (const [k, v] of Object.entries(parsed)) {
          if (Array.isArray(v) && v.length >= 200) {
            unboundedCollections.push({ url: url.split('?')[0], field: k, count: v.length });
            break;
          }
        }
        if (status >= 400 || 'error' in parsed || 'errors' in parsed) {
          const hitKeys = Object.keys(parsed).filter(k => DEBUG_ERROR_KEYS.includes(k.toLowerCase()));
          if (hitKeys.length > 0) {
            verboseErrorKeys.push({ url: url.split('?')[0], status, keys: hitKeys });
          }
        }
      }
    }

    if (riskyMethods.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'APIHYGIENE_RISKY_HTTP_METHODS',
        title: `Risky HTTP Method(s) Enabled (${riskyMethods.map(m => m.method).slice(0, 3).join(', ')})`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: riskyMethods[0].url,
        parameter: riskyMethods[0].header,
        evidence: riskyMethods.slice(0, 3).map(m => `${m.header}: ${m.method} on ${m.url}`).join(' | '),
        explanation: 'HTTP methods such as `TRACE`, `TRACK`, or `DEBUG` are rarely needed in production and can aid cross-site tracing or expose diagnostic headers.',
        remediation: 'Disable `TRACE`, `TRACK`, and `DEBUG` on the web server/reverse proxy and allowlist only required verbs (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`).',
        limitations: 'Assessed passively from Allow and Access-Control-Allow-Methods response headers.',
        cwe: 'CWE-749',
        cvss: 4.3,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    if (jsonpEndpoints.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'APIHYGIENE_JSONP_CALLBACK_EXPOSED',
        title: `JSONP Callback Endpoint Observed (${jsonpEndpoints.length})`,
        category: FINDING_CATEGORIES.CORS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: jsonpEndpoints[0].url,
        parameter: jsonpEndpoints[0].callbackParam,
        evidence: jsonpEndpoints.slice(0, 3).map(j => `${j.url} -> ${j.callbackParam}(...)`).join(' | '),
        explanation: 'JSONP wraps JSON data inside executable JavaScript callbacks, bypassing CORS isolation and risking Cross-Site Script Inclusion (XSSI) or callback injection.',
        remediation: 'Migrate legacy JSONP endpoints to standard JSON APIs with explicit CORS allowlists and `Content-Type: application/json`.',
        limitations: 'Highest impact applies if the endpoint returns user-specific or authenticated data.',
        cwe: 'CWE-94',
        cvss: 5.4,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    if (unboundedCollections.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'APIHYGIENE_UNBOUNDED_COLLECTION',
        title: `Unpaginated Large JSON Collection Returned (${unboundedCollections[0].count}+ items)`,
        category: FINDING_CATEGORIES.ENDPOINT,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: unboundedCollections[0].url,
        parameter: unboundedCollections[0].field || 'root[]',
        evidence: unboundedCollections.slice(0, 3).map(u => `${u.url} (${u.count} items)`).join(' | '),
        explanation: 'Returning 200+ records in a single JSON payload increases scraping exposure, bandwidth cost, and denial-of-service pressure (OWASP API4).',
        remediation: 'Enforce server-side cursor or limit/offset pagination (e.g., max `limit=50`) and apply rate limiting.',
        limitations: 'Public catalog lists may intentionally return large static arrays.',
        cwe: 'CWE-770',
        cvss: 3.7,
        findingType: 'CONFIRMED',
        isControlMissing: true
      }));
    }

    if (verboseErrorKeys.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'APIHYGIENE_VERBOSE_ERROR_KEYS',
        title: `Verbose Debug/Error Keys Exposed in JSON Response (${verboseErrorKeys[0].keys.join(', ')})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: verboseErrorKeys[0].url,
        parameter: verboseErrorKeys[0].keys[0],
        evidence: verboseErrorKeys.slice(0, 3).map(e => `${e.status} ${e.url}: [${e.keys.join(', ')}]`).join(' | '),
        explanation: 'Returning `stack`, `traceback`, `sql`, `query`, `env`, or `debug` fields in production JSON errors reveals internal architecture and query structures.',
        remediation: 'Return generic error codes/messages with a correlation ID in production; log stack traces strictly server-side.',
        limitations: 'Only field names are reported to avoid retaining sensitive server details.',
        cwe: 'CWE-209',
        cvss: 5.3,
        findingType: 'CONFIRMED',
        isControlMissing: false
      }));
    }

    return {
      unboundedCollections,
      verboseErrorKeys,
      riskyMethods,
      jsonpEndpoints,
      findings,
      stats: {
        unboundedCollectionsCount: unboundedCollections.length,
        verboseErrorKeysCount: verboseErrorKeys.length,
        riskyMethodsCount: riskyMethods.length,
        jsonpEndpointsCount: jsonpEndpoints.length
      }
    };
  }
}
