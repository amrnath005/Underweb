// src/security/har-exporter.js
// Standard HTTP Archive (HAR 1.2) Exporter for clean handoff into Burp Suite, Caido, OWASP ZAP, or Chrome DevTools.
// Enforces optional credential header redaction by default and filters requests by Program Scope rules.

import { ScopeManager } from './scope-manager.js';

const SENSITIVE_HEADER_NAMES = new Set(['authorization', 'cookie', 'set-cookie', 'x-api-key', 'proxy-authorization']);

export class HarExporter {
  /**
   * Generate a standard HAR 1.2 JSON object from an Underweb TabSession snapshot.
   * @param {object} sessionSnapshot
   * @param {object} [options={}]
   * @param {string} [options.rawScopeRules='']
   * @param {boolean} [options.redactAuthHeaders=true]
   * @returns {object} Compliant HAR 1.2 log object
   */
  static generate(sessionSnapshot = {}, options = {}) {
    const rawScopeRules = options.rawScopeRules || '';
    const redactAuth = options.redactAuthHeaders !== false;
    const defaultApex = sessionSnapshot.primaryApex || sessionSnapshot.primaryDomain || '';
    const rules = ScopeManager.parseRules(rawScopeRules);

    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const apis = Array.isArray(sessionSnapshot.runtime?.apis) ? sessionSnapshot.runtime.apis : [];

    // Index runtime API bodies/responses by method+url for HAR enrichment
    const apiBodyLookup = new Map();
    for (const api of apis) {
      if (!api || !api.url) continue;
      apiBodyLookup.set(`${(api.method || 'GET').toUpperCase()}:${api.url}`, api);
    }

    const pageId = 'page_1';
    const mainTitle = sessionSnapshot.title || sessionSnapshot.primaryDomain || 'Underweb Capture';
    const startedIso = new Date(sessionSnapshot.startTime || Date.now()).toISOString();
    const entries = [];

    const toHeaderPairs = (headersObj = {}) => {
      const pairs = [];
      for (const [k, v] of Object.entries(headersObj || {})) {
        const lower = String(k).toLowerCase();
        const valStr = String(v ?? '');
        pairs.push({
          name: k,
          value: redactAuth && SENSITIVE_HEADER_NAMES.has(lower) ? '[REDACTED_BY_UNDERWEB]' : valStr
        });
      }
      return pairs;
    };

    const parseQuery = (urlStr) => {
      try {
        const u = new URL(urlStr);
        return Array.from(u.searchParams.entries()).map(([name, value]) => ({ name, value }));
      } catch {
        return [];
      }
    };

    const seenKeys = new Set();

    for (const req of requests) {
      if (!req || !req.url || !req.url.startsWith('http')) continue;
      const scopeVerdict = ScopeManager.evaluateUrl(req.url, rules, defaultApex);
      if (!scopeVerdict.inScope) continue;

      const method = (req.method || 'GET').toUpperCase();
      const dedupeKey = `${method}:${req.url}:${req.startTime || ''}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      const apiMatch = apiBodyLookup.get(`${method}:${req.url}`);
      const reqHeaders = toHeaderPairs(req.requestHeaders);
      const resHeaders = toHeaderPairs(req.responseHeaders);
      const postText = req.postData || apiMatch?.body || '';
      const resText = req.responseBody || apiMatch?.response || '';
      const status = typeof req.status === 'number' ? req.status : (typeof apiMatch?.status === 'number' ? apiMatch.status : 0);

      const entry = {
        pageref: pageId,
        startedDateTime: new Date(req.startTime || Date.now()).toISOString(),
        time: Math.max(0, Number(req.duration || apiMatch?.duration || 0)),
        request: {
          method,
          url: req.url,
          httpVersion: req.protocol || 'HTTP/1.1',
          cookies: [],
          headers: reqHeaders,
          queryString: parseQuery(req.url),
          headersSize: -1,
          bodySize: postText ? postText.length : 0
        },
        response: {
          status,
          statusText: req.statusText || (status === 200 ? 'OK' : ''),
          httpVersion: req.protocol || 'HTTP/1.1',
          cookies: [],
          headers: resHeaders,
          content: {
            size: resText ? resText.length : Number(req.size || 0),
            mimeType: req.responseHeaders?.['content-type'] || 'application/octet-stream',
            text: resText || ''
          },
          redirectURL: '',
          headersSize: -1,
          bodySize: Number(req.size || (resText ? resText.length : -1))
        },
        cache: {},
        timings: {
          send: 0,
          wait: Math.max(0, Number(req.duration || 0)),
          receive: 0
        }
      };

      if (postText) {
        entry.request.postData = {
          mimeType: req.requestHeaders?.['content-type'] || 'application/json',
          text: String(postText)
        };
      }

      entries.push(entry);
    }

    return {
      log: {
        version: '1.2',
        creator: {
          name: 'Underweb',
          version: '1.3.0'
        },
        pages: [
          {
            startedDateTime: startedIso,
            id: pageId,
            title: mainTitle,
            pageTimings: {
              onContentLoad: sessionSnapshot.runtime?.performance?.domContentLoaded || -1,
              onLoad: sessionSnapshot.runtime?.performance?.loadComplete || -1
            }
          }
        ],
        entries
      }
    };
  }

  /**
   * Serialize compliant HAR 1.2 JSON string.
   */
  static serialize(sessionSnapshot = {}, options = {}) {
    return JSON.stringify(this.generate(sessionSnapshot, options), null, 2);
  }
}
