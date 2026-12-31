// src/security/har-importer.js
// Converts standard HTTP Archive (HAR 1.2) files or Underweb JSON snapshots into
// canonical TabSession snapshot objects consumable by SecurityAnalyzer and SessionDiffEngine.

import { DomainUtils } from '../utils/domain-utils.js';
import { UrlUtils } from '../utils/url-utils.js';

function pairsToHeaderMap(pairs = []) {
  const out = {};
  if (!Array.isArray(pairs)) return out;
  for (const h of pairs) {
    if (h && h.name) {
      out[String(h.name).toLowerCase()] = String(h.value ?? '');
    }
  }
  return out;
}

export class HarImporter {
  /**
   * Convert a HAR 1.2 object or JSON string into an Underweb session snapshot.
   * @param {object|string} harInput
   * @returns {object} Session snapshot
   */
  static parseHar(harInput) {
    const obj = typeof harInput === 'string' ? JSON.parse(harInput) : harInput;
    const log = obj && obj.log;
    if (!log || !Array.isArray(log.entries)) {
      throw new Error('Invalid HAR 1.2 archive: missing log.entries array');
    }

    const entries = log.entries;
    const firstPage = Array.isArray(log.pages) && log.pages[0] ? log.pages[0] : null;
    const firstHttpEntry = entries.find(e => e?.request?.url && String(e.request.url).startsWith('http'));
    const mainUrl = (firstHttpEntry && firstHttpEntry.request.url) || '';
    const primaryDomain = mainUrl ? UrlUtils.getHostname(mainUrl) : '';
    const primaryApex = primaryDomain ? DomainUtils.getApexDomain(primaryDomain) : '';

    const requests = [];
    const apis = [];
    const scripts = [];
    const thirdPartyDomains = new Set();
    const domains = new Set();
    let mainHeaders = {};

    entries.forEach((entry, idx) => {
      const req = entry?.request || {};
      const res = entry?.response || {};
      const url = String(req.url || '');
      if (!url.startsWith('http')) return;

      const host = UrlUtils.getHostname(url);
      if (host) {
        domains.add(host);
        if (primaryApex && !DomainUtils.isFirstParty(host, primaryApex)) {
          thirdPartyDomains.add(host);
        }
      }

      const requestHeaders = pairsToHeaderMap(req.headers);
      const responseHeaders = pairsToHeaderMap(res.headers);
      const mime = String(res.content?.mimeType || responseHeaders['content-type'] || '').toLowerCase();
      const postData = typeof req.postData?.text === 'string' ? req.postData.text : '';
      const responseBody = typeof res.content?.text === 'string' ? res.content.text : '';

      let type = 'other';
      if (idx === 0 || (mime.includes('text/html') && host === primaryDomain && !requests.some(r => r.type === 'main_frame'))) {
        type = 'main_frame';
        if (Object.keys(mainHeaders).length === 0) mainHeaders = { ...responseHeaders };
      } else if (mime.includes('javascript') || /\.m?js(\?|$)/i.test(url)) {
        type = 'script';
        scripts.push(url);
      } else if (mime.includes('json') || mime.includes('graphql') || /\/(api|graphql|v\d+)\b/i.test(url)) {
        type = 'xmlhttprequest';
      } else if (mime.includes('css')) {
        type = 'stylesheet';
      }

      const status = Number(res.status ?? 0);
      requests.push({
        id: `har_${idx + 1}`,
        url,
        host,
        method: String(req.method || 'GET').toUpperCase(),
        type,
        status,
        statusText: String(res.statusText || ''),
        size: Number(res.content?.size || responseBody.length || 0),
        duration: Math.max(0, Number(entry?.time || 0)),
        protocol: String(res.httpVersion || req.httpVersion || 'HTTP/1.1'),
        category: type === 'script' ? 'SCRIPT' : (type === 'xmlhttprequest' ? 'API' : (type === 'main_frame' ? 'DOCUMENT' : 'OTHER')),
        requestHeaders,
        responseHeaders,
        postData,
        responseBody,
        isThirdParty: primaryApex ? !DomainUtils.isFirstParty(host, primaryApex) : false
      });

      if (type === 'xmlhttprequest') {
        apis.push({
          url,
          method: String(req.method || 'GET').toUpperCase(),
          status,
          body: postData,
          response: responseBody,
          duration: Math.max(0, Number(entry?.time || 0))
        });
      }
    });

    const firstPartyCount = requests.filter(r => !r.isThirdParty).length;
    const thirdPartyCount = requests.length - firstPartyCount;

    return {
      url: mainUrl,
      title: (firstPage && firstPage.title) || primaryDomain || 'HAR Capture',
      primaryDomain,
      primaryApex,
      startTime: firstPage?.startedDateTime ? Date.parse(firstPage.startedDateTime) || Date.now() : Date.now(),
      domains: Array.from(domains),
      domainsCount: domains.size,
      thirdPartyDomains: Array.from(thirdPartyDomains),
      requests,
      stats: {
        totalRequests: requests.length,
        totalBytes: requests.reduce((sum, r) => sum + (r.size || 0), 0),
        firstPartyCount,
        thirdPartyCount,
        apiCount: apis.length,
        scriptCount: scripts.length
      },
      security: {
        isHttps: mainUrl.startsWith('https://'),
        headers: mainHeaders,
        csp: mainHeaders['content-security-policy'] || null,
        hsts: mainHeaders['strict-transport-security'] || null
      },
      runtime: {
        apis,
        scripts: Array.from(new Set(scripts)),
        fetchedScripts: [],
        inlineScripts: [],
        globals: [],
        storage: { localStorageCount: 0, localStorageKeys: [], sessionStorageCount: 0, indexedDbDatabases: [], cookies: [] },
        jsErrors: [],
        unhandledRejections: [],
        resourceErrors: [],
        consoleErrors: []
      }
    };
  }

  /**
   * Auto-detect and normalize either a HAR 1.2 archive, wrapped IndexedDB record, or plain Underweb snapshot.
   * @param {object|string} input
   * @returns {object} Session snapshot
   */
  static loadSession(input) {
    const obj = typeof input === 'string' ? JSON.parse(input) : input;
    if (!obj || typeof obj !== 'object') {
      throw new Error('Input must be a valid HAR 1.2 or Underweb JSON snapshot object');
    }
    if (obj.log && Array.isArray(obj.log.entries)) {
      return this.parseHar(obj);
    }
    if (obj.snapshot && typeof obj.snapshot === 'object') {
      return { ...obj.snapshot, id: obj.id ?? obj.snapshot.id };
    }
    return obj;
  }
}
