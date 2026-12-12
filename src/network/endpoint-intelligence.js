// src/network/endpoint-intelligence.js
// Autonomous Endpoint and Parameter Intelligence Engine.
// Provides URL discovery, robust canonicalization, resource classification (REST, GraphQL, WebSocket, Static Asset),
// HTTP method/status/content-type tracking, redirect analysis, parameter inventory, and auth-state tracking.

import { UrlUtils } from '../utils/url-utils.js';

export const CLASSIFIED_RESOURCE_TYPES = {
  REST_API: 'REST_API',
  GRAPHQL: 'GRAPHQL',
  WEBSOCKET: 'WEBSOCKET',
  RPC: 'RPC',
  DOCUMENT: 'DOCUMENT',
  SCRIPT: 'SCRIPT',
  STYLESHEET: 'STYLESHEET',
  IMAGE: 'IMAGE',
  FONT: 'FONT',
  MEDIA: 'MEDIA',
  STATIC_DATA: 'STATIC_DATA',
  TRACKER: 'TRACKER',
  UNKNOWN: 'UNKNOWN'
};

export const SENSITIVE_PARAM_CATEGORIES = {
  AUTH_TOKEN: 'AUTH_TOKEN',
  CREDENTIAL: 'CREDENTIAL',
  SESSION_ID: 'SESSION_ID',
  IDOR_KEY: 'IDOR_KEY',
  REDIRECT_TARGET: 'REDIRECT_TARGET',
  DEBUG_FLAG: 'DEBUG_FLAG',
  FILE_PATH: 'FILE_PATH'
};

const SENSITIVE_PARAM_PATTERNS = {
  [SENSITIVE_PARAM_CATEGORIES.AUTH_TOKEN]: /^(?:token|access_?token|api_?key|apikey|secret|bearer|jwt|auth)$/i,
  [SENSITIVE_PARAM_CATEGORIES.CREDENTIAL]: /^(?:password|pwd|passwd|client_?secret|private_?key)$/i,
  [SENSITIVE_PARAM_CATEGORIES.SESSION_ID]: /^(?:session_?id|sess_?id|sid|jsessionid|phpsessid|connect\.sid)$/i,
  [SENSITIVE_PARAM_CATEGORIES.IDOR_KEY]: /^(?:id|user_?id|account_?id|org_?id|uuid|profile_?id|doc_?id|order_?id|tenant_?id)$/i,
  [SENSITIVE_PARAM_CATEGORIES.REDIRECT_TARGET]: /^(?:redirect|redirect_?uri|redirect_?url|callback|url|dest|destination|next|return_?to|goto)$/i,
  [SENSITIVE_PARAM_CATEGORIES.DEBUG_FLAG]: /^(?:debug|test|dev|dry_?run|staging|preview|verbose|trace)$/i,
  [SENSITIVE_PARAM_CATEGORIES.FILE_PATH]: /^(?:file|path|doc|folder|root|filename|template|view)$/i
};

export class EndpointIntelligence {
  /**
   * Canonicalize and normalize a URL safely.
   * Strips tracking parameters, normalizes trailing slashes, sorts query params,
   * handles fragments safely without producing "undefined", and prevents crashes on malformed URLs.
   * @param {string} rawUrl
   * @param {string} [baseUrl='']
   * @returns {string} Canonical URL or empty string if malformed
   */
  static canonicalizeUrl(rawUrl, baseUrl = '') {
    if (!rawUrl || typeof rawUrl !== 'string') return '';
    const trimmed = rawUrl.trim();
    if (trimmed === '' || trimmed === 'undefined' || trimmed === 'null') return '';

    try {
      const parsed = baseUrl ? new URL(trimmed, baseUrl) : new URL(trimmed);
      
      // Clean host and scheme
      const protocol = parsed.protocol.toLowerCase();
      const hostname = parsed.hostname.toLowerCase();
      let pathname = parsed.pathname || '/';

      // Normalize redundant slashes
      pathname = pathname.replace(/\/+/g, '/');
      if (pathname.length > 1 && pathname.endsWith('/')) {
        pathname = pathname.slice(0, -1);
      }

      // Sort and clean query params
      const searchParams = new URLSearchParams();
      const sortedKeys = Array.from(parsed.searchParams.keys()).sort();
      for (const k of sortedKeys) {
        // Skip common cache busters
        if (/^(_|t|_t|timestamp|ts|cb|v|_v|cacheBuster)$/i.test(k)) continue;
        const vals = parsed.searchParams.getAll(k);
        for (const v of vals) {
          searchParams.append(k, v);
        }
      }

      const queryString = searchParams.toString() ? `?${searchParams.toString()}` : '';
      return `${protocol}//${hostname}${pathname}${queryString}`;
    } catch {
      // If basic URL parsing fails, return clean stripped string
      return trimmed.split('#')[0].replace(/\s+/g, '');
    }
  }

  /**
   * Classify network resource with high discrimination.
   * Prevents false API classifications on static JSON or HTML documents.
   * @param {object} req
   * @returns {string} One of CLASSIFIED_RESOURCE_TYPES
   */
  static classifyResource(req = {}) {
    if (!req || !req.url) return CLASSIFIED_RESOURCE_TYPES.UNKNOWN;
    const url = (req.url || '').toLowerCase();
    const type = (req.type || '').toLowerCase();
    const headers = req.responseHeaders || {};
    const contentType = (headers['content-type'] || headers['Content-Type'] || '').toLowerCase();

    // 1. WebSocket
    if (url.startsWith('ws://') || url.startsWith('wss://') || type === 'websocket') {
      return CLASSIFIED_RESOURCE_TYPES.WEBSOCKET;
    }

    // 2. Documents & markup
    if (type === 'main_frame' || type === 'sub_frame' || contentType.includes('text/html')) {
      return CLASSIFIED_RESOURCE_TYPES.DOCUMENT;
    }

    // 3. Stylesheets
    if (type === 'stylesheet' || contentType.includes('text/css') || url.endsWith('.css')) {
      return CLASSIFIED_RESOURCE_TYPES.STYLESHEET;
    }

    // 4. Scripts
    if (type === 'script' || contentType.includes('javascript') || url.endsWith('.js') || url.endsWith('.mjs')) {
      return CLASSIFIED_RESOURCE_TYPES.SCRIPT;
    }

    // 5. Images
    if (type === 'image' || contentType.includes('image/') || /\.(png|jpe?g|gif|svg|webp|ico|avif)$/i.test(url)) {
      return CLASSIFIED_RESOURCE_TYPES.IMAGE;
    }

    // 6. Fonts
    if (type === 'font' || contentType.includes('font/') || /\.(woff2?|ttf|otf|eot)$/i.test(url)) {
      return CLASSIFIED_RESOURCE_TYPES.FONT;
    }

    // 7. Media
    if (type === 'media' || contentType.includes('audio/') || contentType.includes('video/') || /\.(mp4|mp3|webm|ogg)$/i.test(url)) {
      return CLASSIFIED_RESOURCE_TYPES.MEDIA;
    }

    // 8. Trackers & Analytics
    if (/(?:google-analytics|googletagmanager|hotjar|clarity\.ms|segment\.io|amplitude\.com)/i.test(url)) {
      return CLASSIFIED_RESOURCE_TYPES.TRACKER;
    }

    // 9. GraphQL
    if (url.includes('/graphql') || url.includes('/gql') || contentType.includes('application/graphql')) {
      return CLASSIFIED_RESOURCE_TYPES.GRAPHQL;
    }

    // 10. RPC / tRPC / gRPC
    if (url.includes('/rpc/') || url.includes('/trpc/') || contentType.includes('application/grpc')) {
      return CLASSIFIED_RESOURCE_TYPES.RPC;
    }

    // 11. Static Data JSON vs Dynamic REST API
    // Static localized or asset files should NOT be classified as dynamic APIs!
    const isStaticAssetPath = /\/(?:locales|assets|static|translations|i18n)\/.*\.json$/i.test(url);
    if (isStaticAssetPath) {
      return CLASSIFIED_RESOURCE_TYPES.STATIC_DATA;
    }

    // 12. Dynamic REST API
    if (
      (type === 'xmlhttprequest' || type === 'fetch') ||
      url.includes('/api/') ||
      /\/v\d+\//.test(url) ||
      contentType.includes('application/json') ||
      contentType.includes('application/problem+json')
    ) {
      return CLASSIFIED_RESOURCE_TYPES.REST_API;
    }

    return CLASSIFIED_RESOURCE_TYPES.UNKNOWN;
  }

  /**
   * Extract and categorize parameters from requests and forms.
   * @param {Array<object>} requests
   * @param {Array<object>} [formInputs=[]]
   * @returns {object} Harvested Parameter Inventory
   */
  static harvestParameters(requests = [], formInputs = []) {
    const parameters = new Map();

    // 1. Process query parameters from requests
    for (const req of (requests || [])) {
      if (!req || !req.url) continue;
      const parsed = UrlUtils.safeParse(req.url);
      if (!parsed) continue;

      const endpointPath = parsed.pathname;
      const method = (req.method || 'GET').toUpperCase();
      const hasAuth = !!(req.requestHeaders && (req.requestHeaders['authorization'] || req.requestHeaders['cookie'] || req.requestHeaders['x-api-key']));

      for (const [key, value] of parsed.searchParams.entries()) {
        const lowerKey = key.toLowerCase();
        let category = 'GENERAL_QUERY';

        for (const [catName, pattern] of Object.entries(SENSITIVE_PARAM_PATTERNS)) {
          if (pattern.test(lowerKey)) {
            category = catName;
            break;
          }
        }

        const paramId = `${key}:${parsed.hostname}${endpointPath}`;
        if (!parameters.has(paramId)) {
          parameters.set(paramId, {
            name: key,
            category,
            isSensitive: category !== 'GENERAL_QUERY',
            source: 'QUERY_STRING',
            endpoint: `${method} ${parsed.hostname}${endpointPath}`,
            hostname: parsed.hostname,
            path: endpointPath,
            observedValues: [value],
            authenticated: hasAuth,
            count: 1
          });
        } else {
          const entry = parameters.get(paramId);
          entry.count++;
          if (entry.observedValues.length < 5 && !entry.observedValues.includes(value)) {
            entry.observedValues.push(value);
          }
        }
      }
    }

    // 2. Process form input fields
    for (const input of (formInputs || [])) {
      const name = input.name || input.id;
      if (!name) continue;

      const lowerName = name.toLowerCase();
      let category = 'FORM_FIELD';

      for (const [catName, pattern] of Object.entries(SENSITIVE_PARAM_PATTERNS)) {
        if (pattern.test(lowerName)) {
          category = catName;
          break;
        }
      }

      const paramId = `form:${name}:${input.action || 'local_form'}`;
      if (!parameters.has(paramId)) {
        parameters.set(paramId, {
          name,
          category,
          isSensitive: category !== 'FORM_FIELD',
          source: 'HTML_FORM',
          endpoint: input.action || 'DOM_FORM',
          observedValues: [input.type || 'text'],
          authenticated: false,
          count: 1
        });
      }
    }

    const paramList = Array.from(parameters.values());
    const sensitiveCount = paramList.filter(p => p.isSensitive).length;

    return {
      parameters: paramList,
      totalCount: paramList.length,
      sensitiveCount,
      byCategory: {
        idor: paramList.filter(p => p.category === SENSITIVE_PARAM_CATEGORIES.IDOR_KEY),
        auth: paramList.filter(p => p.category === SENSITIVE_PARAM_CATEGORIES.AUTH_TOKEN),
        redirect: paramList.filter(p => p.category === SENSITIVE_PARAM_CATEGORIES.REDIRECT_TARGET),
        debug: paramList.filter(p => p.category === SENSITIVE_PARAM_CATEGORIES.DEBUG_FLAG)
      }
    };
  }

  /**
   * Process and catalog endpoints with deduplication, route pattern matching,
   * method tracking, and redirect resolution.
   * @param {Array<object>} requests
   * @returns {object} Endpoint Intelligence Catalog
   */
  static catalogEndpoints(requests = []) {
    const endpointsMap = new Map();
    const redirects = [];

    for (const req of (requests || [])) {
      if (!req || !req.url) continue;

      // Track redirects (HTTP 301, 302, 307, 308)
      if ([301, 302, 307, 308].includes(req.status)) {
        const dest = (req.responseHeaders && (req.responseHeaders['location'] || req.responseHeaders['Location'])) || null;
        redirects.push({
          sourceUrl: req.url,
          destUrl: dest,
          status: req.status,
          timestamp: req.timeStamp || Date.now()
        });
      }

      const canonical = this.canonicalizeUrl(req.url);
      const parsed = UrlUtils.safeParse(canonical || req.url);
      if (!parsed) continue;

      const method = (req.method || 'GET').toUpperCase();
      const resourceType = this.classifyResource(req);
      const status = req.status || 0;
      const contentType = (req.responseHeaders && (req.responseHeaders['content-type'] || req.responseHeaders['Content-Type'])) || '';
      const isAuth = !!(req.requestHeaders && (req.requestHeaders['authorization'] || req.requestHeaders['cookie']));

      // Collapse parameterized IDs: e.g. /users/123 -> /users/:id
      const collapsedPath = parsed.pathname.replace(/\/([0-9a-fA-F-]{8,}|[0-9]+)(?=\/|$)/g, '/:param');
      const routeKey = `${method} ${parsed.hostname}${collapsedPath}`;

      if (!endpointsMap.has(routeKey)) {
        endpointsMap.set(routeKey, {
          routeKey,
          method,
          host: parsed.hostname,
          path: parsed.pathname,
          collapsedPath,
          resourceType,
          status,
          contentType,
          isAuthenticated: isAuth,
          callCount: 1,
          durations: req.duration ? [req.duration] : [],
          sampleUrl: req.url,
          canonicalUrl: canonical
        });
      } else {
        const ep = endpointsMap.get(routeKey);
        ep.callCount++;
        if (req.duration) ep.durations.push(req.duration);
        if (status && !ep.status) ep.status = status;
        if (isAuth) ep.isAuthenticated = true;
      }
    }

    const endpointList = Array.from(endpointsMap.values());

    return {
      endpoints: endpointList,
      totalEndpoints: endpointList.length,
      redirects,
      apiCount: endpointList.filter(e => e.resourceType === CLASSIFIED_RESOURCE_TYPES.REST_API || e.resourceType === CLASSIFIED_RESOURCE_TYPES.GRAPHQL).length,
      staticCount: endpointList.filter(e => e.resourceType === CLASSIFIED_RESOURCE_TYPES.STATIC_DATA).length
    };
  }

  /**
   * High-level discovery interface combining endpoint cataloging and parameter harvesting.
   * @param {Array<object>} requests
   * @param {string} [mainUrl='']
   * @returns {object}
   */
  static discover(requests = [], mainUrl = '') {
    const catalog = this.catalogEndpoints(requests);
    const params = this.harvestParameters(requests);
    return {
      endpoints: catalog.endpoints,
      redirects: catalog.redirects,
      parameters: params.parameters,
      stats: {
        total: catalog.totalEndpoints,
        restCount: catalog.apiCount,
        graphqlCount: catalog.endpoints.filter(e => e.resourceType === CLASSIFIED_RESOURCE_TYPES.GRAPHQL).length,
        websocketCount: catalog.endpoints.filter(e => e.resourceType === CLASSIFIED_RESOURCE_TYPES.WEBSOCKET).length,
        staticCount: catalog.staticCount,
        sensitiveParamCount: params.sensitiveCount
      }
    };
  }
}
