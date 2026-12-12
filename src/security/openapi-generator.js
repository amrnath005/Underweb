// src/security/openapi-generator.js
// Automatic OpenAPI 3.1 & REST API Schema Synthesizer for Underweb.
// Observes legitimate HTTP/API request-response traffic and generates a compliant OpenAPI 3.1 specification.

import { EndpointIntelligence, CLASSIFIED_RESOURCE_TYPES } from '../network/endpoint-intelligence.js';

export class OpenApiGenerator {
  /**
   * Synthesize a complete OpenAPI 3.1.0 specification document from observed network sessions.
   * @param {object} sessionSnapshot
   * @returns {object} { spec: object, yaml: string, json: string, stats: object }
   */
  static generate(sessionSnapshot = {}) {
    const mainUrl = sessionSnapshot.url || 'https://unknown.target/';
    let host = 'api.target.local';
    let basePath = '/';
    try {
      const parsed = new URL(mainUrl);
      host = parsed.host;
    } catch {}

    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const paths = {};
    let endpointCount = 0;
    let operationCount = 0;

    for (const req of requests) {
      if (!req || !req.url) continue;

      // Filter to API-type requests
      const classification = EndpointIntelligence.classifyResource(req);
      const isApi = classification === CLASSIFIED_RESOURCE_TYPES.REST_API ||
                    classification === CLASSIFIED_RESOURCE_TYPES.GRAPHQL ||
                    req.type === 'fetch' || req.type === 'xmlhttprequest' ||
                    (req.responseHeaders && String(req.responseHeaders['content-type'] || '').includes('json'));

      if (!isApi) continue;

      let reqUrl;
      try {
        reqUrl = new URL(req.url);
      } catch {
        continue;
      }

      // Template parameterized paths (e.g., /users/123 -> /users/{param})
      let pathname = reqUrl.pathname.replace(/\/+/g, '/');
      const segments = pathname.split('/').filter(Boolean);
      const templatedSegments = segments.map((seg, idx) => {
        if (/^\d+$/.test(seg)) return `{id_${idx}}`;
        if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) return `{uuid_${idx}}`;
        return seg;
      });
      const pathKey = '/' + templatedSegments.join('/');

      if (!paths[pathKey]) {
        paths[pathKey] = {};
        endpointCount++;
      }

      const method = (req.method || 'GET').toLowerCase();
      if (!paths[pathKey][method]) {
        operationCount++;
        const parameters = [];

        // Extract path parameters
        templatedSegments.forEach(seg => {
          if (seg.startsWith('{') && seg.endsWith('}')) {
            const paramName = seg.slice(1, -1);
            parameters.push({
              name: paramName,
              in: 'path',
              required: true,
              schema: { type: 'string' },
              description: `Observed dynamic path identifier: ${paramName}`
            });
          }
        });

        // Extract query parameters
        reqUrl.searchParams.forEach((val, key) => {
          if (!parameters.some(p => p.name === key && p.in === 'query')) {
            parameters.push({
              name: key,
              in: 'query',
              required: false,
              schema: { type: 'string', example: val ? val.slice(0, 50) : '' },
              description: `Observed query parameter`
            });
          }
        });

        const status = String(req.statusCode || req.status || 200);
        const contentType = (req.responseHeaders && req.responseHeaders['content-type']) || 'application/json';

        paths[pathKey][method] = {
          summary: `${method.toUpperCase()} ${pathKey}`,
          description: `Observed during browser session navigation to ${mainUrl}`,
          operationId: `${method}_${templatedSegments.join('_') || 'root'}`.replace(/[^a-zA-Z0-9_]/g, '_'),
          parameters,
          responses: {
            [status]: {
              description: `HTTP ${status} response observed from origin`,
              content: {
                [contentType]: {
                  schema: {
                    type: 'object',
                    description: 'Schema synthesized from response'
                  }
                }
              }
            }
          }
        };
      }
    }

    const spec = {
      openapi: '3.1.0',
      info: {
        title: `Reverse-Engineered API: ${host}`,
        version: '1.0.0-inferred',
        description: `Synthesized by Underweb Reconnaissance Engine from legitimate browser traffic.\nTarget: ${mainUrl}`
      },
      servers: [
        {
          url: `https://${host}`,
          description: 'Primary target origin'
        }
      ],
      paths
    };

    const jsonStr = JSON.stringify(spec, null, 2);
    const yamlStr = this._jsonToSimpleYaml(spec);

    return {
      spec,
      json: jsonStr,
      yaml: yamlStr,
      stats: {
        endpointCount,
        operationCount,
        host
      }
    };
  }

  static _jsonToSimpleYaml(obj, indent = 0) {
    const pad = '  '.repeat(indent);
    let out = '';
    for (const [k, v] of Object.entries(obj)) {
      if (v === null || v === undefined) {
        out += `${pad}${k}: null\n`;
      } else if (typeof v === 'object' && !Array.isArray(v)) {
        out += `${pad}${k}:\n${this._jsonToSimpleYaml(v, indent + 1)}`;
      } else if (Array.isArray(v)) {
        if (v.length === 0) {
          out += `${pad}${k}: []\n`;
        } else {
          out += `${pad}${k}:\n`;
          for (const item of v) {
            if (typeof item === 'object') {
              out += `${pad}  -\n${this._jsonToSimpleYaml(item, indent + 2)}`;
            } else {
              out += `${pad}  - ${JSON.stringify(item)}\n`;
            }
          }
        }
      } else {
        out += `${pad}${k}: ${JSON.stringify(v)}\n`;
      }
    }
    return out;
  }
}
