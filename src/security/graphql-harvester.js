// src/security/graphql-harvester.js
// Reconnaissance & Security Auditing Engine for GraphQL endpoints, operations, batching, and depth.
// Extracts GraphQL schemas from POST bodies (single or batched arrays) and GET query strings.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

export class GraphqlHarvester {
  /** Compute maximum curly-brace nesting depth in a GraphQL query document. */
  static _measureDepth(queryStr = '') {
    let depth = 0;
    let maxDepth = 0;
    for (const ch of String(queryStr)) {
      if (ch === '{') {
        depth++;
        if (depth > maxDepth) maxDepth = depth;
      } else if (ch === '}') {
        depth = Math.max(0, depth - 1);
      }
    }
    return maxDepth;
  }

  /**
   * Catalog GraphQL operations, queries, mutations, batching, and depth metrics from network requests.
   * @param {Array<object>} requests
   * @returns {object} { operations, endpoints, stats }
   */
  static harvest(requests = []) {
    if (!Array.isArray(requests)) return { operations: [], endpoints: [], stats: { totalOperations: 0 } };

    const operations = [];
    const endpointsSet = new Set();
    let batchCount = 0;
    let maxBatchSize = 1;
    let maxDepthObserved = 0;
    let introspectionCount = 0;

    for (const req of requests) {
      if (!req || !req.url) continue;

      const isGraphqlUrl = req.url.toLowerCase().includes('/graphql') || req.url.toLowerCase().includes('/gql');
      const items = [];

      // 1. Inspect POST body if available (single or batched array)
      if (req.requestBody || req.postData || req.body) {
        let bodyData = req.requestBody || req.postData || req.body;
        if (typeof bodyData === 'string') {
          try { bodyData = JSON.parse(bodyData); } catch {}
        }

        if (Array.isArray(bodyData)) {
          const batchOps = bodyData.filter(entry => entry && typeof entry === 'object' && entry.query);
          if (batchOps.length > 1) {
            batchCount++;
            maxBatchSize = Math.max(maxBatchSize, batchOps.length);
          }
          items.push(...batchOps);
        } else if (bodyData && typeof bodyData === 'object' && bodyData.query) {
          items.push(bodyData);
        }
      }

      // 2. Inspect query parameters if GET
      if (items.length === 0) {
        try {
          const parsed = new URL(req.url);
          if (parsed.searchParams.has('query')) {
            items.push({
              query: parsed.searchParams.get('query'),
              operationName: parsed.searchParams.get('operationName'),
              variables: null
            });
          }
        } catch {}
      }

      if (items.length > 0 || isGraphqlUrl) {
        endpointsSet.add(req.url.split('?')[0]);

        for (const item of items) {
          const queryStr = String(item.query || '');
          let operationName = item.operationName || null;
          const variables = item.variables || null;

          const trimmed = queryStr.trim();
          let operationType = 'query';
          if (trimmed.startsWith('mutation')) operationType = 'mutation';
          else if (trimmed.startsWith('subscription')) operationType = 'subscription';

          if (!operationName) {
            const opMatch = queryStr.match(/(query|mutation|subscription)\s+([a-zA-Z0-9_]+)/i);
            if (opMatch) operationName = opMatch[2];
          }

          const fieldMatches = Array.from(queryStr.matchAll(/([a-zA-Z0-9_]+)\s*\{/g)).map(m => m[1]);
          const depth = this._measureDepth(queryStr);
          const isIntrospection = /\b(?:__schema|__type)\b/i.test(queryStr);
          if (depth > maxDepthObserved) maxDepthObserved = depth;
          if (isIntrospection) introspectionCount++;

          operations.push({
            id: `GQL_OP_${operations.length + 1}`,
            endpoint: req.url.split('?')[0],
            name: operationName || 'AnonymousOperation',
            type: operationType.toUpperCase(),
            fields: Array.from(new Set(fieldMatches)).slice(0, 10),
            variables: variables ? Object.keys(variables) : [],
            depth,
            isIntrospection,
            queryPreview: queryStr.slice(0, 300),
            timestamp: req.timeStamp || Date.now()
          });
        }
      }
    }

    return {
      operations,
      endpoints: Array.from(endpointsSet),
      stats: {
        totalOperations: operations.length,
        queriesCount: operations.filter(o => o.type === 'QUERY').length,
        mutationsCount: operations.filter(o => o.type === 'MUTATION').length,
        subscriptionsCount: operations.filter(o => o.type === 'SUBSCRIPTION').length,
        endpointCount: endpointsSet.size,
        batchCount,
        maxBatchSize,
        maxDepthObserved,
        introspectionCount
      }
    };
  }

  /**
   * Evaluate GraphQL security risks (batching DoS, introspection exposure, deep nesting).
   * @param {object} harvestReport
   * @param {string} [targetUrl='']
   * @returns {Array<object>} Normalized findings
   */
  static auditSecurity(harvestReport = {}, targetUrl = '') {
    const findings = [];
    const stats = harvestReport.stats || {};
    const endpoint = (harvestReport.endpoints && harvestReport.endpoints[0]) || targetUrl;

    if ((stats.introspectionCount || 0) > 0) {
      findings.push(FindingModel.normalize({
        id: 'GRAPHQL_INTROSPECTION_QUERIED',
        title: 'GraphQL Schema Introspection (__schema/__type) Active on Endpoint',
        category: FINDING_CATEGORIES.ENDPOINT,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: endpoint,
        parameter: '__schema',
        evidence: `Observed ${stats.introspectionCount} GraphQL introspection query/queries targeting "${endpoint}".`,
        explanation: 'Exposing GraphQL introspection in production lets any visitor map every mutation, query argument, and internal type without authentication (OWASP API9 / CWE-200).',
        remediation: 'Disable GraphQL introspection (__schema and __type) in production server configurations.',
        limitations: 'Observed from live GraphQL query payloads.',
        cwe: 'CWE-200',
        cvss: 4.3
      }));
    }

    if ((stats.batchCount || 0) > 0) {
      findings.push(FindingModel.normalize({
        id: 'GRAPHQL_QUERY_BATCHING_OBSERVED',
        title: `GraphQL Array Batching Observed (Max Batch: ${stats.maxBatchSize} ops)`,
        category: FINDING_CATEGORIES.ENDPOINT,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: endpoint,
        parameter: 'graphql_batch_array',
        evidence: `Observed ${stats.batchCount} batched JSON array GraphQL request(s) bundling up to ${stats.maxBatchSize} operations in one HTTP call.`,
        explanation: 'Unbounded GraphQL query batching lets attackers bundle hundreds of OTP/login guesses or resource-heavy resolvers inside a single HTTP request, bypassing per-request rate limits (OWASP API4:2023 / CWE-770).',
        remediation: 'Disable array query batching or enforce strict per-operation complexity and rate-limit accounting.',
        limitations: 'Passive request telemetry; server batch size limits require backend verification.',
        cwe: 'CWE-770',
        cvss: 5.3
      }));
    }

    if ((stats.maxDepthObserved || 0) >= 6) {
      findings.push(FindingModel.normalize({
        id: 'GRAPHQL_DEEP_NESTING_RISK',
        title: `Deeply Nested GraphQL Query Observed (Depth: ${stats.maxDepthObserved})`,
        category: FINDING_CATEGORIES.ENDPOINT,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: endpoint,
        parameter: 'query_depth',
        evidence: `Observed GraphQL query nested ${stats.maxDepthObserved} levels deep against "${endpoint}".`,
        explanation: 'Cyclical relationships (e.g., user -> friends -> posts -> author) without query depth or complexity caps enable resolver amplification DoS (CWE-400).',
        remediation: 'Enforce maximum GraphQL query depth limits (e.g., maxDepth <= 5) and query cost analysis.',
        limitations: 'Measured from query nesting syntax; server complexity caps are not directly visible.',
        cwe: 'CWE-400',
        cvss: 4.3
      }));
    }

    return findings;
  }
}
