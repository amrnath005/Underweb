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

          const firstBraceIdx = queryStr.indexOf('{');
          const selectionText = firstBraceIdx >= 0 ? queryStr.slice(firstBraceIdx + 1) : '';
          const cleanedSelection = selectionText
            .replace(/#[^\n]*/g, '')
            .replace(/\([^)]*\)/g, ' ')
            .replace(/@[a-zA-Z0-9_]+/g, ' ');
          const GQL_KEYWORDS = new Set(['query', 'mutation', 'subscription', 'fragment', 'on', 'true', 'false', 'null']);
          const fieldMatches = Array.from(cleanedSelection.matchAll(/\b([a-zA-Z_][a-zA-Z0-9_]*)\b/g))
            .map(m => m[1])
            .filter(tok => !GQL_KEYWORDS.has(tok));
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

  /**
   * Synthesize a best-effort GraphQL SDL schema from observed queries/mutations/subscriptions
   * and optional captured response bodies (including __schema introspection payloads).
   * @param {object} [harvestReport={}]
   * @param {object|null} [sessionSnapshot=null]
   * @returns {{ sdl: string, typeCount: number, fieldCount: number, rootTypes: object, endpoints: Array<string> }}
   */
  static generateSdl(harvestReport = {}, sessionSnapshot = null) {
    const ops = Array.isArray(harvestReport.operations) ? harvestReport.operations : [];
    const endpoints = Array.isArray(harvestReport.endpoints) ? harvestReport.endpoints : [];

    // 1. Check if a captured GraphQL response already contains full __schema introspection metadata
    const allResponses = [
      ...(Array.isArray(sessionSnapshot?.requests) ? sessionSnapshot.requests.map(r => r?.responseBody) : []),
      ...(Array.isArray(sessionSnapshot?.runtime?.apis) ? sessionSnapshot.runtime.apis.map(a => a?.response) : [])
    ].filter(Boolean);

    let introspectedTypes = [];
    for (const rawBody of allResponses) {
      if (typeof rawBody !== 'string' || !rawBody.includes('__schema')) continue;
      try {
        const parsed = JSON.parse(rawBody);
        const schemaTypes = parsed?.data?.__schema?.types;
        if (Array.isArray(schemaTypes) && schemaTypes.length > 0) {
          introspectedTypes = schemaTypes.filter(t => t && t.name && !String(t.name).startsWith('__'));
          break;
        }
      } catch { /* ignore non-JSON responses */ }
    }

    const toSafeIdent = (str, fallback = 'AnonymousOp') => {
      const cleaned = String(str || fallback).replace(/[^A-Za-z0-9_]/g, '_');
      return /^[A-Za-z_]/.test(cleaned) ? cleaned : `Op_${cleaned}`;
    };

    const toPascalCase = (str) => {
      const safe = toSafeIdent(str, 'Item');
      return safe.charAt(0).toUpperCase() + safe.slice(1);
    };

    const inferVarType = (varName = '') => {
      const lower = String(varName).toLowerCase();
      if (lower === 'id' || lower.endsWith('id') || lower.endsWith('_id')) return 'ID';
      if (lower.includes('count') || lower.includes('limit') || lower.includes('offset') || lower.includes('page') || lower.includes('size')) return 'Int';
      if (lower.startsWith('is') || lower.startsWith('has') || lower.includes('enabled') || lower.includes('active')) return 'Boolean';
      return 'String';
    };

    if (ops.length === 0 && introspectedTypes.length === 0) {
      return {
        sdl: '# Underweb Reconstructed GraphQL SDL\n# No GraphQL operations captured in this session yet.\n',
        typeCount: 0,
        fieldCount: 0,
        rootTypes: { Query: 0, Mutation: 0, Subscription: 0 },
        endpoints
      };
    }

    const lines = [
      '# Underweb Reconstructed GraphQL SDL (Passive Inference)',
      `# Endpoints: ${endpoints.length > 0 ? endpoints.join(', ') : 'Inferred from runtime traffic'}`,
      `# Observed Operations: ${ops.length}`,
      '',
      'scalar JSON',
      ''
    ];

    const rootGroups = {
      QUERY: new Map(),
      MUTATION: new Map(),
      SUBSCRIPTION: new Map()
    };
    const customTypes = new Map();

    // Seed any captured introspection types directly
    const formatIntrospectionTypeRef = (typeObj) => {
      if (!typeObj) return 'JSON';
      if (typeObj.kind === 'NON_NULL') return `${formatIntrospectionTypeRef(typeObj.ofType)}!`;
      if (typeObj.kind === 'LIST') return `[${formatIntrospectionTypeRef(typeObj.ofType)}]`;
      return toSafeIdent(typeObj.name || 'JSON', 'JSON');
    };

    for (const t of introspectedTypes) {
      if (t.kind === 'OBJECT' && Array.isArray(t.fields) && t.fields.length > 0) {
        const fieldMap = customTypes.get(t.name) || new Map();
        for (const f of t.fields) {
          if (f && f.name) {
            fieldMap.set(toSafeIdent(f.name), formatIntrospectionTypeRef(f.type));
          }
        }
        customTypes.set(toSafeIdent(t.name), fieldMap);
      }
    }

    // Reconstruct operations + inferred return types from harvested queries/mutations/subscriptions
    for (const op of ops) {
      const rootKey = rootGroups[op.type] ? op.type : 'QUERY';
      const opName = toSafeIdent(op.name || 'AnonymousOperation');
      const vars = Array.isArray(op.variables) ? op.variables.filter(Boolean) : [];
      const fields = Array.isArray(op.fields) ? op.fields.filter(f => f && f !== '__typename') : [];

      const argsSig = vars.length > 0
        ? `(${vars.map(v => `${toSafeIdent(v)}: ${inferVarType(v)}`).join(', ')})`
        : '';

      let returnType = 'JSON';
      if (fields.length > 0) {
        returnType = `${toPascalCase(opName)}Result`;
        const typeFields = customTypes.get(returnType) || new Map();
        for (const f of fields) {
          const cleanField = toSafeIdent(f);
          typeFields.set(cleanField, cleanField.toLowerCase().endsWith('id') || cleanField === 'id' ? 'ID' : 'JSON');
        }
        customTypes.set(returnType, typeFields);
      }

      const existing = rootGroups[rootKey].get(opName);
      if (!existing || vars.length > (existing.varCount || 0) || fields.length > (existing.fieldCount || 0)) {
        rootGroups[rootKey].set(opName, {
          line: `  ${opName}${argsSig}: ${returnType}`,
          varCount: vars.length,
          fieldCount: fields.length
        });
      }
    }

    const rootLabels = [
      { key: 'QUERY', label: 'Query' },
      { key: 'MUTATION', label: 'Mutation' },
      { key: 'SUBSCRIPTION', label: 'Subscription' }
    ];

    let totalFields = 0;
    let totalTypes = 0;

    for (const { key, label } of rootLabels) {
      if (customTypes.has(label)) continue; // Avoid duplicating introspected root types
      const entries = Array.from(rootGroups[key].values());
      if (entries.length === 0) continue;
      totalTypes++;
      totalFields += entries.length;
      lines.push(`type ${label} {`);
      entries.forEach(e => lines.push(e.line));
      lines.push('}', '');
    }

    for (const [typeName, fieldMap] of customTypes.entries()) {
      if (fieldMap.size === 0) continue;
      totalTypes++;
      totalFields += fieldMap.size;
      lines.push(`type ${typeName} {`);
      for (const [fName, fType] of fieldMap.entries()) {
        lines.push(`  ${fName}: ${fType}`);
      }
      lines.push('}', '');
    }

    return {
      sdl: lines.join('\n').trim() + '\n',
      typeCount: totalTypes,
      fieldCount: totalFields,
      rootTypes: {
        Query: rootGroups.QUERY.size,
        Mutation: rootGroups.MUTATION.size,
        Subscription: rootGroups.SUBSCRIPTION.size
      },
      endpoints
    };
  }

  /**
   * Compare two sets of captured GraphQL operations across sessions to highlight schema drift.
   * @param {Array<object>} currentOps
   * @param {Array<object>} baselineOps
   * @returns {{ addedOperations: Array<string>, removedOperations: Array<string>, expandedFields: Array<object>, hasDrift: boolean }}
   */
  static compareSchemas(currentOps = [], baselineOps = []) {
    const toMap = (list) => {
      const m = new Map();
      (Array.isArray(list) ? list : []).forEach(op => {
        if (!op || !op.name) return;
        const sig = `${(op.type || 'QUERY').toUpperCase()}:${op.name}`;
        const prev = m.get(sig) || new Set();
        (op.fields || []).forEach(f => prev.add(f));
        m.set(sig, prev);
      });
      return m;
    };

    const curMap = toMap(currentOps);
    const baseMap = toMap(baselineOps);

    const addedOperations = [];
    const removedOperations = [];
    const expandedFields = [];

    for (const [sig, curFields] of curMap.entries()) {
      if (!baseMap.has(sig)) {
        addedOperations.push(sig);
      } else {
        const baseFields = baseMap.get(sig);
        const newFields = Array.from(curFields).filter(f => !baseFields.has(f));
        if (newFields.length > 0) {
          expandedFields.push({ operation: sig, newFields });
        }
      }
    }

    for (const sig of baseMap.keys()) {
      if (!curMap.has(sig)) removedOperations.push(sig);
    }

    return {
      addedOperations,
      removedOperations,
      expandedFields,
      hasDrift: addedOperations.length > 0 || removedOperations.length > 0 || expandedFields.length > 0
    };
  }
}
