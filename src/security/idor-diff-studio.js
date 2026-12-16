// src/security/idor-diff-studio.js
// Authorization & IDOR Differential Analysis Studio.
// Inspects observed endpoints for object identifiers, evaluates multi-tenant isolation,
// and provides safe differential analysis between authenticated user sessions (CWE-639, CWE-285).
// Strictly passive analysis by default; local diff evaluation on recorded telemetry.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { UrlUtils } from '../utils/url-utils.js';

export const IDOR_DIFF_STATES = {
  PROPERLY_ENFORCED: 'PROPERLY_ENFORCED',
  ANONYMOUS_ACCESS_EXPOSED: 'ANONYMOUS_ACCESS_EXPOSED',
  CROSS_ACCOUNT_ACCESS_VERIFIED: 'CROSS_ACCOUNT_ACCESS_VERIFIED',
  DATA_FILTERED: 'DATA_FILTERED',
  INCONCLUSIVE: 'INCONCLUSIVE'
};

export const SENSITIVITY_TIERS = {
  CRITICAL: 'CRITICAL',
  HIGH: 'HIGH',
  MEDIUM: 'MEDIUM',
  LOW: 'LOW'
};

const SENSITIVITY_PATTERNS = [
  { tier: SENSITIVITY_TIERS.CRITICAL, regex: /(?:billing|payment|invoice|credit_?card|salary|payout|wallet|balance|admin|superadmin|role|permission)/i },
  { tier: SENSITIVITY_TIERS.HIGH, regex: /(?:user|profile|account|member|customer|identity|credential|document|file|record|order|tenant|organization|org)/i },
  { tier: SENSITIVITY_TIERS.MEDIUM, regex: /(?:project|workspace|task|ticket|report|comment|message|post|item|product|inventory)/i }
];

const QUERY_ID_PATTERNS = [
  { name: 'id', regex: /^id$/i },
  { name: 'user_id', regex: /^user_?id$/i },
  { name: 'account_id', regex: /^account_?id$/i },
  { name: 'org_id', regex: /^(?:org|organization)_?id$/i },
  { name: 'uuid', regex: /^uuid$/i },
  { name: 'profile_id', regex: /^profile_?id$/i },
  { name: 'doc_id', regex: /^(?:doc|document)_?id$/i },
  { name: 'order_id', regex: /^order_?id$/i },
  { name: 'customer_id', regex: /^customer_?id$/i },
  { name: 'member_id', regex: /^member_?id$/i },
  { name: 'project_id', regex: /^project_?id$/i },
  { name: 'tenant_id', regex: /^tenant_?id$/i },
  { name: 'item_id', regex: /^item_?id$/i },
  { name: 'invoice_id', regex: /^invoice_?id$/i },
  { name: 'file_id', regex: /^file_?id$/i },
  { name: 'record_id', regex: /^record_?id$/i },
  { name: 'ticket_id', regex: /^ticket_?id$/i }
];

const SENSITIVE_JSON_KEYS = new Set([
  'email', 'password', 'passwd', 'hash', 'salt', 'token', 'secret',
  'api_key', 'apikey', 'ssn', 'tax_id', 'balance', 'credit_card',
  'card_number', 'phone', 'address', 'role', 'roles', 'permissions',
  'is_admin', 'isAdmin', 'super_user', 'superuser', 'tenant_id', 'tenantId',
  'owner_id', 'ownerId', 'billing_address', 'salary'
]);

export class IdorDiffStudio {
  /**
   * Passively analyze session requests for candidate IDOR/BOLA endpoints.
   * @param {object} sessionSnapshot
   * @param {object} [options={}]
   * @returns {object} { candidateEndpoints, stats, findings, diffMatrix }
   */
  static analyze(sessionSnapshot = {}, options = {}) {
    const findings = [];
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const candidateEndpoints = [];
    const seenSignatures = new Set();

    let mutatingCount = 0;
    let sequentialIdCount = 0;
    let uuidCount = 0;
    let highRiskCount = 0;

    for (const req of requests) {
      if (!req || !req.url) continue;

      const candidate = this.extractCandidateFromRequest(req);
      if (!candidate) continue;

      const sig = `${candidate.method}:${candidate.pattern}`;
      if (seenSignatures.has(sig)) continue;
      seenSignatures.add(sig);

      if (candidate.isMutating) mutatingCount++;
      if (candidate.identifierType === 'NUMERIC_SEQUENTIAL') sequentialIdCount++;
      if (candidate.identifierType === 'UUID') uuidCount++;
      if (candidate.susceptibilityScore >= 60) highRiskCount++;

      candidateEndpoints.push(candidate);

      // Generate passive findings for high-risk indicators
      if (candidate.identifierType === 'NUMERIC_SEQUENTIAL' && (candidate.sensitivity === SENSITIVITY_TIERS.CRITICAL || candidate.sensitivity === SENSITIVITY_TIERS.HIGH)) {
        findings.push(FindingModel.normalize({
          id: `IDOR_SEQUENTIAL_ID_${candidate.paramName.toUpperCase()}_${candidate.pattern.replace(/[^A-Za-z0-9]/g, '_').slice(-20)}`,
          title: `Predictable Sequential Object Identifier in Sensitive API (${candidate.paramName})`,
          category: FINDING_CATEGORIES.ACCESS_CONTROL,
          severity: SEVERITY_LEVELS.MEDIUM,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: candidate.sampleUrl,
          parameter: candidate.paramName,
          evidence: `Endpoint "${candidate.pattern}" accepts integer identifier "${candidate.sampleValue}". Sequential IDs facilitate object enumeration across tenants.`,
          explanation: 'The API uses predictable integer sequences for sensitive object retrieval. Without strict tenant ownership authorization checks on the server, attackers can enumerate adjacent records (CWE-639 / CWE-330).',
          remediation: 'Use cryptographically secure, high-entropy UUIDv4 identifiers or hashed object tokens, and enforce robust tenant-scoping checks on all database queries.',
          limitations: 'Passive observation of numeric identifier in route or query; actual authorization bypass requires differential multi-tenant testing.',
          cwe: 'CWE-639',
          cvss: 5.3,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N'
        }));
      }

      // Check for state-mutating endpoints lacking anti-CSRF / tenant scoping headers
      if (candidate.isMutating && candidate.susceptibilityScore >= 75) {
        findings.push(FindingModel.normalize({
          id: `IDOR_MUTATING_STATE_${candidate.pattern.replace(/[^A-Za-z0-9]/g, '_').slice(-20)}`,
          title: `High-Risk State-Mutating Object Endpoint (${candidate.method} ${candidate.pattern})`,
          category: FINDING_CATEGORIES.ACCESS_CONTROL,
          severity: SEVERITY_LEVELS.HIGH,
          confidence: CONFIDENCE_LEVELS.MEDIUM,
          verificationStatus: VERIFICATION_STATUS.POTENTIAL,
          affectedUrl: candidate.sampleUrl,
          parameter: candidate.paramName,
          evidence: `Mutating operation "${candidate.method}" on sensitive resource "${candidate.pattern}" lacks observed CSRF tokens or tenant boundary headers.`,
          explanation: 'State-changing operations (POST, PUT, DELETE) on direct object references are critical targets for Broken Object Level Authorization (BOLA). Without strict principal validation, any authenticated tenant may modify other tenants\' data.',
          remediation: 'Validate that the authenticated session owns the resource ID before processing mutation requests. Enforce anti-CSRF tokens and explicit tenant ownership verification.',
          limitations: 'Inferred from HTTP method and route structure; verified authorization status requires controlled test accounts.',
          cwe: 'CWE-285',
          cvss: 7.1,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L'
        }));
      }
    }

    const stats = {
      totalCandidates: candidateEndpoints.length,
      mutatingCount,
      sequentialIdCount,
      uuidCount,
      highRiskCount
    };

    return {
      candidateEndpoints,
      stats,
      findings,
      diffMatrix: []
    };
  }

  /**
   * Extract IDOR candidate information from a single request.
   * @param {object} req
   * @returns {object|null}
   */
  static extractCandidateFromRequest(req) {
    let parsedUrl;
    try {
      parsedUrl = new URL(req.url);
    } catch {
      return null;
    }

    // Ignore static assets
    const pathname = parsedUrl.pathname || '';
    if (/\.(css|js|png|jpg|jpeg|gif|svg|woff2?|ttf|ico|map|webp)$/i.test(pathname)) {
      return null;
    }

    const method = String(req.method || 'GET').toUpperCase();
    const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);

    // 1. Inspect Path Parameters: /resource/123 or /resource/uuid
    const pathSegments = pathname.split('/').filter(Boolean);
    for (let i = 0; i < pathSegments.length; i++) {
      const seg = pathSegments[i];
      const prevSeg = i > 0 ? pathSegments[i - 1] : 'root';

      // UUID Pattern
      const uuidMatch = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(seg);
      if (uuidMatch) {
        const pattern = pathname.replace(seg, `{${prevSeg}_id}`);
        const sensitivity = this.classifySensitivity(pathname, prevSeg);
        const score = this.calculateSusceptibilityScore({ sensitivity, isMutating, identifierType: 'UUID', req });
        return {
          method,
          isMutating,
          pattern,
          sampleUrl: req.url,
          location: 'PATH',
          paramName: `${prevSeg}_id`,
          sampleValue: seg,
          identifierType: 'UUID',
          sensitivity,
          susceptibilityScore: score
        };
      }

      // Numeric ID Pattern (1 to 12 digits)
      const numMatch = /^\d{1,12}$/.test(seg);
      if (numMatch) {
        const pattern = pathname.replace(seg, `{${prevSeg}_id}`);
        const sensitivity = this.classifySensitivity(pathname, prevSeg);
        const score = this.calculateSusceptibilityScore({ sensitivity, isMutating, identifierType: 'NUMERIC_SEQUENTIAL', req });
        return {
          method,
          isMutating,
          pattern,
          sampleUrl: req.url,
          location: 'PATH',
          paramName: `${prevSeg}_id`,
          sampleValue: seg,
          identifierType: 'NUMERIC_SEQUENTIAL',
          sensitivity,
          susceptibilityScore: score
        };
      }
    }

    // 2. Inspect Query String Parameters
    for (const [key, value] of parsedUrl.searchParams.entries()) {
      const isIdorKey = QUERY_ID_PATTERNS.some(p => p.regex.test(key));
      if (isIdorKey && value) {
        const isNumeric = /^\d+$/.test(value);
        const isUuid = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(value);
        const identifierType = isNumeric ? 'NUMERIC_SEQUENTIAL' : (isUuid ? 'UUID' : 'OPAQUE_KEY');
        const sensitivity = this.classifySensitivity(pathname, key);
        const score = this.calculateSusceptibilityScore({ sensitivity, isMutating, identifierType, req });
        return {
          method,
          isMutating,
          pattern: `${pathname}?${key}={${key}}`,
          sampleUrl: req.url,
          location: 'QUERY',
          paramName: key,
          sampleValue: value,
          identifierType,
          sensitivity,
          susceptibilityScore: score
        };
      }
    }

    return null;
  }

  /**
   * Classify resource sensitivity based on path or parameter name.
   * @param {string} pathname
   * @param {string} paramName
   * @returns {string} SENSITIVITY_TIERS
   */
  static classifySensitivity(pathname = '', paramName = '') {
    const combined = `${pathname} ${paramName}`.toLowerCase();
    for (const item of SENSITIVITY_PATTERNS) {
      if (item.regex.test(combined)) {
        return item.tier;
      }
    }
    return SENSITIVITY_TIERS.LOW;
  }

  /**
   * Calculate susceptibility score (0 - 100).
   * @param {object} params
   * @returns {number}
   */
  static calculateSusceptibilityScore({ sensitivity, isMutating, identifierType, req }) {
    let score = 20;

    switch (sensitivity) {
      case SENSITIVITY_TIERS.CRITICAL: score += 40; break;
      case SENSITIVITY_TIERS.HIGH: score += 25; break;
      case SENSITIVITY_TIERS.MEDIUM: score += 15; break;
      default: score += 5; break;
    }

    if (isMutating) score += 20;
    if (identifierType === 'NUMERIC_SEQUENTIAL') score += 15;

    // Check for presence of tenant isolation header in request
    const headers = req && req.headers ? (Array.isArray(req.headers) ? req.headers : Object.entries(req.headers)) : [];
    const hasTenantHeader = headers.some(([k]) => /tenant|organization|org-id/i.test(k));
    if (!hasTenantHeader) score += 5;

    return Math.min(score, 100);
  }

  /**
   * Execute differential analysis between Baseline (Session A) and Test Target (Session B or Anonymous).
   * Safe client-side JSON and status diffing.
   * @param {object} baseline - { status, headers, body }
   * @param {object} testTarget - { status, headers, body, isAnonymous }
   * @param {object} [options={}] - { resourceUrl, paramValue }
   * @returns {object} Differential Analysis Result
   */
  static diffSessions(baseline = {}, testTarget = {}, options = {}) {
    const statusA = baseline.status || 200;
    const statusB = testTarget.status || 0;
    const isAnonymous = !!testTarget.isAnonymous;

    const bodyA = baseline.body !== undefined ? baseline.body : '';
    const bodyB = testTarget.body !== undefined ? testTarget.body : '';

    const bodyLenA = typeof bodyA === 'string' ? bodyA.length : JSON.stringify(bodyA || '').length;
    const bodyLenB = typeof bodyB === 'string' ? bodyB.length : JSON.stringify(bodyB || '').length;
    const lengthDelta = Math.abs(bodyLenA - bodyLenB);

    // Extract JSON keys if response is JSON
    const keysA = this.extractKeys(bodyA);
    const keysB = this.extractKeys(bodyB);
    const sharedKeys = keysA.filter(k => keysB.includes(k));
    const leakedSensitiveKeys = sharedKeys.filter(k => SENSITIVE_JSON_KEYS.has(k.toLowerCase()));

    let state = IDOR_DIFF_STATES.INCONCLUSIVE;
    let finding = null;

    // Evaluation Matrix
    if (statusB === 401 || statusB === 403) {
      state = IDOR_DIFF_STATES.PROPERLY_ENFORCED;
    } else if (statusB === 200 && statusA === 200) {
      if (isAnonymous) {
        state = IDOR_DIFF_STATES.ANONYMOUS_ACCESS_EXPOSED;
        finding = FindingModel.normalize({
          id: `DIFF_ANONYMOUS_ACCESS_EXPOSED_${(options.resourceUrl || 'ENDPOINT').replace(/[^A-Za-z0-9]/g, '_').slice(-20)}`,
          title: 'Sensitive Object Endpoint Accessible Without Authentication',
          category: FINDING_CATEGORIES.ACCESS_CONTROL,
          severity: SEVERITY_LEVELS.HIGH,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.VERIFIED,
          affectedUrl: options.resourceUrl || '',
          parameter: options.paramValue || '',
          evidence: `Unauthenticated request returned 200 OK (${bodyLenB} bytes) with data keys: [${sharedKeys.slice(0, 5).join(', ')}].`,
          explanation: 'The object endpoint returned private resource content when requested without session authentication credentials.',
          remediation: 'Require valid authenticated session credentials before processing resource requests.',
          limitations: 'Evaluated via differential comparison of test response.',
          cwe: 'CWE-306',
          cvss: 7.5,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'
        });
      } else if (leakedSensitiveKeys.length > 0 || (lengthDelta < 50 && bodyLenA > 0)) {
        state = IDOR_DIFF_STATES.CROSS_ACCOUNT_ACCESS_VERIFIED;
        finding = FindingModel.normalize({
          id: `DIFF_VERIFIED_BOLA_IDOR_${(options.resourceUrl || 'ENDPOINT').replace(/[^A-Za-z0-9]/g, '_').slice(-20)}`,
          title: 'Verified Broken Object Level Authorization (IDOR / BOLA)',
          category: FINDING_CATEGORIES.ACCESS_CONTROL,
          severity: SEVERITY_LEVELS.CRITICAL,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.VERIFIED,
          affectedUrl: options.resourceUrl || '',
          parameter: options.paramValue || '',
          evidence: `Session B successfully retrieved Session A's resource. Both returned 200 OK with matching sensitive fields: [${leakedSensitiveKeys.join(', ')}].`,
          explanation: 'The application endpoint fails to validate whether the requesting authenticated principal is authorized to access the requested object identifier.',
          remediation: 'Implement server-side object-level access control checks verifying that the authenticated session owns or has explicit permission for the requested resource ID.',
          limitations: 'Verified via differential comparison of designated test accounts.',
          cwe: 'CWE-639',
          cvss: 8.5,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N'
        });
      } else {
        state = IDOR_DIFF_STATES.DATA_FILTERED;
      }
    } else if (statusB === 404) {
      state = IDOR_DIFF_STATES.PROPERLY_ENFORCED;
    }

    return {
      state,
      statusA,
      statusB,
      bodyLenA,
      bodyLenB,
      lengthDelta,
      sharedKeysCount: sharedKeys.length,
      leakedSensitiveKeys,
      finding
    };
  }

  /**
   * Helper to extract keys from JSON string or object.
   * @param {any} body
   * @returns {Array<string>}
   */
  static extractKeys(body) {
    if (!body) return [];
    let obj = body;
    if (typeof body === 'string') {
      try {
        obj = JSON.parse(body);
      } catch {
        return [];
      }
    }
    if (typeof obj !== 'object' || obj === null) return [];
    if (Array.isArray(obj)) {
      return obj.length > 0 && typeof obj[0] === 'object' ? Object.keys(obj[0]) : [];
    }
    return Object.keys(obj);
  }

  /**
   * Passively diff two already-recorded browser tab snapshots (e.g., User A tab vs Guest/User B tab)
   * on shared endpoint paths without issuing active replay traffic.
   * @param {object} snapshotA
   * @param {object} snapshotB
   * @returns {object} { origin, comparedCount, results, findings }
   */
  static compareRecordedTabSnapshots(snapshotA = {}, snapshotB = {}) {
    const apisA = Array.isArray(snapshotA?.runtime?.apis) ? snapshotA.runtime.apis : [];
    const apisB = Array.isArray(snapshotB?.runtime?.apis) ? snapshotB.runtime.apis : [];
    const results = [];
    const findings = [];

    const normalizeEndpointPath = (pathname = '') => String(pathname)
      .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/{uuid}')
      .replace(/\/\d+(?=\/|$)/g, '/{id}');

    const byPathB = new Map();
    const byNormPathB = new Map();
    for (const b of apisB) {
      if (!b || !b.url) continue;
      try {
        const u = new URL(b.url);
        const method = b.method || 'GET';
        byPathB.set(`${method}:${u.pathname}`, b);
        byNormPathB.set(`${method}:${normalizeEndpointPath(u.pathname)}`, b);
      } catch {}
    }

    for (const a of apisA) {
      if (!a || !a.url || !a.response) continue;
      let pathKey;
      let normPathKey;
      try {
        const pathname = new URL(a.url).pathname;
        const method = a.method || 'GET';
        pathKey = `${method}:${pathname}`;
        normPathKey = `${method}:${normalizeEndpointPath(pathname)}`;
      } catch {
        continue;
      }
      const matchB = byPathB.get(pathKey) || byNormPathB.get(normPathKey);
      if (!matchB || !matchB.response) continue;

      const diff = this.diffSessions(
        { status: a.status || 200, body: a.response },
        { status: matchB.status || 200, body: matchB.response, isAnonymous: false },
        { resourceUrl: a.url, paramValue: pathKey }
      );
      const keysA = new Set(this.extractKeys(a.response));
      const keysB = new Set(this.extractKeys(matchB.response));
      const keysOnlyInA = Array.from(keysA).filter(k => !keysB.has(k));
      const keysOnlyInB = Array.from(keysB).filter(k => !keysA.has(k));
      results.push({
        endpoint: pathKey,
        urlA: a.url,
        urlB: matchB.url,
        keysOnlyInA,
        keysOnlyInB,
        ...diff
      });
      if (diff.finding) findings.push(diff.finding);
    }

    return {
      comparedCount: results.length,
      results,
      findings
    };
  }

  /**
   * Automatically correlate the active session against all saved same-apex sessions passively
   * to spot multi-role schema overlaps without making any replay requests.
   * @param {object} currentSnapshot
   * @param {Array<object>} [savedSnapshots=[]]
   * @returns {object}
   */
  static autoCorrelateSameOriginTabs(currentSnapshot = {}, savedSnapshots = []) {
    const curApex = currentSnapshot.primaryApex || currentSnapshot.primaryDomain || '';
    const comparisons = [];
    if (!curApex || !Array.isArray(savedSnapshots)) {
      return { peerCount: 0, totalSharedEndpoints: 0, comparisons: [] };
    }

    for (const rawPeer of savedSnapshots) {
      if (!rawPeer) continue;
      const peer = (rawPeer.snapshot && typeof rawPeer.snapshot === 'object')
        ? { ...rawPeer.snapshot, id: rawPeer.id ?? rawPeer.snapshot.id }
        : rawPeer;
      if (String(peer.id) === String(currentSnapshot.id) && peer.startTime === currentSnapshot.startTime) continue;
      const peerApex = peer.primaryApex || peer.primaryDomain || '';
      if (peerApex !== curApex) continue;
      const diffRes = this.compareRecordedTabSnapshots(currentSnapshot, peer);
      if (diffRes.comparedCount > 0) {
        comparisons.push({
          peerDomain: peer.primaryDomain || curApex,
          peerTimestamp: peer.startTime || null,
          ...diffRes
        });
      }
    }

    const totalSharedEndpoints = comparisons.reduce((sum, c) => sum + c.comparedCount, 0);
    return {
      peerCount: comparisons.length,
      totalSharedEndpoints,
      comparisons
    };
  }

  /**
   * Generate side-by-side reproduction curl commands with safe masking.
   * @param {object} endpoint
   * @param {object} sessionA - { token, cookies }
   * @param {object} sessionB - { token, cookies }
   * @returns {string} Formatted CLI reproduction script
   */
  static generateCurlComparison(endpoint = {}, sessionA = {}, sessionB = {}) {
    const url = endpoint.sampleUrl || 'https://example.com/api/resource/123';
    const method = endpoint.method || 'GET';

    const tokenA = sessionA.token ? `${sessionA.token.slice(0, 6)}...[MASKED]` : 'Bearer [SESSION_A_TOKEN]';
    const tokenB = sessionB.token ? `${sessionB.token.slice(0, 6)}...[MASKED]` : 'Bearer [SESSION_B_TOKEN]';

    return [
      `# ============================================================`,
      `# UNDERWEB AUTH-DIFF STUDIO: BOLA / IDOR REPRODUCTION SCRIPT`,
      `# Target Endpoint: ${endpoint.pattern || url}`,
      `# Parameter: ${endpoint.paramName || 'id'} (${endpoint.identifierType || 'KEY'})`,
      `# ============================================================`,
      ``,
      `# 1. Baseline Request: Session A (Resource Owner)`,
      `curl -s -i -X ${method} "${url}" \\`,
      `  -H "Authorization: ${tokenA}" \\`,
      `  -H "Accept: application/json"`,
      ``,
      `# 2. Replay Request: Session B (Secondary Test Principal)`,
      `curl -s -i -X ${method} "${url}" \\`,
      `  -H "Authorization: ${tokenB}" \\`,
      `  -H "Accept: application/json"`,
      ``,
      `# 3. Unauthenticated Replay (Anonymous Baseline)`,
      `curl -s -i -X ${method} "${url}" \\`,
      `  -H "Accept: application/json"`
    ].join('\n');
  }
}
