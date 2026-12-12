// tests/idor-diff-studio.test.js
// Automated test suite for Authorization & IDOR Differential Analysis Studio (Panel 13).

import { IdorDiffStudio, IDOR_DIFF_STATES, SENSITIVITY_TIERS } from '../src/security/idor-diff-studio.js';

export function runIdorDiffStudioTests(suite, assert) {
  suite('Authorization & IDOR State-Diff Studio (Panel 13)', () => {
    // 1. Candidate Endpoint Extraction & Path Parsing
    const testSession = {
      url: 'https://app.target.com/dashboard',
      requests: [
        {
          url: 'https://app.target.com/api/v1/users/42/profile',
          method: 'GET',
          type: 'fetch',
          status: 200,
          responseHeaders: { 'content-type': 'application/json' }
        },
        {
          url: 'https://app.target.com/api/v1/projects/8f3a173d-d826-4f9b-bbf9-2e2456e22564/settings',
          method: 'PUT',
          type: 'fetch',
          status: 200,
          responseHeaders: { 'content-type': 'application/json' }
        },
        {
          url: 'https://app.target.com/api/billing/invoices?account_id=9876',
          method: 'GET',
          type: 'fetch',
          status: 200,
          responseHeaders: { 'content-type': 'application/json' }
        },
        {
          url: 'https://app.target.com/assets/logo.png',
          method: 'GET',
          type: 'image',
          status: 200
        }
      ]
    };

    const analysis = IdorDiffStudio.analyze(testSession);
    assert(analysis.candidateEndpoints.length === 3, 'Harvested 3 candidate IDOR endpoints (ignoring static assets)');
    assert(analysis.stats.totalCandidates === 3, 'Total candidate stat is 3');
    assert(analysis.stats.mutatingCount === 1, 'Identified 1 mutating operation (PUT)');
    assert(analysis.stats.sequentialIdCount === 2, 'Identified 2 sequential numeric IDs');
    assert(analysis.stats.uuidCount === 1, 'Identified 1 UUID identifier');

    // Test Path Numeric Extraction
    const userEndpoint = analysis.candidateEndpoints.find(c => c.sampleValue === '42');
    assert(userEndpoint !== undefined, 'Found numeric user endpoint');
    assert(userEndpoint.paramName === 'users_id', 'Extracted paramName users_id from preceding path segment');
    assert(userEndpoint.identifierType === 'NUMERIC_SEQUENTIAL', 'Classified 42 as NUMERIC_SEQUENTIAL');
    assert(userEndpoint.sensitivity === SENSITIVITY_TIERS.HIGH, 'Classified /users/ as HIGH sensitivity');

    // Test UUID Extraction
    const uuidEndpoint = analysis.candidateEndpoints.find(c => c.identifierType === 'UUID');
    assert(uuidEndpoint !== undefined, 'Found UUID project endpoint');
    assert(uuidEndpoint.paramName === 'projects_id', 'Extracted paramName projects_id');
    assert(uuidEndpoint.isMutating === true, 'Flagged PUT operation as mutating');

    // Test Query Parameter Extraction
    const queryEndpoint = analysis.candidateEndpoints.find(c => c.location === 'QUERY');
    assert(queryEndpoint !== undefined, 'Found query-based IDOR endpoint');
    assert(queryEndpoint.paramName === 'account_id', 'Extracted query parameter account_id');
    assert(queryEndpoint.sensitivity === SENSITIVITY_TIERS.CRITICAL, 'Classified billing invoice query as CRITICAL sensitivity');

    // 2. Passive Finding Generation & 7-Property Contract
    assert(analysis.findings.length > 0, 'Emitted passive findings for high-risk endpoints');
    const seqFinding = analysis.findings.find(f => f.id.includes('IDOR_SEQUENTIAL_ID'));
    assert(seqFinding !== undefined, 'Generated sequential ID risk finding');
    assert(seqFinding.category === 'ACCESS_CONTROL', 'Category is ACCESS_CONTROL');
    assert(seqFinding.cwe === 'CWE-639', 'Mapped to CWE-639');
    assert(seqFinding.title !== undefined, 'Finding has title');
    assert(seqFinding.severity !== undefined, 'Finding has severity');
    assert(seqFinding.evidence !== undefined, 'Finding has evidence');
    assert(seqFinding.confidence !== undefined, 'Finding has confidence');
    assert(seqFinding.explanation !== undefined, 'Finding has explanation');
    assert(seqFinding.remediation !== undefined, 'Finding has remediation');
    assert(seqFinding.limitations !== undefined, 'Finding has limitations');

    // 3. Dual-Session Differential Analysis
    // A: Proper Restriction (403 Forbidden)
    const diffRestricted = IdorDiffStudio.diffSessions(
      { status: 200, body: JSON.stringify({ id: 42, email: 'owner@tenant.com', balance: 5000 }) },
      { status: 403, body: JSON.stringify({ error: 'Access Denied' }) }
    );
    assert(diffRestricted.state === IDOR_DIFF_STATES.PROPERLY_ENFORCED, '403 Forbidden classified as PROPERLY_ENFORCED');
    assert(diffRestricted.finding === null, 'No vulnerability finding on properly restricted endpoint');

    // B: Verified IDOR / BOLA Leak (Session B gets 200 with sensitive keys)
    const diffLeak = IdorDiffStudio.diffSessions(
      { status: 200, body: JSON.stringify({ id: 42, email: 'owner@tenant.com', balance: 5000 }) },
      { status: 200, body: JSON.stringify({ id: 42, email: 'owner@tenant.com', balance: 5000 }) },
      { resourceUrl: 'https://app.target.com/api/v1/users/42', paramValue: '42' }
    );
    assert(diffLeak.state === IDOR_DIFF_STATES.CROSS_ACCOUNT_ACCESS_VERIFIED, 'Classified matching 200 with private keys as CROSS_ACCOUNT_ACCESS_VERIFIED');
    assert(diffLeak.leakedSensitiveKeys.includes('email'), 'Identified email as leaked sensitive key');
    assert(diffLeak.leakedSensitiveKeys.includes('balance'), 'Identified balance as leaked sensitive key');
    assert(diffLeak.finding !== null, 'Generated confirmed BOLA finding');
    assert(diffLeak.finding.severity === 'CRITICAL', 'Confirmed BOLA assigns CRITICAL severity');
    assert(diffLeak.finding.cvss === 8.5, 'Confirmed BOLA assigns CVSS 8.5');

    // C: Anonymous Access Exposed
    const diffAnon = IdorDiffStudio.diffSessions(
      { status: 200, body: JSON.stringify({ id: 42, email: 'owner@tenant.com' }) },
      { status: 200, body: JSON.stringify({ id: 42, email: 'owner@tenant.com' }), isAnonymous: true },
      { resourceUrl: 'https://app.target.com/api/v1/users/42', paramValue: '42' }
    );
    assert(diffAnon.state === IDOR_DIFF_STATES.ANONYMOUS_ACCESS_EXPOSED, 'Classified unauthenticated 200 as ANONYMOUS_ACCESS_EXPOSED');
    assert(diffAnon.finding !== null, 'Generated unauthenticated access finding');
    assert(diffAnon.finding.cwe === 'CWE-306', 'Mapped to CWE-306');

    // 4. Curl Reproduction Generator
    const curl = IdorDiffStudio.generateCurlComparison(userEndpoint, { token: 'eyJhGciOiJIUzI1Ni...' }, { token: 'eyJbGciOiJIUzI1Ni...' });
    assert(curl.includes('curl -s -i'), 'Generates valid curl commands');
    assert(curl.includes('[MASKED]'), 'Masks secret tokens by default');
    assert(curl.includes('# 1. Baseline Request: Session A'), 'Contains Baseline Session A block');
    assert(curl.includes('# 2. Replay Request: Session B'), 'Contains Replay Session B block');
  });
}
