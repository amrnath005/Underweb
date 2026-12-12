// tests/extended-reconnaissance.test.js
// Automated test suite for Extended Reconnaissance Suite (Panels 07 to 12).

import { OpenApiGenerator } from '../src/security/openapi-generator.js';
import { GraphqlHarvester } from '../src/security/graphql-harvester.js';
import { SriAuditor } from '../src/security/sri-auditor.js';
import { WebSocketInspector } from '../src/security/websocket-inspector.js';
import { StorageTokenAuditor } from '../src/security/storage-token-auditor.js';
import { IsolationMatrixAuditor } from '../src/security/isolation-matrix-auditor.js';

export function runExtendedReconTests(suite, assert) {
  suite('Extended Reconnaissance Suite (Panels 07 to 12)', () => {
    // 1. OpenAPI 3.1 & REST API Schema Generator
    const apiSession = {
      url: 'https://api.target.com/',
      requests: [
        {
          url: 'https://api.target.com/v1/users/42?include=profile',
          method: 'GET',
          type: 'fetch',
          status: 200,
          responseHeaders: { 'content-type': 'application/json' }
        },
        {
          url: 'https://api.target.com/v1/users/42',
          method: 'PUT',
          type: 'fetch',
          status: 204,
          responseHeaders: { 'content-type': 'application/json' }
        }
      ]
    };
    const openApi = OpenApiGenerator.generate(apiSession);
    assert(openApi.spec.openapi === '3.1.0', 'Generates OpenAPI 3.1.0 specification');
    assert(openApi.stats.endpointCount === 1, 'Templates dynamic numeric IDs to /v1/users/{id_2}');
    assert(openApi.spec.paths['/v1/users/{id_2}'] !== undefined, 'Contains templated path');
    assert(openApi.spec.paths['/v1/users/{id_2}'].get !== undefined, 'Contains GET operation');
    assert(openApi.spec.paths['/v1/users/{id_2}'].put !== undefined, 'Contains PUT operation');
    assert(openApi.yaml.includes('openapi: "3.1.0"'), 'Produces valid YAML export');

    // 2. GraphQL Harvester
    const gqlRequests = [
      {
        url: 'https://target.com/graphql',
        method: 'POST',
        postData: JSON.stringify({
          query: 'query GetUserProfile($id: ID!) { user(id: $id) { id name email } }',
          operationName: 'GetUserProfile',
          variables: { id: '123' }
        })
      },
      {
        url: 'https://target.com/graphql',
        method: 'POST',
        postData: JSON.stringify({
          query: 'mutation UpdateStatus { updateStatus(online: true) { success } }',
          operationName: 'UpdateStatus'
        })
      }
    ];
    const gql = GraphqlHarvester.harvest(gqlRequests);
    assert(gql.stats.totalOperations === 2, 'Harvests 2 GraphQL operations');
    assert(gql.stats.queriesCount === 1, 'Catalogs 1 query');
    assert(gql.stats.mutationsCount === 1, 'Catalogs 1 mutation');
    assert(gql.operations[0].name === 'GetUserProfile', 'Extracts operation name');
    assert(gql.operations[0].variables.includes('id'), 'Extracts query variable');

    // 3. Subresource Integrity (SRI) Auditor
    const sriSession = {
      url: 'https://target.com/',
      runtime: {
        domMetrics: {
          scripts: [
            { src: 'https://target.com/app.js' },
            { src: 'https://cdn.thirdparty.com/lib.js', integrity: null },
            { src: 'https://cdn.trusted.com/secure.js', integrity: 'sha384-abc123def456' }
          ],
          stylesheets: []
        }
      }
    };
    const sri = SriAuditor.audit(sriSession);
    assert(sri.stats.totalAudited === 3, 'Audited 3 scripts');
    assert(sri.stats.missingSriThirdPartyCount === 1, 'Flags 1 third-party script missing SRI');
    const sriFinding = sri.findings.find(f => f.id.includes('SRI_MISSING_THIRD_PARTY_SCRIPT'));
    assert(sriFinding !== undefined, 'Emits SRI supply chain finding');
    assert(sriFinding.cwe === 'CWE-353', 'Maps to CWE-353');

    // 4. WebSocket & Real-Time Protocol Inspector
    const wsSession = {
      url: 'https://target.com/',
      runtime: {
        websockets: [
          { url: 'wss://target.com/socket.io/?EIO=4', timestamp: Date.now() },
          { url: 'ws://insecure.target.com/chat', timestamp: Date.now() }
        ]
      },
      requests: []
    };
    const ws = WebSocketInspector.inspect(wsSession);
    assert(ws.stats.totalSockets === 2, 'Inspects 2 sockets');
    assert(ws.stats.encryptedCount === 1, 'Identifies 1 encrypted socket');
    assert(ws.stats.plainCount === 1, 'Identifies 1 plain socket');
    const plainFinding = ws.findings.find(f => f.id.includes('WEBSOCKET_PLAINTEXT_TRANSPORT'));
    assert(plainFinding !== undefined, 'Flags unencrypted ws:// connection');
    assert(plainFinding.cwe === 'CWE-319', 'Maps to CWE-319');

    // 5. Client-Side Storage & Token Integrity Auditor
    const storageSession = {
      url: 'https://target.com/',
      runtime: {
        storage: {
          localStorageKeys: ['theme', 'api_key', 'user_password', 'preferences']
        }
      }
    };
    const mockJwtCookies = [
      {
        name: 'auth_jwt',
        // Insecure alg: none JWT
        value: btoa(JSON.stringify({ alg: 'none', typ: 'JWT' })) + '.' + btoa(JSON.stringify({ sub: 'admin', exp: Math.floor(Date.now() / 1000) + 3600 })) + '.'
      }
    ];
    const storageAudit = StorageTokenAuditor.audit(storageSession, mockJwtCookies);
    assert(storageAudit.stats.sensitiveKeysCount === 2, 'Flags 2 sensitive keys in localStorage');
    const passFinding = storageAudit.findings.find(f => f.id.includes('STORAGE_SENSITIVE_KEY_USER_PASSWORD'));
    assert(passFinding !== undefined, 'Flags user_password in localStorage');
    const noneFinding = storageAudit.findings.find(f => f.id.includes('JWT_INSECURE_ALGORITHM_NONE'));
    assert(noneFinding !== undefined, 'Flags alg: none JWT token');
    assert(noneFinding.severity === 'CRITICAL', 'Assigns CRITICAL to unsigned JWT');

    // 6. Origin Isolation & CORS Defense Matrix
    const isoSession = {
      url: 'https://target.com/',
      requests: [
        {
          type: 'main_frame',
          responseHeaders: {
            'cross-origin-opener-policy': 'same-origin',
            'cross-origin-embedder-policy': 'require-corp'
          }
        },
        {
          url: 'https://api.target.com/data',
          responseHeaders: {
            'access-control-allow-origin': 'null',
            'access-control-allow-credentials': 'true'
          }
        }
      ]
    };
    const iso = IsolationMatrixAuditor.audit(isoSession);
    assert(iso.isolation.isFullyIsolated === true, 'Confirms complete COOP + COEP cross-origin isolation');
    const nullCorsFinding = iso.findings.find(f => f.id.includes('CORS_NULL_ORIGIN_ALLOWED'));
    assert(nullCorsFinding !== undefined, 'Flags CORS policy allowing null origin');
    assert(nullCorsFinding.cwe === 'CWE-346', 'Maps to CWE-346');
  });
}
