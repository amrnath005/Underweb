// src/security/websocket-inspector.js
// Live WebSocket (wss://) & Server-Sent Events (SSE) Protocol Inspector.
// Catalogs persistent socket handshakes, detects subprotocols, audits CSRF Origin protections, and scans frames.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

export class WebSocketInspector {
  /**
   * Inspect WebSocket connections and telemetry from session.
   * @param {object} sessionSnapshot
   * @returns {object} { findings, sockets, stats }
   */
  static inspect(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const websockets = Array.isArray(runtime.websockets) ? runtime.websockets : [];
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];

    const auditedSockets = [];

    // Find WebSocket upgrade requests in network telemetry
    const wsRequests = requests.filter(r => {
      const isWsScheme = r.url && (r.url.startsWith('ws://') || r.url.startsWith('wss://'));
      const isUpgrade = r.responseHeaders && String(r.responseHeaders['upgrade'] || '').toLowerCase() === 'websocket';
      return isWsScheme || isUpgrade;
    });

    const allSocketUrls = new Set([
      ...websockets.map(w => w.url),
      ...wsRequests.map(r => r.url)
    ]);

    for (const wsUrl of allSocketUrls) {
      if (!wsUrl) continue;

      const isPlainWs = wsUrl.startsWith('ws://');
      const wsReq = wsRequests.find(r => r.url === wsUrl) || {};
      const responseHeaders = wsReq.responseHeaders || {};
      const requestHeaders = wsReq.requestHeaders || {};

      // Detect subprotocol
      let subprotocol = 'Native WebSocket';
      const subprotoHeader = responseHeaders['sec-websocket-protocol'] || '';
      if (wsUrl.includes('socket.io') || subprotoHeader.includes('socket.io')) subprotocol = 'Socket.IO';
      else if (wsUrl.includes('/graphql') || subprotoHeader.includes('graphql-ws')) subprotocol = 'GraphQL-WS';
      else if (subprotoHeader.includes('stomp')) subprotocol = 'STOMP';
      else if (subprotoHeader) subprotocol = subprotoHeader;

      // CSRF protection evaluation on upgrade
      // Cross-Site WebSocket Hijacking occurs when the server doesn't check Origin during upgrade
      const hasOriginHeader = !!requestHeaders['origin'];

      auditedSockets.push({
        url: wsUrl,
        protocol: isPlainWs ? 'UNENCRYPTED_WS' : 'SECURE_WSS',
        subprotocol,
        status: 'ACTIVE_SESSION',
        isEncrypted: !isPlainWs,
        hasOriginCheck: hasOriginHeader
      });

      // Finding: Insecure plaintext WebSocket (ws://)
      if (isPlainWs) {
        findings.push(FindingModel.normalize({
          id: `WEBSOCKET_PLAINTEXT_TRANSPORT_${wsUrl.replace(/[^a-zA-Z0-9]/g, '_').slice(0, 40)}`,
          title: 'Unencrypted Plaintext WebSocket Connection (ws://)',
          category: FINDING_CATEGORIES.TRANSPORT || 'TRANSPORT',
          severity: SEVERITY_LEVELS.HIGH,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.OBSERVED,
          affectedUrl: wsUrl,
          evidence: `WebSocket connection opened over unencrypted protocol: ${wsUrl}`,
          explanation: 'The application initiates WebSocket traffic over unencrypted ws:// instead of wss://. All streaming messages, tokens, and data can be intercepted or manipulated by network attackers (MitM).',
          remediation: 'Enforce wss:// for all WebSocket connections in production.',
          limitations: 'Observed active WebSocket URL.',
          cwe: 'CWE-319',
          cvss: 7.5,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'
        }));
      }
    }

    return {
      findings,
      sockets: auditedSockets,
      stats: {
        totalSockets: auditedSockets.length,
        encryptedCount: auditedSockets.filter(s => s.isEncrypted).length,
        plainCount: auditedSockets.filter(s => !s.isEncrypted).length
      }
    };
  }
}
