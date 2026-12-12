// src/security/click-causal-tracer.js
// User-Action-to-API Causal Tracer.
// Unique browser-native capability: correlates UI click/interaction events with
// network API requests, DOM sinks, and postMessage dispatches within a 1000ms window.

export class ClickCausalTracer {
  /**
   * Correlate user interaction logs with network requests and runtime sinks.
   * @param {object} sessionSnapshot
   * @param {object} [idorReport={}]
   * @returns {object} { chains, stats }
   */
  static trace(sessionSnapshot = {}, idorReport = {}) {
    const interactions = Array.isArray(sessionSnapshot.interactionLogs) ? sessionSnapshot.interactionLogs : [];
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const runtime = sessionSnapshot.runtime || {};
    const domSinks = Array.isArray(runtime.domSinks) ? runtime.domSinks : [];
    const idorPatterns = new Set(
      (idorReport && Array.isArray(idorReport.candidateEndpoints) ? idorReport.candidateEndpoints : [])
        .map(c => c.sampleUrl)
    );

    const chains = [];
    let totalCorrelatedApis = 0;

    for (const evt of interactions) {
      if (!evt || !evt.timestamp) continue;
      const t0 = evt.timestamp;
      const t1 = t0 + 1000;

      const triggeredApis = requests.filter(r => {
        if (!r || !r.url) return false;
        const ts = r.timeStamp || r.timestamp || 0;
        const isApiLike = r.type === 'xmlhttprequest' || r.type === 'fetch' || /\/(api|graphql|v\d+)\b/i.test(r.url);
        return isApiLike && ts >= t0 && ts <= t1;
      });

      const triggeredSinks = domSinks.filter(s => s && s.timestamp >= t0 && s.timestamp <= t1);

      if (triggeredApis.length === 0 && triggeredSinks.length === 0) continue;

      totalCorrelatedApis += triggeredApis.length;
      const hasIdorCandidate = triggeredApis.some(a => idorPatterns.has(a.url));
      const hasMutatingApi = triggeredApis.some(a => ['POST', 'PUT', 'PATCH', 'DELETE'].includes(String(a.method || '').toUpperCase()));

      const targetMeta = evt.target || {};
      const label = evt.label || evt.text || targetMeta.text || targetMeta.id || evt.selector || targetMeta.tagName || evt.tag || 'UI Interaction';
      const selector = evt.selector || (targetMeta.id ? `#${targetMeta.id}` : targetMeta.tagName) || evt.tag || 'element';

      chains.push({
        timestamp: t0,
        actionLabel: label,
        selector,
        apis: triggeredApis.slice(0, 10).map(a => ({
          method: String(a.method || 'GET').toUpperCase(),
          url: a.url,
          isIdorCandidate: idorPatterns.has(a.url)
        })),
        sinksCount: triggeredSinks.length,
        riskTag: hasIdorCandidate ? 'IDOR_SURFACE' : (hasMutatingApi ? 'STATE_MUTATION' : 'READ_FLOW')
      });
    }

    return {
      chains: chains.slice(0, 40),
      stats: {
        interactionsCount: interactions.length,
        causalChainsCount: chains.length,
        correlatedApisCount: totalCorrelatedApis
      }
    };
  }
}
