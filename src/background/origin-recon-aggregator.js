// src/background/origin-recon-aggregator.js
// Multi-Page Origin Reconnaissance Accumulator.
// Preserves previously captured APIs, requests, discovered JS routes, manifests, and security headers
// across full-page navigations on the same apex/origin so reconnaissance never resets to zero on click.

export class OriginReconAggregator {
  /**
   * Merge prior same-origin TabSession snapshot telemetry into a newly created TabSession.
   * @param {import('./session-manager.js').TabSession} nextSession
   * @param {object} prevSnapshot
   */
  static mergeSnapshotIntoSession(nextSession, prevSnapshot) {
    if (!nextSession || !prevSnapshot) return;

    // 1. Preserve accumulated unique requests up to cap (older first-party / API traffic stays visible)
    const knownUrls = new Set((nextSession.requests || []).map(r => r && r.url).filter(Boolean));
    const prevRequests = Array.isArray(prevSnapshot.requests) ? prevSnapshot.requests : [];
    for (const r of prevRequests) {
      if (r && r.url && !knownUrls.has(r.url)) {
        knownUrls.add(r.url);
        nextSession.recordRequest({
          ...r,
          requestId: r.id || `carried_${knownUrls.size}`
        });
      }
    }

    // 2. Preserve prior security headers & CSP baseline if the new navigation hasn't received headers yet
    if (prevSnapshot.security && nextSession.security) {
      if (Object.keys(nextSession.security.headers || {}).length === 0 && prevSnapshot.security.headers) {
        nextSession.security.headers = { ...prevSnapshot.security.headers };
      }
      if (!nextSession.security.csp && prevSnapshot.security.csp) nextSession.security.csp = prevSnapshot.security.csp;
      if (!nextSession.security.hsts && prevSnapshot.security.hsts) nextSession.security.hsts = prevSnapshot.security.hsts;
    }

    // 3. Merge accumulated runtime APIs, WebSockets, CSP violations, sourceMaps, and extracted bundle artifacts
    const prevRt = prevSnapshot.runtime || {};
    const nextRt = nextSession.runtime || {};

    nextRt.apis = this._mergeUniqueObjects(prevRt.apis, nextRt.apis, a => `${a.method || 'GET'}:${a.url || ''}`, 80);
    nextRt.websockets = this._mergeUniqueObjects(prevRt.websockets, nextRt.websockets, w => w.url || '', 40);
    nextRt.sourceMapUrls = this._mergeUniquePrimitives(prevRt.sourceMapUrls, nextRt.sourceMapUrls, 40);
    nextRt.sourceMapSources = this._mergeUniquePrimitives(prevRt.sourceMapSources, nextRt.sourceMapSources, 400);
    nextRt.sourceMapContents = this._mergeUniqueObjects(prevRt.sourceMapContents, nextRt.sourceMapContents, s => s.source || '', 10);
    nextRt.cspViolations = this._mergeUniqueObjects(prevRt.cspViolations, nextRt.cspViolations, v => `${v.violatedDirective}:${v.blockedURI}`, 30);
    nextRt.jsErrors = this._mergeUniqueObjects(prevRt.jsErrors, nextRt.jsErrors, e => `${e.message}:${e.filename}:${e.lineno}`, 30);
    nextRt.unhandledRejections = this._mergeUniqueObjects(prevRt.unhandledRejections, nextRt.unhandledRejections, e => e.message || '', 30);
    nextRt.resourceErrors = this._mergeUniqueObjects(prevRt.resourceErrors, nextRt.resourceErrors, e => `${e.tag}:${e.url}`, 30);
    nextRt.consoleErrors = this._mergeUniqueObjects(prevRt.consoleErrors, nextRt.consoleErrors, e => e.message || '', 30);

    if (Array.isArray(prevRt.bundleArtifacts)) {
      const mergedArtifacts = this._mergeUniqueObjects(prevRt.bundleArtifacts, nextRt.bundleArtifacts, b => b.source || '', 30);
      nextRt.bundleArtifacts = mergedArtifacts;
    }

    // Keep track of visited same-origin paths across the session
    const visitedPaths = new Set(Array.isArray(prevRt.visitedPaths) ? prevRt.visitedPaths : []);
    if (prevSnapshot.url) visitedPaths.add(prevSnapshot.url.split('#')[0]);
    if (nextSession.url) visitedPaths.add(nextSession.url.split('#')[0]);
    nextRt.visitedPaths = Array.from(visitedPaths).slice(-40);

    nextSession.runtime = nextRt;
  }

  static _mergeUniqueObjects(prevArr, nextArr, keyFn, limit) {
    const out = [];
    const seen = new Set();
    for (const item of [...(Array.isArray(prevArr) ? prevArr : []), ...(Array.isArray(nextArr) ? nextArr : [])]) {
      if (!item) continue;
      const k = keyFn(item);
      if (!seen.has(k)) {
        seen.add(k);
        out.push(item);
      }
    }
    return out.slice(-limit);
  }

  static _mergeUniquePrimitives(prevArr, nextArr, limit) {
    return Array.from(new Set([...(Array.isArray(prevArr) ? prevArr : []), ...(Array.isArray(nextArr) ? nextArr : [])])).slice(0, limit);
  }
}
