// src/security/session-diff-engine.js
// Compares two TabSession snapshots (e.g., Staging vs. Production or Baseline vs. Current)
// to detect security score regressions, new findings, and third-party supply-chain drift.

import { SecurityAnalyzer } from './security-analyzer.js';
import { DependencyAuditor } from './dependency-auditor.js';
import { GraphqlHarvester } from './graphql-harvester.js';

export class SessionDiffEngine {
  /**
   * Extract normalized third-party script URLs and detected library versions from a session snapshot.
   * @param {object} session
   * @returns {{ thirdPartyScripts: Array<object>, libraryVersions: Map<string, { name: string, version: string, source: string }> }}
   */
  static _extractScriptInventory(session = {}) {
    const primaryApex = String(session.primaryApex || session.primaryDomain || '').toLowerCase();
    const runtime = session.runtime || {};
    const requests = Array.isArray(session.requests) ? session.requests : [];

    const candidates = new Set();
    (Array.isArray(runtime.scripts) ? runtime.scripts : []).forEach(s => {
      const u = typeof s === 'string' ? s : s?.src;
      if (u && u.startsWith('http')) candidates.add(u);
    });
    requests.forEach(r => {
      if (!r || !r.url || !r.url.startsWith('http')) return;
      if (r.type === 'script' || /\.m?js(\?|$)/i.test(r.url) || r.isThirdParty) {
        if (r.type === 'script' || /\.m?js(\?|$)/i.test(r.url)) {
          candidates.add(r.url);
        }
      }
    });

    const isThirdPartyUrl = (urlStr) => {
      try {
        const host = new URL(urlStr).hostname.toLowerCase();
        if (!primaryApex) return true;
        return host !== primaryApex && !host.endsWith(`.${primaryApex}`);
      } catch {
        return false;
      }
    };

    const canonicalizePath = (urlStr) => {
      try {
        const u = new URL(urlStr);
        // Normalize version numbers in path segments (e.g. /2.9.3/ -> /{ver}/) to catch CDN version bumps
        const pathNorm = u.pathname
          .replace(/\/v?\d+\.\d+\.\d+(?:[-+.\w]*)?\//g, '/{ver}/')
          .replace(/@v?\d+\.\d+\.\d+(?:[-+.\w]*)?/g, '@{ver}');
        return `${u.hostname.toLowerCase()}${pathNorm}`;
      } catch {
        return urlStr;
      }
    };

    const extractUrlVer = (urlStr) => {
      const m = String(urlStr).match(/(?:@|\/v?|[?&]v=)(\d+\.\d+\.\d+)/i);
      return m ? m[1] : null;
    };

    const thirdPartyScripts = [];
    const seenUrls = new Set();
    const allUrls = [];

    for (const rawUrl of candidates) {
      allUrls.push(rawUrl);
      if (!isThirdPartyUrl(rawUrl)) continue;
      if (seenUrls.has(rawUrl)) continue;
      seenUrls.add(rawUrl);
      thirdPartyScripts.push({
        url: rawUrl,
        canonicalKey: canonicalizePath(rawUrl),
        version: extractUrlVer(rawUrl)
      });
    }

    const detectedLibEntries = DependencyAuditor.extractVersionsFromScripts(runtime.fetchedScripts || [], allUrls);
    const libraryVersions = new Map();
    for (const entry of detectedLibEntries) {
      if (entry && entry.id && entry.version && !libraryVersions.has(entry.id)) {
        libraryVersions.set(entry.id, {
          name: entry.name || entry.id,
          version: entry.version,
          source: entry.source || 'Script Asset'
        });
      }
    }

    return { thirdPartyScripts, libraryVersions };
  }

  /**
   * Compare Baseline Session (Site B) against Current Session (Site A).
   * @param {object} currentSession
   * @param {object} baselineSession
   * @param {object} [currentReport=null]
   * @returns {object} Structural diff report
   */
  static compare(currentSession = {}, baselineSession = {}, currentReport = null) {
    const cur = currentSession?.snapshot || currentSession || {};
    const base = baselineSession?.snapshot || baselineSession || {};

    const repA = currentReport || SecurityAnalyzer.analyze(cur, []);
    const repB = SecurityAnalyzer.analyze(base, []);

    const scoreA = typeof repA.score === 'number' ? repA.score : 0;
    const scoreB = typeof repB.score === 'number' ? repB.score : 0;
    const scoreDelta = scoreA - scoreB;

    const idsA = new Set((repA.findings || []).map(f => f.id));
    const idsB = new Set((repB.findings || []).map(f => f.id));

    const newFindings = (repA.findings || []).filter(f => !idsB.has(f.id));
    const resolvedFindings = (repB.findings || []).filter(f => !idsA.has(f.id));

    const domainsA = new Set(cur.thirdPartyDomains || []);
    const domainsB = new Set(base.thirdPartyDomains || []);
    const newThirdPartyDomains = Array.from(domainsA).filter(d => !domainsB.has(d));

    // Third-party script URL & version drift detection
    const invA = this._extractScriptInventory(cur);
    const invB = this._extractScriptInventory(base);

    const baseScriptUrls = new Set(invB.thirdPartyScripts.map(s => s.url));
    const curScriptUrls = new Set(invA.thirdPartyScripts.map(s => s.url));

    const baseCanonMap = new Map(invB.thirdPartyScripts.map(s => [s.canonicalKey, s]));
    const curCanonMap = new Map(invA.thirdPartyScripts.map(s => [s.canonicalKey, s]));

    const newThirdPartyScripts = invA.thirdPartyScripts
      .filter(s => !baseScriptUrls.has(s.url) && !baseCanonMap.has(s.canonicalKey))
      .map(s => s.url);

    const removedThirdPartyScripts = invB.thirdPartyScripts
      .filter(s => !curScriptUrls.has(s.url) && !curCanonMap.has(s.canonicalKey))
      .map(s => s.url);

    const versionDrifts = [];
    const seenDriftKeys = new Set();

    // Check library version drifts across Chart.js, jQuery, Swiper, Quill, etc.
    for (const [libId, curMeta] of invA.libraryVersions.entries()) {
      const baseMeta = invB.libraryVersions.get(libId);
      if (baseMeta && baseMeta.version !== curMeta.version) {
        seenDriftKeys.add(libId);
        versionDrifts.push({
          key: libId,
          label: curMeta.name,
          fromVersion: baseMeta.version,
          toVersion: curMeta.version,
          baselineSource: baseMeta.source,
          currentSource: curMeta.source
        });
      }
    }

    // Also catch uncataloged third-party script CDN path version changes (e.g. vendor.js@1.0.0 -> vendor.js@1.2.0)
    for (const [canonKey, curS] of curCanonMap.entries()) {
      const baseS = baseCanonMap.get(canonKey);
      if (baseS && baseS.url !== curS.url) {
        const fromV = baseS.version || 'unversioned';
        const toV = curS.version || 'unversioned';
        if (fromV !== toV && !seenDriftKeys.has(canonKey)) {
          seenDriftKeys.add(canonKey);
          versionDrifts.push({
            key: canonKey,
            label: canonKey,
            fromVersion: fromV,
            toVersion: toV,
            baselineSource: baseS.url,
            currentSource: curS.url
          });
        }
      }
    }

    const reqA = (cur.stats && cur.stats.totalRequests) || 0;
    const reqB = (base.stats && base.stats.totalRequests) || 0;

    // Security Header Regressions (active -> missing)
    const HEADER_CHECKS = [
      { key: 'cspActive', label: 'Content-Security-Policy' },
      { key: 'hstsActive', label: 'Strict-Transport-Security' },
      { key: 'clickjackingProtected', label: 'X-Frame-Options / frame-ancestors' },
      { key: 'nosniffActive', label: 'X-Content-Type-Options' },
      { key: 'referrerPolicyActive', label: 'Referrer-Policy' }
    ];
    const baseBase = repB.baseline || {};
    const curBase = repA.baseline || {};
    const headerRegressions = [];
    for (const hc of HEADER_CHECKS) {
      if (baseBase[hc.key] === true && curBase[hc.key] === false) {
        headerRegressions.push(hc.label);
      }
    }

    // Runtime Bug & HTTP 5xx Deltas
    const bugsA = (repA.runtimeBugs && repA.runtimeBugs.stats) || {};
    const bugsB = (repB.runtimeBugs && repB.runtimeBugs.stats) || {};
    const bugDelta = {
      jsErrorsDelta: (bugsA.jsErrorCount || 0) - (bugsB.jsErrorCount || 0),
      rejectionsDelta: (bugsA.rejectionCount || 0) - (bugsB.rejectionCount || 0),
      http5xxDelta: (bugsA.http5xxCount || 0) - (bugsB.http5xxCount || 0),
      danglingScriptsDelta: (bugsA.danglingThirdPartyScriptCount || 0) - (bugsB.danglingThirdPartyScriptCount || 0),
      totalBugsDelta: (bugsA.totalBugs || 0) - (bugsB.totalBugs || 0)
    };

    // Leak Deltas
    const leakA = repA.leakStats || {};
    const leakB = repB.leakStats || {};
    const leakDelta = {
      totalDelta: (leakA.total || 0) - (leakB.total || 0),
      criticalDelta: (leakA.critical || 0) - (leakB.critical || 0),
      highDelta: (leakA.high || 0) - (leakB.high || 0)
    };

    // GraphQL Schema Drift
    const graphqlDrift = GraphqlHarvester.compareSchemas(
      repA.graphql?.operations || [],
      repB.graphql?.operations || []
    );

    // SRI Integrity Hash Removal / Modification Drift
    const mapSri = (rep) => {
      const m = new Map();
      const audited = (rep.sri && Array.isArray(rep.sri.auditedResources)) ? rep.sri.auditedResources : [];
      for (const item of audited) {
        if (item && item.url) m.set(item.url.split('?')[0], item.integrity || (item.hasIntegrity ? 'present' : ''));
      }
      return m;
    };
    const sriA = mapSri(repA);
    const sriB = mapSri(repB);
    const sriRegressions = [];
    for (const [urlKey, baseIntegrity] of sriB.entries()) {
      if (!baseIntegrity || !sriA.has(urlKey)) continue;
      const curIntegrity = sriA.get(urlKey);
      if (!curIntegrity) {
        sriRegressions.push({ url: urlKey, kind: 'SRI_REMOVED', baseline: baseIntegrity, current: '' });
      } else if (curIntegrity !== baseIntegrity) {
        sriRegressions.push({ url: urlKey, kind: 'SRI_HASH_CHANGED', baseline: baseIntegrity, current: curIntegrity });
      }
    }

    const hasScriptDrift = newThirdPartyScripts.length > 0 || removedThirdPartyScripts.length > 0 || versionDrifts.length > 0;
    const isSevereRegression = scoreDelta < 0 ||
      newFindings.some(f => f.severity === 'CRITICAL' || f.severity === 'HIGH') ||
      headerRegressions.length > 0 ||
      bugDelta.http5xxDelta > 0 ||
      bugDelta.danglingScriptsDelta > 0 ||
      leakDelta.criticalDelta > 0 ||
      sriRegressions.some(s => s.kind === 'SRI_REMOVED');

    const hasDriftWarning = hasScriptDrift || graphqlDrift.hasDrift || bugDelta.jsErrorsDelta > 0 || bugDelta.rejectionsDelta > 0 || sriRegressions.length > 0;
    const gateStatus = isSevereRegression ? 'FAIL_REGRESSION' : (hasDriftWarning ? 'WARN_DRIFT' : 'PASS');

    return {
      currentDomain: cur.primaryDomain || 'Current',
      baselineDomain: base.primaryDomain || 'Baseline',
      scoreA,
      scoreB,
      scoreDelta,
      gradeA: repA.grade || 'N/A',
      gradeB: repB.grade || 'N/A',
      requestsDelta: reqA - reqB,
      newFindingsCount: newFindings.length,
      resolvedFindingsCount: resolvedFindings.length,
      newFindings: newFindings.slice(0, 20),
      resolvedFindings: resolvedFindings.slice(0, 20),
      newThirdPartyDomains: newThirdPartyDomains.slice(0, 20),
      newThirdPartyScripts: newThirdPartyScripts.slice(0, 25),
      removedThirdPartyScripts: removedThirdPartyScripts.slice(0, 25),
      scriptVersionDrifts: versionDrifts.slice(0, 25),
      hasScriptDrift,
      headerRegressions,
      bugDelta,
      leakDelta,
      graphqlDrift,
      sriRegressions,
      gateStatus,
      status: isSevereRegression
        ? 'REGRESSION_DETECTED'
        : (scoreDelta > 0 || resolvedFindings.length > 0 ? 'IMPROVED' : 'UNCHANGED')
    };
  }
}
