// src/security/session-diff-engine.js
// Compares two TabSession snapshots (e.g., Staging vs. Production or Baseline vs. Current)
// to detect security score regressions, new findings, and third-party supply-chain drift.

import { SecurityAnalyzer } from './security-analyzer.js';

export class SessionDiffEngine {
  /**
   * Compare Baseline Session (Site B) against Current Session (Site A).
   * @param {object} currentSession
   * @param {object} baselineSession
   * @param {object} [currentReport=null]
   * @returns {object} Structural diff report
   */
  static compare(currentSession = {}, baselineSession = {}, currentReport = null) {
    const repA = currentReport || SecurityAnalyzer.analyze(currentSession, []);
    const repB = SecurityAnalyzer.analyze(baselineSession, []);

    const scoreA = typeof repA.score === 'number' ? repA.score : 0;
    const scoreB = typeof repB.score === 'number' ? repB.score : 0;
    const scoreDelta = scoreA - scoreB;

    const idsA = new Set((repA.findings || []).map(f => f.id));
    const idsB = new Set((repB.findings || []).map(f => f.id));

    const newFindings = (repA.findings || []).filter(f => !idsB.has(f.id));
    const resolvedFindings = (repB.findings || []).filter(f => !idsA.has(f.id));

    const domainsA = new Set(currentSession.thirdPartyDomains || []);
    const domainsB = new Set(baselineSession.thirdPartyDomains || []);
    const newThirdPartyDomains = Array.from(domainsA).filter(d => !domainsB.has(d));

    const reqA = (currentSession.stats && currentSession.stats.totalRequests) || 0;
    const reqB = (baselineSession.stats && baselineSession.stats.totalRequests) || 0;

    return {
      currentDomain: currentSession.primaryDomain || 'Current',
      baselineDomain: baselineSession.primaryDomain || 'Baseline',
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
      status: scoreDelta < 0 || newFindings.some(f => f.severity === 'CRITICAL' || f.severity === 'HIGH')
        ? 'REGRESSION_DETECTED'
        : (scoreDelta > 0 || resolvedFindings.length > 0 ? 'IMPROVED' : 'UNCHANGED')
    };
  }
}
