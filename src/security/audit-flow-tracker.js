// src/security/audit-flow-tracker.js
// Master 7-Stage Security Researcher Audit Flow Tracker.
// Organizes all Underweb analyzers into the systematic 7-stage methodology
// used by AppSec engineers and bug bounty researchers.

export class AuditFlowTracker {
  /**
   * Build the 7-stage audit flow summary from a completed securityReport.
   * @param {object} report
   * @returns {object} { stages, stats }
   */
  static evaluate(report = {}) {
    const findings = Array.isArray(report.findings) ? report.findings : [];

    const hasCritOrHigh = (list) => list.some(f => f.severity === 'CRITICAL' || f.severity === 'HIGH');
    const stageStatus = (list) => {
      if (list.length === 0) return 'CLEAN';
      return hasCritOrHigh(list) ? 'CRITICAL_RISK' : 'WEAKNESS_FOUND';
    };

    const s1Findings = findings.filter(f => ['ENDPOINT'].includes(f.category) || String(f.id || '').startsWith('CLOUD_'));
    const s2Findings = findings.filter(f => ['LEAKS'].includes(f.category) || String(f.id || '').startsWith('JS_AST_') || String(f.id || '').startsWith('HYDRATION_'));
    const s3Findings = findings.filter(f => ['COOKIES', 'SESSION', 'OAUTH'].includes(f.category));
    const s4Findings = findings.filter(f => ['ACCESS_CONTROL', 'PARAMETER'].includes(f.category) || String(f.id || '').includes('IDOR'));
    const s5Findings = findings.filter(f => ['XSS', 'CSP', 'POSTMESSAGE', 'CORS'].includes(f.category));
    const s6Findings = findings.filter(f => ['TRANSPORT', 'HEADERS', 'MIXED_CONTENT', 'DEPENDENCY', 'SERVICE_WORKER', 'STORAGE'].includes(f.category));
    const s7Findings = findings.filter(f => ['FRAUD_SHIELD'].includes(f.category));

    const stages = [
      {
        stage: 1,
        name: 'Attack Surface & Cloud Assets',
        tabTarget: 'tab-security',
        status: stageStatus(s1Findings),
        findingsCount: s1Findings.length,
        summary: `${(report.endpoints || []).length} endpoints, ${(report.cloudAssets?.stats?.subdomainsCount || 0)} subdomains, ${(report.cloudAssets?.stats?.bucketsCount || 0)} cloud buckets`
      },
      {
        stage: 2,
        name: 'Client Code & SSR Hydration',
        tabTarget: 'tab-jsast',
        status: stageStatus(s2Findings),
        findingsCount: s2Findings.length,
        summary: `${report.jsAstAudit?.stats?.hiddenRoutesCount || 0} hidden routes, ${report.hydrationAudit?.stats?.totalLeaks || 0} hydration leaks`
      },
      {
        stage: 3,
        name: 'Authentication & Sessions',
        tabTarget: 'tab-oauth',
        status: stageStatus(s3Findings),
        findingsCount: s3Findings.length,
        summary: `${report.oauthAudit?.stats?.flowsObserved || 0} OAuth flows, ${(report.tokens || []).length} JWTs`
      },
      {
        stage: 4,
        name: 'Authorization & IDOR (BOLA)',
        tabTarget: 'tab-idor',
        status: stageStatus(s4Findings),
        findingsCount: s4Findings.length,
        summary: `${report.idorStudio?.stats?.totalCandidates || 0} IDOR candidates (${report.idorStudio?.stats?.mutatingCount || 0} mutating)`
      },
      {
        stage: 5,
        name: 'DOM, PostMessage & CORS Trust',
        tabTarget: 'tab-isolation',
        status: stageStatus(s5Findings),
        findingsCount: s5Findings.length,
        summary: `${report.postMessage?.stats?.listenersCount || 0} message listeners, ${report.domXss?.flows?.length || 0} XSS flows`
      },
      {
        stage: 6,
        name: 'Headers, Cache & Supply Chain',
        tabTarget: 'tab-swcache',
        status: stageStatus(s6Findings),
        findingsCount: s6Findings.length,
        summary: `${report.sri?.stats?.missingSriThirdPartyCount || 0} missing SRI, ${report.swCacheAudit?.stats?.cacheDeceptionRiskCount || 0} cache risks`
      },
      {
        stage: 7,
        name: 'Pre-Attack Fraud & Phishing Shield',
        tabTarget: 'tab-fraud',
        status: stageStatus(s7Findings),
        findingsCount: s7Findings.length,
        summary: `Risk: ${report.fraudShield?.riskLevel || 'SAFE'} (${report.fraudShield?.stats?.alertsCount || 0} alerts)`
      }
    ];

    const weakStagesCount = stages.filter(s => s.status !== 'CLEAN').length;

    return {
      stages,
      stats: {
        totalStages: 7,
        weakStagesCount,
        cleanStagesCount: 7 - weakStagesCount
      }
    };
  }
}
