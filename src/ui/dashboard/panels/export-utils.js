// src/ui/dashboard/panels/export-utils.js
// Pure export serializers for Dashboard network CSV and executive Markdown reports.

import { csvSafeCell } from './format-utils.js';

/**
 * Build a quote-escaped, formula-injection-safe CSV export of captured network requests.
 * @param {Array<object>} requests
 * @returns {string}
 */
export function buildNetworkCsv(requests = []) {
  const headers = ['URL', 'Method', 'Status', 'Category', 'Size (Bytes)', 'Duration (ms)'];
  const list = Array.isArray(requests) ? requests : [];
  const rows = list.map(r => [
    csvSafeCell(r?.url || ''),
    csvSafeCell(r?.method || ''),
    csvSafeCell(r?.status || ''),
    csvSafeCell(r?.category || ''),
    csvSafeCell(r?.size || 0),
    csvSafeCell(r?.duration || 0)
  ]);
  return [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
}

/**
 * Build a quote-escaped, formula-injection-safe CSV export of security findings.
 * @param {Array<object>} findings
 * @returns {string}
 */
export function buildFindingsCsv(findings = []) {
  const headers = ['Severity', 'ID', 'Title', 'Category', 'CWE', 'Occurrences', 'Tier', 'Affected URL', 'Parameter', 'Summary'];
  const list = Array.isArray(findings) ? findings : [];
  const rows = list.map(f => [
    csvSafeCell(f?.severity || ''),
    csvSafeCell(f?.id || ''),
    csvSafeCell(f?.title || ''),
    csvSafeCell(f?.category || ''),
    csvSafeCell(f?.cwe || ''),
    csvSafeCell(f?.occurrences || 1),
    csvSafeCell(f?.bountyTriage?.tier || ''),
    csvSafeCell(f?.affectedUrl || ''),
    csvSafeCell(f?.parameter || ''),
    csvSafeCell(f?.plainEnglish?.whatIsOpen || f?.explanation || '')
  ]);
  return [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
}

/**
 * Build an executive Markdown summary report from session telemetry and SecurityAnalyzer output.
 * @param {object} currentSession
 * @param {object} rep
 * @param {Array<object>} detectedTechs
 * @param {Array<object>} catalogedApis
 * @returns {string}
 */
export function buildExecutiveMarkdown(currentSession = {}, rep = {}, detectedTechs = [], catalogedApis = []) {
  const chains = Array.isArray(rep.veteranChains) ? rep.veteranChains : [];
  const findings = Array.isArray(rep.findings) ? rep.findings : [];
  const baas = (rep.baasSurface && rep.baasSurface.backends) || [];
  const uniqueThirdPartyDomains = Array.isArray(currentSession.thirdPartyDomains)
    ? currentSession.thirdPartyDomains.length
    : (currentSession.thirdPartyDomainsCount || 0);

  return `# Underweb Executive Security & Architecture Report: ${currentSession.primaryDomain || 'Website'}
Generated: ${new Date().toISOString()}
Target URL: ${currentSession.url || ''}
Security Posture: **Grade ${rep.grade || 'N/A'} (${rep.score !== null ? `${rep.score}/100` : rep.assessmentState})** | Compliance: **${rep.compliance?.compliancePercent ?? 0}%** | Blast Radius: **${rep.blastRadius?.riskTier || 'N/A'}** | Live Bugs: **${rep.runtimeBugs?.stats?.totalBugs || 0}**

## 1. Veteran Attacker Risk Chains (How Weaknesses Connect & How to Fix)
${chains.length ? chains.map(c => `### [${c.severity}] ${c.title}
- **In Plain English:** ${c.simpleStory}
- **How Attackers Chain It:** ${c.howHackerExploits}
- **How to Fix:** ${(c.howToFix || []).join('; ')}`).join('\n\n') : '- No multi-layer exploit chains correlated on this session.'}

## 2. Cloud BaaS & Exposed Backends
${baas.length ? baas.map(b => `- **${b.provider}**: \`${b.endpoint}\` (Lock Check: ${b.lockCheck})`).join('\n') : '- No Cloud BaaS endpoints (Supabase, Firebase, Convex, Clerk, Auth0) observed.'}

## 3. Prioritized Security Findings & Runtime Bugs (${findings.length})
${findings.length ? findings.slice(0, 35).map(f => {
  const pe = f.plainEnglish || {};
  const bp = f.blueprint || {};
  const loc = f.line > 1 ? ` (Line ${f.line}:${f.column || 1})` : '';
  return `### [${f.severity}] ${f.title} ${f.cwe ? `(${f.cwe})` : ''}
- **Weak Spot:** \`${bp.weakSection || f.affectedUrl || '-'}\`${loc}
- **Priority:** ${bp.priorityOrder || f.severity}${f.occurrences > 1 ? ` | **Occurrences:** ×${f.occurrences}` : ''}
- **Simple Explanation:** ${pe.whatIsOpen || f.explanation || ''}
- **How Hackers Use It:** ${bp.howHackersAbuse || pe.hackerAngle || ''}${f.codeSnippet ? `\n- **Source Context:**\n\`\`\`javascript\n${f.codeSnippet}\n\`\`\`` : ''}
- **Exact Fix:**
\`\`\`${bp.fixLanguage || ''}
${bp.exactFix || f.remediation || ''}
\`\`\`
- **Verify Fix:** ${bp.verifyFix || 'Reload and re-scan in Underweb to confirm the finding is resolved.'}`;
}).join('\n\n') : '- No security findings detected yet (reload target tab if HTTP headers were not captured).'}

## 4. Network Footprint
- Total Requests: ${currentSession.stats?.totalRequests || 0}
- Connected Unique Domains: ${currentSession.domainsCount || 0}
- Third-Party Domains: ${uniqueThirdPartyDomains}
- Third-Party Requests: ${currentSession.stats?.thirdPartyCount || 0}

## 5. Detected Technology Stack
${detectedTechs.map(t => `- **${t.name}** (${t.category}, ${t.confidence} confidence): ${t.explanation}`).join('\n')}

## 6. API Endpoints
${catalogedApis.map(a => `- \`${a.method} ${a.path}\` (${a.apiType})`).join('\n')}
`;
}

/**
 * Build a concise GitHub / GitLab PR-comment Markdown card suitable for automated CI gates.
 * @param {object} report
 * @param {object} gate
 * @param {object|null} [diff=null]
 * @returns {string}
 */
export function buildPrCommentMarkdown(report = {}, gate = {}, diff = null) {
  const counts = gate.counts || { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const statusEmoji = gate.passed ? 'PASS' : 'FAIL';
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const top = findings.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH').slice(0, 5);
  const vendorStats = (report.thirdPartyRisk && report.thirdPartyRisk.stats) || { totalVendors: 0, highRiskCount: 0 };
  const deltaText = diff ? ` | Delta: **${diff.scoreDelta > 0 ? '+' : ''}${diff.scoreDelta} pts** (${diff.gateStatus})` : '';

  return [
    `### Underweb Passive Security Gate: **${statusEmoji}**`,
    '',
    `- **Grade:** ${report.grade || 'N/A'} (${report.score !== null && report.score !== undefined ? `${report.score}/100` : (report.assessmentState || 'N/A')})${deltaText}`,
    `- **Unique Findings:** ${findings.length} (C:${counts.critical} H:${counts.high} M:${counts.medium} L:${counts.low} I:${counts.info}) | **Gate:** \`--fail-on ${gate.threshold || 'HIGH'}\``,
    `- **Runtime Bugs:** ${report.runtimeBugs?.stats?.totalBugs || 0} | **3rd-Party Vendors:** ${vendorStats.totalVendors} (${vendorStats.highRiskCount} high-risk)`,
    ...(top.length ? [
      '',
      '| Severity | Finding | CWE | Occurrences |',
      '| :-: | :--- | :-: | :-: |',
      ...top.map(f => `| **${f.severity}** | ${String(f.title || '').replace(/\|/g, '\\|')} | ${f.cwe || '-'} | ${f.occurrences || 1} |`)
    ] : ['', '_No CRITICAL or HIGH passive findings detected._'])
  ].join('\n');
}
