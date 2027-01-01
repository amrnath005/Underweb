// src/security/compliance-matrix.js
// Maps live Underweb security telemetry to formal standards (OWASP ASVS v4.0,
// OWASP API Top 10 2023, PCI-DSS v4.0) and exports a standalone HTML Executive Dossier.

export class ComplianceMatrix {
  /**
   * Evaluate standards compliance posture from a SecurityAnalyzer report.
   * @param {object} report
   * @returns {object} { controls, passCount, failCount, compliancePercent }
   */
  static evaluate(report = {}) {
    const baseline = report.baseline || {};
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const sriStats = (report.sri && report.sri.stats) || {};
    const storageTokens = (report.storageAudit && report.storageAudit.tokens) || [];
    const schemaStats = (report.schemaProfiler && report.schemaProfiler.stats) || {};
    const fraudLevel = (report.fraudShield && report.fraudShield.riskLevel) || 'SAFE';

    const hasCookieHttpOnlyIssue = findings.some(f => f.id && f.id.includes('MISSING_HTTPONLY'));
    const hasNoneJwt = storageTokens.some(t => t && t.isNoneAlg);
    const hasOAuthFlaw = (report.oauthAudit && (report.oauthAudit.stats?.missingPkceCount > 0 || report.oauthAudit.stats?.missingStateCount > 0));

    const controls = [
      {
        standard: 'OWASP ASVS V14.4',
        control: 'HTTP Security Headers & CSP',
        status: (baseline.cspActive && baseline.hstsActive && baseline.nosniffActive) ? 'PASS' : 'FAIL',
        detail: `CSP: ${baseline.cspActive ? 'Active' : 'Missing'}, HSTS: ${baseline.hstsActive ? 'Active' : 'Missing'}, XCTO: ${baseline.nosniffActive ? 'Active' : 'Missing'}`
      },
      {
        standard: 'OWASP ASVS V3.4',
        control: 'Cookie HttpOnly / Secure & Token Hygiene',
        status: (!hasCookieHttpOnlyIssue && !hasNoneJwt) ? 'PASS' : 'FAIL',
        detail: hasNoneJwt ? 'Unsigned JWT (alg: none) observed' : (hasCookieHttpOnlyIssue ? 'Session cookie missing HttpOnly' : 'Cookie/JWT checks passed')
      },
      {
        standard: 'PCI-DSS v4.0 Req 6.4.3 / 11.6.1',
        control: 'Third-Party Script Integrity (SRI & Skimmer Defense)',
        status: ((sriStats.missingSriThirdPartyCount || 0) === 0 && baseline.cspActive && fraudLevel === 'SAFE') ? 'PASS' : 'FAIL',
        detail: `${sriStats.missingSriThirdPartyCount || 0} 3rd-party script(s) missing SRI integrity attributes`
      },
      {
        standard: 'OWASP API3:2023',
        control: 'No Excessive Sensitive Property Exposure',
        status: (schemaStats.excessiveExposureCount || 0) === 0 ? 'PASS' : 'FAIL',
        detail: `${schemaStats.excessiveExposureCount || 0} API endpoint(s) exposed sensitive schema properties`
      },
      {
        standard: 'OAuth 2.1 / RFC 7636',
        control: 'PKCE (S256) & CSRF State Enforcement',
        status: !hasOAuthFlaw ? 'PASS' : 'FAIL',
        detail: hasOAuthFlaw ? 'OAuth authorization flow missing PKCE or state parameter' : 'No OAuth flow violations observed'
      }
    ];

    const passCount = controls.filter(c => c.status === 'PASS').length;
    const failCount = controls.length - passCount;
    const compliancePercent = Math.round((passCount / controls.length) * 100);

    return { controls, passCount, failCount, compliancePercent };
  }

  /**
   * Generate a self-contained HTML Executive Security Dossier suitable for printing or sharing.
   * @param {object} report
   * @param {Array<object>} [detectedTechs=[]]
   * @returns {string} Complete HTML document
   */
  static exportHtmlDossier(report = {}, detectedTechs = []) {
    const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    const comp = report.compliance || this.evaluate(report);
    const blast = report.blastRadius || { blastScore: 0, riskTier: 'CONTAINED', impactBullets: [] };
    const findings = Array.isArray(report.findings) ? report.findings : [];

    const chains = Array.isArray(report.veteranChains) ? report.veteranChains : [];
    const chainRows = chains.map(ch => `
      <div class="card" style="border-left: 4px solid #e11d48;">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <strong>${esc(ch.title)}</strong>
          <span class="badge">${esc(ch.severity)}</span>
        </div>
        <p><strong>Plain-English Summary:</strong> ${esc(ch.simpleStory)}</p>
        <p><strong>How Attackers Chain It:</strong> ${esc(ch.howHackerExploits)}</p>
        <p><strong>How to Fix:</strong> ${esc((ch.howToFix || []).join('; '))}</p>
      </div>`).join('');

    const findingsRows = findings.slice(0, 60).map((f, idx) => {
      const bp = f.blueprint || {};
      const pe = f.plainEnglish || {};
      const snippetHtml = f.codeSnippet
        ? `<pre class="snippet">${esc(f.codeSnippet)}</pre>`
        : '';
      const occBadge = (f.occurrences && f.occurrences > 1)
        ? ` <span class="badge-occ">&times;${f.occurrences}</span>`
        : '';
      return `
        <div class="card finding-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">
              <input type="checkbox" aria-label="Mark finding ${idx + 1} fixed">
              <strong>${esc(f.title)}</strong>${occBadge}
            </label>
            <span class="badge">${esc(f.severity)}</span>
          </div>
          ${pe.whatIsOpen ? `<p><strong>Simple Summary:</strong> ${esc(pe.whatIsOpen)}</p>` : ''}
          <p><strong>Weak Section:</strong> <code>${esc(bp.weakSection || f.affectedUrl || '')}</code></p>
          ${snippetHtml}
          <p><strong>How Attackers Abuse It:</strong> ${esc(bp.howHackersAbuse || pe.hackerAngle || f.explanation || '')}</p>
          <pre>${esc(bp.exactFix || pe.simpleFix || f.remediation || '')}</pre>
        </div>`;
    }).join('');

    const vendors = (report.thirdPartyRisk && Array.isArray(report.thirdPartyRisk.vendors))
      ? report.thirdPartyRisk.vendors.slice(0, 15)
      : [];
    const vendorRows = vendors.map(v => `
      <tr>
        <td><code>${esc(v.host)}</code></td>
        <td><strong>${v.riskScore}/100</strong> (${esc(v.tier)})</td>
        <td>${v.requests}</td>
        <td>${esc((v.reasons || []).join(', ') || 'Low-risk asset')}</td>
      </tr>`).join('');

    const compRows = comp.controls.map(c => `
      <tr>
        <td><strong>${esc(c.standard)}</strong></td>
        <td>${esc(c.control)}</td>
        <td><strong>${esc(c.status)}</strong></td>
        <td>${esc(c.detail)}</td>
      </tr>`).join('');

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Underweb Security Audit Dossier — ${esc(report.mainUrl || 'Website')}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 32px auto; max-width: 980px; line-height: 1.5; background: #f8fafc; padding: 0 16px; }
  h1, h2 { color: #0f172a; }
  .summary { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }
  .tile { background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px; }
  .tile span { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 700; display: block; }
  .tile strong { font-size: 22px; }
  .card { background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px; margin-bottom: 12px; break-inside: avoid; }
  table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #cbd5e1; margin-bottom: 16px; }
  th, td { border-bottom: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; font-size: 13px; }
  th { background: #f1f5f9; }
  pre { background: #0f172a; color: #e2e8f0; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
  pre.snippet { background: #1e293b; color: #fde68a; border-left: 3px solid #f59e0b; }
  .badge { background: #fee2e2; color: #b91c1c; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .badge-occ { background: #e2e8f0; color: #334155; padding: 1px 6px; border-radius: 999px; font-size: 10.5px; font-weight: 700; }
  @media print { body { background: #fff; margin: 12px; max-width: none; } .card, table { break-inside: avoid; } }
</style>
</head>
<body>
  <h1>Underweb Executive Security &amp; Architecture Dossier</h1>
  <p><strong>Target:</strong> ${esc(report.mainUrl || 'N/A')} &nbsp;|&nbsp; <strong>Generated:</strong> ${esc(new Date().toISOString())}</p>

  <div class="summary">
    <div class="tile"><span>Security Grade</span><strong>${esc(report.grade || 'N/A')} (${esc(report.score ?? 'N/A')})</strong></div>
    <div class="tile"><span>Compliance Score</span><strong>${comp.compliancePercent}%</strong></div>
    <div class="tile"><span>XSS Blast Radius</span><strong>${esc(blast.riskTier)} (${blast.blastScore})</strong></div>
    <div class="tile"><span>Detected Techs</span><strong>${detectedTechs.length}</strong></div>
  </div>

  <h2>1. Veteran Attacker Risk Chains &amp; Plain-English Breakdown (${chains.length})</h2>
  ${chainRows || '<div class="card">No multi-layer exploit chains correlated on this session.</div>'}

  <h2>2. Standards Compliance Matrix (OWASP ASVS / API Top 10 / PCI-DSS 4.0)</h2>
  <table>
    <thead><tr><th>Standard</th><th>Control</th><th>Status</th><th>Evidence</th></tr></thead>
    <tbody>${compRows}</tbody>
  </table>

  ${vendors.length ? `<h2>3. Third-Party Vendor Risk Ranking (${vendors.length})</h2>
  <table>
    <thead><tr><th>Vendor Host</th><th>Risk Score</th><th>Reqs</th><th>Risk Drivers</th></tr></thead>
    <tbody>${vendorRows}</tbody>
  </table>` : ''}

  <h2>${vendors.length ? '4' : '3'}. Interactive Findings Checklist &amp; Exact Fix Blueprints (${findings.length})</h2>
  ${findingsRows || '<div class="card">No security findings recorded for this session.</div>'}
</body>
</html>`;
  }
}
