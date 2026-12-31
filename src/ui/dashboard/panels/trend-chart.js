// src/ui/dashboard/panels/trend-chart.js
// Zero-dependency SVG Security Score & Regression Trend Chart for Tab 18 (History & Diff).

import { escapeHtml } from './format-utils.js';

/**
 * Render an accessible inline SVG trend chart across chronological session snapshots.
 * @param {Array<object>} points - Array of { label, score, grade, bugs }
 * @returns {string} Safe SVG markup string
 */
export function renderTrendChartSvg(points = []) {
  const valid = (Array.isArray(points) ? points : [])
    .filter(p => p && typeof p.score === 'number' && Number.isFinite(p.score))
    .slice(-12);

  if (valid.length === 0) {
    return '<div style="padding:14px; font-size:11.5px; color:var(--text-muted); text-align:center;">Save at least 1 assessed session snapshot to plot historical security score trends.</div>';
  }

  const width = 760;
  const height = 160;
  const padL = 36;
  const padR = 20;
  const padT = 18;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const xFor = (i) => valid.length === 1
    ? padL + plotW / 2
    : padL + (i / (valid.length - 1)) * plotW;
  const yFor = (score) => padT + plotH - (Math.max(0, Math.min(100, score)) / 100) * plotH;

  const coords = valid.map((p, i) => ({ x: xFor(i), y: yFor(p.score), ...p }));
  const linePath = coords.map((c, i) => `${i === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(' ');
  const areaPath = coords.length > 1
    ? `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${coords[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`
    : '';

  const gridLines = [0, 50, 100].map(val => {
    const y = yFor(val).toFixed(1);
    return `<line x1="${padL}" y1="${y}" x2="${width - padR}" y2="${y}" stroke="var(--border)" stroke-dasharray="3 3" stroke-width="1"/>
      <text x="${padL - 6}" y="${Number(y) + 3}" text-anchor="end" font-size="9.5" fill="var(--text-muted)" font-family="var(--font-mono)">${val}</text>`;
  }).join('');

  const dots = coords.map(c => {
    const color = c.score >= 85 ? '#10b981' : (c.score >= 70 ? '#f59e0b' : '#f43f5e');
    const shortLabel = escapeHtml(String(c.label || '').slice(0, 14));
    return `<g>
      <circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="4.5" fill="${color}" stroke="var(--bg-base)" stroke-width="1.5">
        <title>${shortLabel}: ${c.score}/100 (Grade ${escapeHtml(c.grade || 'N/A')})</title>
      </circle>
      <text x="${c.x.toFixed(1)}" y="${(c.y - 8).toFixed(1)}" text-anchor="middle" font-size="9.5" font-weight="700" fill="var(--text-primary)" font-family="var(--font-mono)">${c.score}</text>
      <text x="${c.x.toFixed(1)}" y="${height - 10}" text-anchor="middle" font-size="9" fill="var(--text-muted)" font-family="var(--font-mono)">${shortLabel}</text>
    </g>`;
  }).join('');

  return `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Security score trend chart" style="width:100%; height:auto; display:block;">
    ${gridLines}
    ${areaPath ? `<path d="${areaPath}" fill="rgba(225, 29, 72, 0.08)" />` : ''}
    ${coords.length > 1 ? `<path d="${linePath}" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />` : ''}
    ${dots}
  </svg>`;
}
