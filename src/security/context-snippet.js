// src/security/context-snippet.js
// Extracts safe, bounded ±N line surrounding code snippets for JS/DOM/Leak findings
// so developers can immediately distinguish real issues from minified false positives.

/**
 * Extract a short surrounding snippet from source text around a 1-based line and column.
 * Handles both multi-line formatted code and single-line minified bundles cleanly.
 * @param {string} source
 * @param {number} [line=1]
 * @param {number} [column=1]
 * @param {number} [radius=2]
 * @param {number} [maxLineLen=140]
 * @returns {string}
 */
export function extractContextSnippet(source, line = 1, column = 1, radius = 2, maxLineLen = 140) {
  if (typeof source !== 'string' || !source) return '';
  const lines = source.split(/\r?\n/);
  const targetIdx = Math.max(0, Math.min(lines.length - 1, Math.floor(Number(line) || 1) - 1));
  const start = Math.max(0, targetIdx - radius);
  const end = Math.min(lines.length - 1, targetIdx + radius);
  const out = [];

  for (let i = start; i <= end; i++) {
    const raw = lines[i] || '';
    let slice = raw;
    if (raw.length > maxLineLen) {
      const colZero = i === targetIdx ? Math.max(0, (Number(column) || 1) - 1) : 0;
      const winStart = Math.max(0, colZero - Math.floor(maxLineLen / 3));
      const winEnd = Math.min(raw.length, winStart + maxLineLen);
      slice = `${winStart > 0 ? '…' : ''}${raw.slice(winStart, winEnd)}${winEnd < raw.length ? '…' : ''}`;
    }
    const marker = i === targetIdx ? '>' : ' ';
    out.push(`${marker} ${String(i + 1).padStart(4, ' ')} | ${slice}`);
  }
  return out.join('\n');
}
