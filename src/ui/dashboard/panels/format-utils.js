// src/ui/dashboard/panels/format-utils.js
// Shared, XSS-safe HTML/URL/CSV formatting and download helpers for the Underweb Dashboard.

/**
 * Strictly escape HTML metacharacters including single quotes for safe DOM interpolation.
 * @param {any} str
 * @returns {string}
 */
export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Permit only http(s) URLs in clickable href attributes; neutralizes javascript:/data: schemes.
 * @param {string} rawUrl
 * @returns {string}
 */
export function sanitizeUrl(rawUrl) {
  const s = String(rawUrl ?? '').trim();
  if (/^https?:\/\//i.test(s)) return s;
  return '#';
}

/**
 * Escape a CSV cell value and neutralize spreadsheet formula injection (=, +, -, @, tab, CR).
 * @param {any} value
 * @returns {string}
 */
export function csvSafeCell(value) {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

/**
 * Trigger a safe local browser file download via Blob URL.
 * @param {string} content
 * @param {string} filename
 * @param {string} type
 */
export function downloadBlob(content, filename, type) {
  const safeName = String(filename || 'underweb-export').replace(/[^a-zA-Z0-9._-]/g, '_');
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = safeName;
  a.click();
  URL.revokeObjectURL(url);
}
