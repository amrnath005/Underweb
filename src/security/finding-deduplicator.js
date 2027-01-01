// src/security/finding-deduplicator.js
// Smart finding deduplication & occurrence grouping to eliminate duplicate spam
// (e.g., 53 identical outbound postMessage wildcard warnings collapse into 1 entry with occurrences: 53).

function normalizeBaseId(id = '') {
  return String(id || '')
    .replace(/_\d+$/, '')
    .replace(/^(POSTMESSAGE_[A-Z_]+?)_\d+$/, '$1');
}

function stripQuery(url = '') {
  return String(url || '').split('?')[0].split('#')[0];
}

export class FindingDeduplicator {
  /**
   * Collapse repeated identical findings into a single grouped finding preserving occurrence metadata.
   * Single-occurrence findings retain their original ID and title unchanged.
   * @param {Array<object>} findings
   * @returns {{ findings: Array<object>, rawCount: number, uniqueCount: number, collapsedCount: number }}
   */
  static deduplicate(findings = []) {
    const list = Array.isArray(findings) ? findings : [];
    const groups = new Map();
    const order = [];

    for (const f of list) {
      if (!f || typeof f !== 'object') continue;
      const baseId = normalizeBaseId(f.id);
      const urlKey = stripQuery(f.affectedUrl || '');
      const paramKey = String(f.parameter || '').toLowerCase();
      const titleKey = String(f.title || '').replace(/\s*\(×\d+\)\s*$/, '').toLowerCase();
      const cweKey = String(f.cwe || '').toUpperCase();
      const lineKey = (baseId.startsWith('POSTMESSAGE_WILDCARD') || baseId.startsWith('POSTMESSAGE_SENSITIVE_DATA_WILDCARD') || baseId.startsWith('POSTMESSAGE_MISSING_ORIGIN_CHECK'))
        ? ''
        : (f.line && f.line > 1 ? `L${f.line}` : '');
      const key = `${baseId}|${titleKey}|${urlKey}|${paramKey}|${cweKey}|${lineKey}`;

      if (!groups.has(key)) {
        const entry = {
          base: { ...f },
          count: 1,
          lines: new Set(f.line ? [Number(f.line)] : []),
          evidences: new Set(f.evidence ? [String(f.evidence).slice(0, 220)] : [])
        };
        groups.set(key, entry);
        order.push(key);
      } else {
        const entry = groups.get(key);
        entry.count++;
        if (f.line) entry.lines.add(Number(f.line));
        if (f.evidence && entry.evidences.size < 3) {
          entry.evidences.add(String(f.evidence).slice(0, 220));
        }
        // Keep highest severity or deduction if duplicates differ slightly
        if ((f.scoreDeduction || 0) > (entry.base.scoreDeduction || 0)) {
          entry.base.scoreDeduction = f.scoreDeduction;
        }
        if (!entry.base.codeSnippet && f.codeSnippet) {
          entry.base.codeSnippet = f.codeSnippet;
        }
      }
    }

    const deduped = order.map(k => {
      const { base, count, lines, evidences } = groups.get(k);
      const uniqueLines = Array.from(lines).filter(n => Number.isFinite(n)).sort((a, b) => a - b);
      const sampleEvidences = Array.from(evidences);
      if (count === 1) {
        return {
          ...base,
          occurrences: 1,
          occurrenceLines: uniqueLines,
          sampleEvidences
        };
      }
      const cleanTitle = String(base.title || base.id || '').replace(/\s*\(×\d+\)\s*$/, '');
      return {
        ...base,
        title: `${cleanTitle} (×${count})`,
        occurrences: count,
        occurrenceLines: uniqueLines.slice(0, 10),
        sampleEvidences
      };
    });

    return {
      findings: deduped,
      rawCount: list.length,
      uniqueCount: deduped.length,
      collapsedCount: Math.max(0, list.length - deduped.length)
    };
  }
}
