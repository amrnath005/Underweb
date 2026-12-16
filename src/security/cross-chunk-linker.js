// src/security/cross-chunk-linker.js
// Lightweight Static Cross-Chunk Module Symbol Linker for Webpack, Vite, Rollup & SourceMap Codebases.
// Indexes exported sanitizers, dangerous wrapper sinks, and taint-reader helpers across split client chunks
// so intraprocedural AST tracking in JsAstEngine seamlessly connects calls across bundle boundaries.

const SANITIZER_BODY_RE = /(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|validator\.escape|xssFilters\.[a-zA-Z0-9_]+|encodeURIComponent|startsWith\s*\(\s*['"]\/['"]\)|ALLOWLIST|TRUSTED_ORIGINS)/i;
const SINK_BODY_RE = /(?:(?:\.(?:innerHTML|outerHTML)\s*=)|\.insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(|\beval\s*\(|(?:location\.href\s*=|location\.(?:assign|replace)\s*\())/;
const SOURCE_BODY_RE = /(?:location\.(?:search|hash|href|pathname)|URLSearchParams|document\.URL|document\.referrer|localStorage\.getItem|sessionStorage\.getItem)/;

export class CrossChunkLinker {
  /**
   * Scan all script & sourceMap chunks in a session and build a shared cross-chunk symbol index.
   * @param {Array<{ source: string, code: string }>} [scripts=[]]
   * @returns {object} { exportedSanitizers, exportedDangerSinks, exportedTaintedSources, summary }
   */
  static buildIndex(scripts = []) {
    const exportedSanitizers = new Set();
    const exportedDangerSinks = new Map(); // symbolName -> { sourceChunk, sinkType }
    const exportedTaintedSources = new Map(); // symbolName -> { sourceChunk, sourceKind }
    const linkedSymbols = [];

    if (!Array.isArray(scripts)) {
      return {
        exportedSanitizers,
        exportedDangerSinks,
        exportedTaintedSources,
        summary: { scriptsIndexed: 0, sanitizersCount: 0, sinksCount: 0, sourcesCount: 0, linkedSymbols: [] }
      };
    }

    for (const sc of scripts) {
      if (!sc || typeof sc.code !== 'string' || sc.code.length === 0) continue;
      const code = sc.code.slice(0, 200000);
      const srcName = sc.source || 'chunk.js';

      // Match ES module `export [async] function name(...) { ... }`
      const exportFnRe = /\bexport\s+(?:async\s+)?function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\([^)]*\)\s*\{([^}]{1,1500})/g;
      let m;
      while ((m = exportFnRe.exec(code)) !== null) {
        this._classifyExportBody(m[1], m[2], srcName, exportedSanitizers, exportedDangerSinks, exportedTaintedSources, linkedSymbols);
      }

      // Match `export const/let/var name = (...) => { ... }` or `function(...) { ... }`
      const exportVarFnRe = /\bexport\s+(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[a-zA-Z_$][a-zA-Z0-9_$]*)\s*=>\s*(\{[^}]{1,1500}|[^;\n]{1,300})/g;
      while ((m = exportVarFnRe.exec(code)) !== null) {
        this._classifyExportBody(m[1], m[2], srcName, exportedSanitizers, exportedDangerSinks, exportedTaintedSources, linkedSymbols);
      }

      // Match CommonJS / Webpack `exports.name = function(...) { ... }`
      const cjsExportRe = /\b(?:module\.)?exports\.([a-zA-Z_$][a-zA-Z0-9_$]{2,})\s*=\s*(?:async\s+)?function\s*[^{]*\{([^}]{1,1500})/g;
      while ((m = cjsExportRe.exec(code)) !== null) {
        this._classifyExportBody(m[1], m[2], srcName, exportedSanitizers, exportedDangerSinks, exportedTaintedSources, linkedSymbols);
      }
    }

    return {
      exportedSanitizers,
      exportedDangerSinks,
      exportedTaintedSources,
      summary: {
        scriptsIndexed: scripts.length,
        sanitizersCount: exportedSanitizers.size,
        sinksCount: exportedDangerSinks.size,
        sourcesCount: exportedTaintedSources.size,
        linkedSymbols: linkedSymbols.slice(0, 60)
      }
    };
  }

  static _classifyExportBody(name, body, srcName, sanitizersSet, sinksMap, sourcesMap, linkedSymbols) {
    if (!name || !body) return;

    if (SANITIZER_BODY_RE.test(body)) {
      if (!sanitizersSet.has(name)) {
        sanitizersSet.add(name);
        linkedSymbols.push({ symbol: name, role: 'EXPORTED_SANITIZER', source: srcName });
      }
    }

    if (SINK_BODY_RE.test(body)) {
      let sinkType = 'HTML_BODY';
      if (/\beval\s*\(/.test(body)) sinkType = 'JAVASCRIPT_CODE';
      else if (/location\./.test(body)) sinkType = 'URL_NAVIGATION';
      if (!sinksMap.has(name)) {
        sinksMap.set(name, { sourceChunk: srcName, sinkType });
        linkedSymbols.push({ symbol: name, role: 'EXPORTED_SINK_HELPER', sinkType, source: srcName });
      }
    }

    if (SOURCE_BODY_RE.test(body)) {
      const kind = /location\.hash/i.test(body) ? 'URL_FRAGMENT' : (/storage/i.test(body) ? 'STORAGE' : 'URL_QUERY');
      if (!sourcesMap.has(name)) {
        sourcesMap.set(name, { sourceChunk: srcName, sourceKind: kind });
        linkedSymbols.push({ symbol: name, role: 'EXPORTED_SOURCE_READER', sourceKind: kind, source: srcName });
      }
    }
  }
}
