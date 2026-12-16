// src/security/js-ast-auditor.js
// JavaScript Deobfuscation, Hidden Route, Feature Flag & Client-Side Surface Auditor.
// Defensive counterpart to LinkFinder/SecretFinder: analyzes client-side JS bundles and
// inline script snippets for obfuscated execution patterns, hidden admin routes, and debug flags.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { JsLexerDeobfuscator } from './js-lexer-deobfuscator.js';
import { JsAstEngine } from './js-ast-engine.js';
import { CrossChunkLinker } from './cross-chunk-linker.js';
import { BundleStreamScanner } from './bundle-stream-scanner.js';

const OBFUSCATION_PATTERNS = [
  { name: 'Base64 Eval Chain', regex: /\beval\s*\(\s*(?:atob|decodeURIComponent|unescape)\s*\(/gi, severity: SEVERITY_LEVELS.HIGH },
  { name: 'Dynamic Function Constructor', regex: /\bnew\s+Function\s*\([^)]{5,}\)/g, severity: SEVERITY_LEVELS.MEDIUM },
  { name: 'Packed JS Unpacker (p,a,c,k,e,d)', regex: /eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,/g, severity: SEVERITY_LEVELS.HIGH },
  { name: 'Hex/Unicode Obfuscated String Array', regex: /(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u[0-9a-fA-F]{4}){6,}/g, severity: SEVERITY_LEVELS.MEDIUM }
];

const HIDDEN_ROUTE_REGEX = /["'`](\/(?:(?:admin|internal|debug|graphql|swagger|metrics|actuator)(?:\/[a-z0-9_/-]+)?|(?:v[1-9]|api)\/[a-z0-9_/-]+))["'`]/gi;
const FEATURE_FLAG_REGEX = /\b(isAdmin|isSuperAdmin|enableDebug|debugMode|betaFeatures|featureFlags|bypassAuth|internalOnly)\b\s*[:=]\s*(true|false|!0|!1)/gi;

export class JsAstAuditor {
  /**
   * Audit JavaScript snippets, source maps, and runtime DOM script inventory.
   * @param {object} sessionSnapshot
   * @returns {object} { obfuscationHits, hiddenRoutes, featureFlags, findings, stats }
   */
  static analyze(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const scriptsContent = [];

    if (Array.isArray(runtime.inlineScripts)) {
      runtime.inlineScripts.forEach((code, idx) => {
        if (typeof code === 'string' && code.length > 0) {
          scriptsContent.push({ source: `inline-script-${idx + 1}`, code });
        }
      });
    }

    if (Array.isArray(runtime.fetchedScripts)) {
      runtime.fetchedScripts.forEach((item) => {
        if (item && typeof item.code === 'string' && item.code.length > 0) {
          scriptsContent.push({ source: item.source || 'fetched-bundle.js', code: item.code });
        }
      });
    }

    if (Array.isArray(runtime.sourceMapContents)) {
      runtime.sourceMapContents.forEach((item) => {
        if (item && typeof item.code === 'string' && item.code.length > 0) {
          scriptsContent.push({ source: `sourcemap:${item.source || 'src'}`, code: item.code });
        }
      });
    }

    if (Array.isArray(sessionSnapshot.requests)) {
      for (const req of sessionSnapshot.requests) {
        if (req && typeof req.responseBody === 'string' && /\.(js|mjs)(\?|$)/i.test(req.url || '')) {
          scriptsContent.push({ source: req.url, code: req.responseBody });
        }
      }
    }

    const obfuscationHits = [];
    const hiddenRoutesSet = new Set();
    const lazyChunksSet = new Set();
    const featureFlags = [];
    const decodedStrings = [];
    const taintFlows = [];
    const astRuleHits = [];
    const seenFlags = new Set();

    // Include compact extracted routes & lazy import() chunks from full-length BundleStreamScanner passes
    if (Array.isArray(runtime.bundleArtifacts)) {
      for (const art of runtime.bundleArtifacts) {
        if (art && Array.isArray(art.routes)) {
          art.routes.forEach(r => { if (typeof r === 'string') hiddenRoutesSet.add(r); });
        }
        if (art && Array.isArray(art.lazyChunks)) {
          art.lazyChunks.forEach(c => { if (typeof c === 'string') lazyChunksSet.add(c); });
        }
      }
    }

    // Build cross-chunk export symbol index across all loaded bundles & source maps
    const crossChunkIndex = CrossChunkLinker.buildIndex(scriptsContent);

    for (const item of scriptsContent) {
      const { source, code } = item;
      const deob = JsLexerDeobfuscator.deobfuscate(code);
      const effectiveCode = deob.deobfuscatedCode || code;
      deob.decodedStrings.forEach(d => decodedStrings.push({ ...d, source }));
      deob.foldedLiterals.forEach(val => decodedStrings.push({ kind: 'CONCAT_FOLDED', value: val, source }));

      // 0. Semgrep-style Structural AST Parsing & Cross-Chunk Taint Analysis
      const astRes = JsAstEngine.analyze(effectiveCode, source, crossChunkIndex);
      if (astRes.taintFlows && astRes.taintFlows.length > 0) {
        taintFlows.push(...astRes.taintFlows);
      }
      if (astRes.astRuleHits && astRes.astRuleHits.length > 0) {
        astRuleHits.push(...astRes.astRuleHits);
      }

      // Capture dynamic import() lazy chunk declarations from inline/cached scripts too
      const scanRes = BundleStreamScanner.scanChunk(source, code);
      (scanRes.lazyChunks || []).forEach(c => lazyChunksSet.add(c));

      // 1. Obfuscation & Dynamic Code Execution
      for (const pat of OBFUSCATION_PATTERNS) {
        pat.regex.lastIndex = 0;
        const match = pat.regex.exec(code);
        if (match) {
          const snippet = code.slice(Math.max(0, match.index - 20), Math.min(code.length, match.index + 80)).replace(/\s+/g, ' ');
          obfuscationHits.push({
            source,
            technique: pat.name,
            severity: pat.severity,
            snippet
          });
        }
      }

      // 2. Hidden / Unreferenced API & Admin Routes (scanned across deobfuscated + folded code!)
      HIDDEN_ROUTE_REGEX.lastIndex = 0;
      let routeMatch;
      while ((routeMatch = HIDDEN_ROUTE_REGEX.exec(effectiveCode)) !== null) {
        if (routeMatch[1] && routeMatch[1].length < 120) {
          hiddenRoutesSet.add(routeMatch[1]);
        }
      }

      // 3. Client-Side Feature Flags & Admin Toggles
      FEATURE_FLAG_REGEX.lastIndex = 0;
      let flagMatch;
      while ((flagMatch = FEATURE_FLAG_REGEX.exec(effectiveCode)) !== null) {
        const key = `${flagMatch[1]}=${flagMatch[2]}`;
        if (!seenFlags.has(key)) {
          seenFlags.add(key);
          featureFlags.push({
            flag: flagMatch[1],
            value: flagMatch[2] === '!0' ? 'true' : (flagMatch[2] === '!1' ? 'false' : flagMatch[2]),
            source
          });
        }
      }
    }

    const hiddenRoutes = Array.from(hiddenRoutesSet).slice(0, 100);

    // Emit Findings
    if (obfuscationHits.length > 0) {
      const highHit = obfuscationHits.find(h => h.severity === SEVERITY_LEVELS.HIGH) || obfuscationHits[0];
      findings.push(FindingModel.normalize({
        id: 'JS_AST_OBFUSCATED_EXECUTION',
        title: `Obfuscated Dynamic JavaScript Execution Detected (${highHit.technique})`,
        category: FINDING_CATEGORIES.XSS,
        severity: highHit.severity,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: highHit.source,
        evidence: `Detected ${obfuscationHits.length} obfuscated execution pattern(s), e.g., ${highHit.technique} in "${highHit.source}": ${highHit.snippet}`,
        explanation: 'Obfuscated eval(atob(...)), packed scripts, or large hex-encoded arrays often hide client-side skimmers, malicious injections, or unsafe dynamic code evaluation.',
        remediation: 'Remove dynamic eval()/Function() execution, enforce strict CSP without unsafe-eval, and audit third-party bundles.',
        limitations: 'Static pattern matching on observed script sources; commercial anti-bot scripts may also use obfuscation.',
        cwe: 'CWE-95',
        cvss: highHit.severity === SEVERITY_LEVELS.HIGH ? 6.5 : 4.3
      }));
    }

    const adminRoutes = hiddenRoutes.filter(r => /\/(admin|internal|debug|actuator)/i.test(r));
    if (adminRoutes.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'JS_AST_HIDDEN_ADMIN_ROUTES',
        title: `Client-Side Bundle Exposes ${adminRoutes.length} Internal/Admin Route Reference(s)`,
        category: FINDING_CATEGORIES.ENDPOINT,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: adminRoutes[0],
        evidence: `Extracted internal route strings from JS bundle: ${adminRoutes.slice(0, 5).join(', ')}`,
        explanation: 'Shipping internal, debug, or administrative route definitions in public client-side JavaScript reveals backend attack surface to attackers.',
        remediation: 'Split administrative UI bundles into separate authenticated deployments and enforce server-side authorization on all internal routes.',
        limitations: 'Route string extraction only; does not imply the routes lack server-side authentication.',
        cwe: 'CWE-200',
        cvss: 0.0
      }));
    }

    const hardcodedSecrets = astRuleHits.filter(h => h.ruleId === 'AST_HARDCODED_SENSITIVE_ASSIGN');
    if (hardcodedSecrets.length > 0) {
      const topSec = hardcodedSecrets[0];
      findings.push(FindingModel.normalize({
        id: 'AST_HARDCODED_SENSITIVE_ASSIGN',
        title: `AST Detected Hardcoded Credential Assignment (${topSec.source})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.CRITICAL,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: topSec.scriptUrl || targetUrl,
        parameter: topSec.source,
        line: topSec.line,
        column: topSec.column,
        evidence: `AST matched literal credential assignment "${topSec.source}" at line ${topSec.line}:${topSec.column}`,
        explanation: 'Structural AST inspection identified a hardcoded secret or private key variable shipped in client-accessible JavaScript.',
        remediation: 'Remove hardcoded keys from source immediately, rotate affected credentials, and inject secrets server-side.',
        limitations: 'Static AST assignment rule match (comments ignored); secret validity is not verified externally.',
        cwe: 'CWE-798',
        cvss: 9.1
      }));
    }

    const lazyChunks = Array.from(lazyChunksSet).slice(0, 40);

    return {
      obfuscationHits,
      hiddenRoutes,
      lazyChunks,
      featureFlags,
      decodedStrings: decodedStrings.slice(0, 60),
      taintFlows: taintFlows.slice(0, 60),
      astRuleHits: astRuleHits.slice(0, 60),
      crossChunkSummary: crossChunkIndex.summary,
      findings,
      stats: {
        scriptsAudited: scriptsContent.length,
        obfuscationCount: obfuscationHits.length,
        hiddenRoutesCount: hiddenRoutes.length,
        lazyChunksCount: lazyChunks.length,
        featureFlagsCount: featureFlags.length,
        decodedStringsCount: decodedStrings.length,
        taintFlowsCount: taintFlows.length,
        astRuleHitsCount: astRuleHits.length,
        crossChunkLinkedCount: (crossChunkIndex.summary?.linkedSymbols || []).length
      }
    };
  }
}
