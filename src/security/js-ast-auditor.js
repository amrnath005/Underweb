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

const INSECURE_STORAGE_KEY_RE = /(?:localStorage|sessionStorage)\.setItem\s*\(\s*["'`]([^"'`]*(?:token|jwt|auth|session|secret|api[_-]?key|password|access_?key|refresh_?token)[^"'`]*)["'`]/gi;
const INSECURE_RANDOM_RE = /\b(?:const|let|var)?\s*([a-zA-Z0-9_$]*(?:token|nonce|otp|csrf|session|secret|password|salt|verifyCode|authKey)[a-zA-Z0-9_$]*)\s*[:=][^;\n]{0,80}Math\.random\s*\(\s*\)/gi;
const REDOS_NESTED_QUANTIFIER_RE = /\/(?![/*])[^/\n]{0,60}\((?:[^()\n\\]|\\.)*[+*](?:[^()\n\\]|\\.)*\)[+*{]/g;
const POSTMSG_HANDLER_RE = /addEventListener\s*\(\s*["']message["']\s*,\s*(?:function\s*\w*\s*)?\(([^)]{1,40})\)\s*(?:=>)?\s*\{/gi;
const SOURCEMAP_SECURITY_COMMENT_RE = /\/\/\s*(TODO|FIXME|HACK|XXX|TEMP)\b[^\n]{0,120}\b(?:auth|security|bypass|secret|password|token|vuln|xss|csrf|sql|admin|cors|sanitize|hack|debug|remove\s+before\s+prod)/gi;

function computeLineCol(text = '', idx = 0) {
  if (!text || idx <= 0) return { line: 1, column: 1 };
  const parts = text.slice(0, idx).split('\n');
  return { line: parts.length, column: (parts[parts.length - 1] || '').length + 1 };
}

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
    const staticBugHits = [];
    const seenFlags = new Set();
    const seenBugKeys = new Set();

    const recordStaticBug = (hit) => {
      const k = `${hit.kind}:${hit.source}:${hit.line}:${hit.detail}`;
      if (!seenBugKeys.has(k) && staticBugHits.length < 60) {
        seenBugKeys.add(k);
        staticBugHits.push(hit);
      }
    };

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

      // 4. Static Security Smells & Logic Bugs (with exact 1-based line:column)
      // 4a. Sensitive tokens persisted into localStorage/sessionStorage
      INSECURE_STORAGE_KEY_RE.lastIndex = 0;
      let stMatch;
      while ((stMatch = INSECURE_STORAGE_KEY_RE.exec(code)) !== null) {
        const loc = computeLineCol(code, stMatch.index);
        recordStaticBug({ kind: 'INSECURE_STORAGE_TOKEN', source, line: loc.line, column: loc.column, detail: stMatch[1] });
      }

      // 4b. Weak PRNG (Math.random) used for tokens/nonces/OTPs/secrets
      INSECURE_RANDOM_RE.lastIndex = 0;
      let randMatch;
      while ((randMatch = INSECURE_RANDOM_RE.exec(code)) !== null) {
        const loc = computeLineCol(code, randMatch.index);
        recordStaticBug({ kind: 'INSECURE_RANDOMNESS', source, line: loc.line, column: loc.column, detail: randMatch[1] });
      }

      // 4c. Nested-quantifier ReDoS risk inside literal regexes
      if (code.length <= 200000) {
        REDOS_NESTED_QUANTIFIER_RE.lastIndex = 0;
        let rdMatch;
        while ((rdMatch = REDOS_NESTED_QUANTIFIER_RE.exec(code)) !== null) {
          const sample = rdMatch[0];
          // Filter out obvious division or comment sequences
          if (sample.includes('*/') || sample.includes(' ') && sample.length > 50) continue;
          const loc = computeLineCol(code, rdMatch.index);
          recordStaticBug({ kind: 'REDOS_RISK_REGEX', source, line: loc.line, column: loc.column, detail: sample.slice(0, 70) });
        }
      }

      // 4d. Static postMessage listener missing origin verification
      POSTMSG_HANDLER_RE.lastIndex = 0;
      let pmMatch;
      while ((pmMatch = POSTMSG_HANDLER_RE.exec(code)) !== null) {
        const paramName = (pmMatch[1] || 'event').split(',')[0].trim();
        const bodyWindow = code.slice(pmMatch.index, Math.min(code.length, pmMatch.index + 550));
        const readsData = new RegExp(`\\b${paramName.replace(/[^a-zA-Z0-9_$]/g, '')}\\.data\\b`).test(bodyWindow);
        const checksOrigin = new RegExp(`\\b${paramName.replace(/[^a-zA-Z0-9_$]/g, '')}\\.origin\\b`).test(bodyWindow);
        if (readsData && !checksOrigin) {
          const loc = computeLineCol(code, pmMatch.index);
          recordStaticBug({ kind: 'POSTMESSAGE_NO_ORIGIN', source, line: loc.line, column: loc.column, detail: `${paramName}.data without ${paramName}.origin check` });
        }
      }

      // 4e. SourceMap internal security/auth TODO/FIXME/HACK comments
      if (source.startsWith('sourcemap:')) {
        SOURCEMAP_SECURITY_COMMENT_RE.lastIndex = 0;
        let cMatch;
        while ((cMatch = SOURCEMAP_SECURITY_COMMENT_RE.exec(code)) !== null) {
          const loc = computeLineCol(code, cMatch.index);
          recordStaticBug({ kind: 'SOURCEMAP_SECURITY_COMMENT', source, line: loc.line, column: loc.column, detail: cMatch[0].slice(0, 120) });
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

    // Surface the 4 Semgrep-style AST taint rules that previously sat silent inside astRuleHits
    const emitAstRule = (ruleId, category, severity, cvss, cwe, explanation, remediation) => {
      const hit = astRuleHits.find(h => h.ruleId === ruleId);
      if (!hit) return;
      findings.push(FindingModel.normalize({
        id: ruleId,
        title: hit.title,
        category,
        severity,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: hit.scriptUrl || targetUrl,
        parameter: hit.sink || hit.source,
        line: hit.line,
        column: hit.column,
        taintTrace: hit.trace || `${hit.source} -> ${hit.sink}`,
        evidence: `${hit.trace || `${hit.source} -> ${hit.sink}`} at ${hit.scriptUrl || targetUrl}:${hit.line}:${hit.column}${hit.snippet ? ` | ${hit.snippet}` : ''}`,
        explanation,
        remediation,
        limitations: 'Intraprocedural/cross-chunk static AST flow analysis; manually confirm reachability with authorized input.',
        cwe,
        cvss
      }));
    };

    emitAstRule(
      'AST_DYNAMIC_EVAL_TAINTED',
      FINDING_CATEGORIES.XSS,
      SEVERITY_LEVELS.HIGH,
      8.1,
      'CWE-95',
      'Structural AST analysis traced an untrusted client source directly into dynamic code execution (eval / Function) without sanitization.',
      'Replace eval()/new Function() with strict JSON.parse() or explicit allowlisted dispatch tables.'
    );
    emitAstRule(
      'AST_DOM_XSS_UNSANITIZED',
      FINDING_CATEGORIES.XSS,
      SEVERITY_LEVELS.HIGH,
      7.4,
      'CWE-79',
      'Structural AST analysis traced an untrusted client source into an HTML/DOM sink (innerHTML, outerHTML, dangerouslySetInnerHTML, or dangerous attribute) without a sanitizer.',
      'Use textContent instead of innerHTML, or sanitize required HTML strictly with DOMPurify.sanitize().'
    );
    emitAstRule(
      'AST_OPEN_REDIRECT_TAINTED',
      FINDING_CATEGORIES.ENDPOINT,
      SEVERITY_LEVELS.MEDIUM,
      5.4,
      'CWE-601',
      'Structural AST analysis traced an untrusted URL parameter/hash directly into a navigation sink without an origin/relative-path guard.',
      'Verify redirect destinations start with a single "/" (not "//") or match an explicit trusted origin allowlist.'
    );
    emitAstRule(
      'AST_PROTOTYPE_DYNAMIC_KEY',
      FINDING_CATEGORIES.XSS,
      SEVERITY_LEVELS.HIGH,
      7.5,
      'CWE-1321',
      'Structural AST analysis detected an unguarded tainted dynamic property assignment risking client-side prototype pollution.',
      'Reject __proto__, constructor, and prototype keys before dynamic assignment or use Map / Object.create(null).'
    );

    // Emit findings for new static bug & security-smell checks
    const postMsgNoOrigin = staticBugHits.filter(h => h.kind === 'POSTMESSAGE_NO_ORIGIN');
    if (postMsgNoOrigin.length > 0) {
      const h = postMsgNoOrigin[0];
      findings.push(FindingModel.normalize({
        id: 'JS_AST_POSTMESSAGE_MISSING_ORIGIN_CHECK',
        title: `Static AST: postMessage Handler Reads Data Without Checking event.origin (${postMsgNoOrigin.length})`,
        category: FINDING_CATEGORIES.POSTMESSAGE,
        severity: SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.POTENTIAL,
        affectedUrl: h.source.startsWith('http') ? h.source : targetUrl,
        parameter: 'window.message',
        line: h.line,
        column: h.column,
        evidence: `${h.detail} in ${h.source}:${h.line}:${h.column}`,
        explanation: 'A static window.addEventListener("message") handler reads event.data without checking event.origin inside the handler body.',
        remediation: 'Check `if (!TRUSTED_ORIGINS.has(event.origin)) return;` as the first line of every message listener.',
        limitations: 'Static body window scan; origin validation may occur in an external helper function.',
        cwe: 'CWE-345',
        cvss: 6.5
      }));
    }

    const storageTokens = staticBugHits.filter(h => h.kind === 'INSECURE_STORAGE_TOKEN');
    if (storageTokens.length > 0) {
      const h = storageTokens[0];
      findings.push(FindingModel.normalize({
        id: 'JS_AST_INSECURE_STORAGE_TOKEN',
        title: `Static AST: Auth/Secret Key Written to Web Storage (${h.detail})`,
        category: FINDING_CATEGORIES.STORAGE,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: h.source.startsWith('http') ? h.source : targetUrl,
        parameter: h.detail,
        line: h.line,
        column: h.column,
        evidence: `Storage write for "${h.detail}" at ${h.source}:${h.line}:${h.column}`,
        explanation: 'Code stores credential-named items inside localStorage or sessionStorage, making them readable by any JavaScript running on the origin.',
        remediation: 'Store session tokens in HttpOnly; Secure; SameSite=Lax cookies rather than Web Storage.',
        limitations: 'Static key-name inspection; verify whether the stored value is actually a live credential.',
        cwe: 'CWE-922',
        cvss: 5.3
      }));
    }

    const weakRandom = staticBugHits.filter(h => h.kind === 'INSECURE_RANDOMNESS');
    if (weakRandom.length > 0) {
      const h = weakRandom[0];
      findings.push(FindingModel.normalize({
        id: 'JS_AST_INSECURE_RANDOMNESS',
        title: `Static AST: Non-Cryptographic Math.random() Used for "${h.detail}"`,
        category: FINDING_CATEGORIES.SESSION,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: h.source.startsWith('http') ? h.source : targetUrl,
        parameter: h.detail,
        line: h.line,
        column: h.column,
        evidence: `Math.random() assigned to "${h.detail}" at ${h.source}:${h.line}:${h.column}`,
        explanation: 'Math.random() is predictable and unsuitable for tokens, nonces, OTPs, CSRF keys, or session identifiers (CWE-338).',
        remediation: 'Use `crypto.randomUUID()` or `crypto.getRandomValues(new Uint8Array(32))` for security-sensitive values.',
        limitations: 'Static heuristic matching security-related variable names.',
        cwe: 'CWE-338',
        cvss: 5.3
      }));
    }

    const redosHits = staticBugHits.filter(h => h.kind === 'REDOS_RISK_REGEX');
    if (redosHits.length > 0) {
      const h = redosHits[0];
      findings.push(FindingModel.normalize({
        id: 'JS_AST_REDOS_RISK_REGEX',
        title: `Static AST: Potential ReDoS Nested-Quantifier Regex (${redosHits.length})`,
        category: FINDING_CATEGORIES.ENDPOINT,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.POTENTIAL,
        affectedUrl: h.source.startsWith('http') ? h.source : targetUrl,
        parameter: 'RegExp',
        line: h.line,
        column: h.column,
        evidence: `${h.detail} at ${h.source}:${h.line}:${h.column}`,
        explanation: 'Nested quantifiers like `(a+)+` can trigger catastrophic backtracking (CWE-1333), freezing the browser main thread or Node event loop on crafted input.',
        remediation: 'Rewrite regexes without overlapping nested quantifiers, bound input lengths first, or use linear-time matchers (RE2).',
        limitations: 'Static syntax check; confirm input length limits and actual backtracking behavior safely in local unit tests.',
        cwe: 'CWE-1333',
        cvss: 5.0
      }));
    }

    const smComments = staticBugHits.filter(h => h.kind === 'SOURCEMAP_SECURITY_COMMENT');
    if (smComments.length > 0) {
      const h = smComments[0];
      findings.push(FindingModel.normalize({
        id: 'JS_AST_SOURCEMAP_INTERNAL_COMMENTS',
        title: `Source Map Exposes ${smComments.length} Internal Security/Auth TODO Comment(s)`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: h.source,
        parameter: 'sourceMapComment',
        line: h.line,
        column: h.column,
        evidence: `${h.detail} (${h.source}:${h.line}:${h.column})`,
        explanation: 'Publicly served source maps expose developer comments referencing unfinished auth/security work, workarounds, or known bugs.',
        remediation: 'Remove public `.js.map` files from production CDNs/servers and resolve security TODO/FIXME notes before release.',
        limitations: 'Observed in fetched unminified source map content.',
        cwe: 'CWE-540',
        cvss: 3.1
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
      staticBugHits: staticBugHits.slice(0, 60),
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
        staticBugHitsCount: staticBugHits.length,
        insecureStorageCount: storageTokens.length,
        insecureRandomCount: weakRandom.length,
        redosCount: redosHits.length,
        unsafePostMessageCount: postMsgNoOrigin.length,
        sourceMapCommentsCount: smComments.length,
        crossChunkLinkedCount: (crossChunkIndex.summary?.linkedSymbols || []).length
      }
    };
  }
}
