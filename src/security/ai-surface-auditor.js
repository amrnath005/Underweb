// src/security/ai-surface-auditor.js
// Client-Side AI / LLM Integration & Prompt-Surface Security Auditor (CWE-200 / CWE-79).
// Passively inspects client bundles, hydration objects, and network telemetry for:
// 1. Direct browser-to-LLM-provider calls risking API key exposure
// 2. Exposed system prompts or agent instructions serialized to client state
// 3. Unsanitized AI/markdown rendering sinks in web chat components

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

const AI_PROVIDER_HOST_REGEX = /\b(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.cohere\.ai|api-inference\.huggingface\.co)\b/i;
const SYSTEM_PROMPT_KEY_REGEX = /^(?:system_?prompt|system_?instructions|assistant_?instructions|agent_?prompt|developer_?prompt|base_?prompt|tool_?definitions)$/i;
const AI_UNSANITIZED_RENDER_REGEX = /(?:dangerouslySetInnerHTML\s*:\s*\{?\s*__html\s*:\s*[^}]{0,100}(?:marked|markdown|renderMarkdown|aiResponse|assistantMessage|completion|modelOutput)|\.innerHTML\s*=\s*[^;\n]{0,100}(?:marked|markdown|renderMarkdown|aiResponse|assistantMessage|completion|modelOutput))/i;

export class AiSurfaceAuditor {
  /**
   * Passively audit browser AI/LLM integration surface from captured scripts, requests, and hydration state.
   * @param {object} sessionSnapshot
   * @returns {object} { directProviderCalls, exposedPrompts, unsanitizedSinks, findings, stats }
   */
  static audit(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const apis = Array.isArray(runtime.apis) ? runtime.apis : [];

    const directProviderCalls = [];
    const exposedPrompts = [];
    const unsanitizedSinks = [];

    // 1. Inspect requests and scripts for direct browser calls to LLM provider APIs
    const seenProviders = new Set();
    for (const item of [...requests, ...apis]) {
      if (!item || !item.url) continue;
      const m = String(item.url).match(AI_PROVIDER_HOST_REGEX);
      if (m && !seenProviders.has(m[1].toLowerCase())) {
        seenProviders.add(m[1].toLowerCase());
        const reqHeaders = item.requestHeaders || {};
        const hasAuthHeader = Object.keys(reqHeaders).some(k => /^(?:authorization|x-api-key|x-goog-api-key)$/i.test(k));
        directProviderCalls.push({
          provider: m[1],
          source: item.url,
          hasClientAuthHeader: hasAuthHeader
        });
      }
    }

    const scriptSources = [
      ...(Array.isArray(runtime.inlineScripts) ? runtime.inlineScripts.map((c, i) => ({ source: `inline-${i + 1}`, code: c })) : []),
      ...(Array.isArray(runtime.fetchedScripts) ? runtime.fetchedScripts : [])
    ];

    for (const sc of scriptSources) {
      if (!sc || typeof sc.code !== 'string') continue;
      const hostMatch = sc.code.match(AI_PROVIDER_HOST_REGEX);
      if (hostMatch && !seenProviders.has(hostMatch[1].toLowerCase())) {
        seenProviders.add(hostMatch[1].toLowerCase());
        directProviderCalls.push({
          provider: hostMatch[1],
          source: sc.source || 'bundle.js',
          hasClientAuthHeader: /x-api-key|x-goog-api-key|Bearer\s+/i.test(sc.code)
        });
      }

      // Check inline/bundle prompt declarations (redacted)
      const promptLiteralMatch = sc.code.match(/\b(systemPrompt|system_prompt|assistantInstructions|agentPrompt)\s*[:=]\s*(['"`])([^'"`]{12,180})\2/);
      if (promptLiteralMatch) {
        exposedPrompts.push({
          source: sc.source || 'bundle.js',
          key: promptLiteralMatch[1],
          preview: `${promptLiteralMatch[3].slice(0, 32)}... [REDACTED]`
        });
      }

      // Check unsanitized AI markdown/HTML rendering sinks
      const sinkMatch = sc.code.match(AI_UNSANITIZED_RENDER_REGEX);
      if (sinkMatch && !/DOMPurify\.sanitize|sanitizeHtml/i.test(sc.code.slice(Math.max(0, sinkMatch.index - 60), sinkMatch.index + 200))) {
        unsanitizedSinks.push({
          source: sc.source || 'bundle.js',
          snippet: sinkMatch[0].slice(0, 100).replace(/\s+/g, ' ')
        });
      }
    }

    // 2. Check SSR hydration states for serialized system prompts
    if (runtime.hydrationStates && typeof runtime.hydrationStates === 'object') {
      this._scanHydrationForPrompts(runtime.hydrationStates, 'hydration', 0, exposedPrompts);
    }

    if (directProviderCalls.length > 0) {
      const first = directProviderCalls[0];
      findings.push(FindingModel.normalize({
        id: 'AI_CLIENT_DIRECT_PROVIDER_CALL',
        title: `Browser Bundle References Direct LLM Provider Endpoint (${first.provider})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: first.hasClientAuthHeader ? SEVERITY_LEVELS.HIGH : SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: first.source.startsWith('http') ? first.source : targetUrl,
        parameter: first.provider,
        evidence: `Observed direct reference to "${first.provider}" in "${first.source}"${first.hasClientAuthHeader ? ' alongside client API auth headers' : ''}.`,
        explanation: 'Calling foundation-model APIs directly from browser JavaScript exposes provider credentials or allows unauthenticated quota/token abuse unless mediated by an authenticated server proxy (CWE-200).',
        remediation: 'Proxy all LLM requests through an authenticated backend route, keep API keys strictly in server environment variables, and apply per-user rate/budget quotas.',
        limitations: 'Passive script/network observation; intentional user-supplied BYOK (Bring Your Own Key) playgrounds may trigger this rule.',
        cwe: 'CWE-200',
        cvss: first.hasClientAuthHeader ? 7.5 : 4.3
      }));
    }

    if (exposedPrompts.length > 0) {
      const sample = exposedPrompts[0];
      findings.push(FindingModel.normalize({
        id: 'AI_SYSTEM_PROMPT_EXPOSED',
        title: `LLM System Prompt / Agent Instructions Serialized Client-Side (${sample.key})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: sample.key,
        evidence: `Found "${sample.key}" serialized in "${sample.source}": ${sample.preview}`,
        explanation: 'Shipping system prompts, tool schemas, or safety instructions into browser JS or SSR hydration exposes internal business logic and makes prompt-injection tuning easier for attackers (CWE-200).',
        remediation: 'Keep system instructions, tool schemas, and policy guardrails exclusively on your backend orchestration service.',
        limitations: 'Prompt text preview is redacted automatically; verify whether the string represents sensitive logic vs. demo placeholder text.',
        cwe: 'CWE-200',
        cvss: 4.3
      }));
    }

    if (unsanitizedSinks.length > 0) {
      const sample = unsanitizedSinks[0];
      findings.push(FindingModel.normalize({
        id: 'AI_UNSANITIZED_OUTPUT_SINK',
        title: `Unsanitized AI / Markdown Output Passed to HTML DOM Sink (${unsanitizedSinks.length})`,
        category: FINDING_CATEGORIES.XSS,
        severity: SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.POTENTIAL,
        affectedUrl: targetUrl,
        parameter: sample.source,
        evidence: `Snippet in "${sample.source}" renders AI response without DOMPurify sanitization: "${sample.snippet}".`,
        explanation: 'If an AI assistant summarizes untrusted external web content or poisoned documents (indirect prompt injection) and output is injected raw into innerHTML or dangerouslySetInnerHTML, attackers can achieve Markdown/HTML XSS (CWE-79).',
        remediation: 'Sanitize all rendered model output with DOMPurify (disallowing raw HTML/data URLs) or use a safe React markdown component with skipHtml enabled.',
        limitations: 'Static pattern detection on script bundles; sanitization applied inside helper wrappers may reduce actual risk.',
        cwe: 'CWE-79',
        cvss: 6.1
      }));
    }

    return {
      directProviderCalls,
      exposedPrompts,
      unsanitizedSinks,
      findings,
      stats: {
        directCallsCount: directProviderCalls.length,
        exposedPromptsCount: exposedPrompts.length,
        unsanitizedSinksCount: unsanitizedSinks.length
      }
    };
  }

  static _scanHydrationForPrompts(obj, prefix, depth, out) {
    if (!obj || typeof obj !== 'object' || depth > 5 || out.length >= 10) return;
    if (Array.isArray(obj)) {
      obj.slice(0, 5).forEach((item, idx) => this._scanHydrationForPrompts(item, `${prefix}[${idx}]`, depth + 1, out));
      return;
    }
    for (const [k, v] of Object.entries(obj)) {
      const fullPath = `${prefix}.${k}`;
      if (SYSTEM_PROMPT_KEY_REGEX.test(k) && typeof v === 'string' && v.length > 5) {
        out.push({ source: fullPath, key: k, preview: `${v.slice(0, 28)}... [REDACTED]` });
      } else if (v && typeof v === 'object') {
        this._scanHydrationForPrompts(v, fullPath, depth + 1, out);
      }
    }
  }
}
