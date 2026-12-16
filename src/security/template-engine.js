// src/security/template-engine.js
// Nuclei-inspired Declarative Passive Security Rule Engine.
// Matches built-in and user-imported JSON/YAML templates strictly against passively observed telemetry.
// Active template probing is blocked by default via BoundaryEnforcer and permitted ONLY on loopback/local
// labs through an explicitly opted-in ActiveVerificationInterface.

import { BUILTIN_SECURITY_TEMPLATES } from '../../data/security-templates.js';
import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { BoundaryEnforcer } from './boundary-enforcer.js';

export class TemplateEngine {
  /**
   * Build searchable telemetry corpora from a session snapshot and cookie jar.
   * @param {object} sessionSnapshot
   * @param {Array<object>} [rawCookies=[]]
   * @returns {object}
   */
  static buildTelemetryCorpus(sessionSnapshot = {}, rawCookies = []) {
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const runtime = sessionSnapshot.runtime || {};
    const mainHeaders = (sessionSnapshot.security && sessionSnapshot.security.headers) || {};

    const headerLines = [];
    for (const [k, v] of Object.entries(mainHeaders)) {
      headerLines.push(`${String(k).toLowerCase()}: ${String(v)}`);
    }
    const urls = [];
    if (sessionSnapshot.url) urls.push(sessionSnapshot.url);

    const bodies = [];
    if (typeof runtime.documentHtml === 'string' && runtime.documentHtml.length > 0) {
      bodies.push(runtime.documentHtml.slice(0, 150000));
    }
    if (Array.isArray(runtime.hydrationStates)) {
      runtime.hydrationStates.forEach(h => {
        if (h && h.rawText) bodies.push(String(h.rawText).slice(0, 60000));
        else if (h && h.data) bodies.push(JSON.stringify(h.data).slice(0, 60000));
      });
    }

    const statuses = new Set();
    for (const api of (Array.isArray(runtime.apis) ? runtime.apis : [])) {
      if (!api) continue;
      if (api.url) urls.push(api.url);
      if (typeof api.status === 'number') statuses.add(api.status);
      if (typeof api.response === 'string' && api.response.length > 0) {
        bodies.push(api.response.slice(0, 120000));
      }
    }
    for (const req of requests) {
      if (!req) continue;
      if (req.url) urls.push(req.url);
      if (typeof req.statusCode === 'number') statuses.add(req.statusCode);
      if (req.responseHeaders && typeof req.responseHeaders === 'object') {
        for (const [hk, hv] of Object.entries(req.responseHeaders)) {
          headerLines.push(`${String(hk).toLowerCase()}: ${String(hv)}`);
        }
      }
      if (typeof req.responseBody === 'string' && req.responseBody.length > 0) {
        bodies.push(req.responseBody.slice(0, 120000));
      }
    }

    const scripts = [];
    if (Array.isArray(runtime.inlineScripts)) {
      runtime.inlineScripts.forEach(s => { if (typeof s === 'string') scripts.push(s.slice(0, 40000)); });
    }
    if (Array.isArray(runtime.fetchedScripts)) {
      runtime.fetchedScripts.forEach(fs => { if (fs && typeof fs.code === 'string') scripts.push(fs.code.slice(0, 40000)); });
    }
    if (Array.isArray(runtime.sourceMapContents)) {
      runtime.sourceMapContents.forEach(smc => { if (smc && typeof smc.code === 'string') scripts.push(smc.code.slice(0, 40000)); });
    }

    const cookieLines = (rawCookies || []).map(c => {
      if (!c || !c.name) return '';
      const flags = [];
      if (c.secure) flags.push('Secure');
      if (c.httpOnly) flags.push('HttpOnly');
      if (c.sameSite) flags.push(`SameSite=${c.sameSite}`);
      if (c.path) flags.push(`Path=${c.path}`);
      return `${c.name}=<redacted>; ${flags.join('; ')}`;
    }).filter(Boolean);

    const headerText = headerLines.join('\n');
    const bodyText = bodies.join('\n');
    const urlText = urls.join('\n');
    const scriptText = scripts.join('\n');
    const cookieText = cookieLines.join('\n');
    const allText = [headerText, urlText, cookieText, bodyText, scriptText].filter(Boolean).join('\n');

    return {
      header: headerText,
      headers: headerText,
      body: bodyText,
      url: urlText,
      script: scriptText,
      cookie: cookieText,
      all: allText,
      statuses
    };
  }

  /**
   * Evaluate a single declarative matcher against the telemetry corpus.
   */
  static _evalMatcher(matcher, corpus) {
    if (!matcher || typeof matcher !== 'object') return { matched: false, sample: '' };
    const part = String(matcher.part || 'all').toLowerCase();
    const targetText = corpus[part] !== undefined ? corpus[part] : corpus.all;
    const condition = String(matcher.condition || 'or').toLowerCase();
    const negative = matcher.negative === true;
    let rawMatched = false;
    let sample = '';

    if (matcher.type === 'status' && Array.isArray(matcher.status)) {
      rawMatched = matcher.status.some(s => corpus.statuses.has(Number(s)));
      if (rawMatched) sample = `HTTP status matched (${matcher.status.join(',')})`;
    } else if (matcher.type === 'word' && Array.isArray(matcher.words) && matcher.words.length > 0) {
      const lowerCorpus = targetText.toLowerCase();
      if (condition === 'and') {
        rawMatched = matcher.words.every(w => lowerCorpus.includes(String(w).toLowerCase()));
        if (rawMatched) sample = `Matched all words: ${matcher.words.slice(0, 3).join(', ')}`;
      } else {
        const hit = matcher.words.find(w => lowerCorpus.includes(String(w).toLowerCase()));
        rawMatched = !!hit;
        if (hit) sample = `Matched word: "${hit}"`;
      }
    } else if (matcher.type === 'regex' && Array.isArray(matcher.regex) && matcher.regex.length > 0) {
      const checks = matcher.regex.map(pat => {
        try {
          const re = new RegExp(pat, 'i');
          const m = re.exec(targetText);
          return m ? m[0].slice(0, 90) : null;
        } catch {
          return null;
        }
      });
      if (condition === 'and') {
        rawMatched = checks.every(Boolean);
        if (rawMatched) sample = checks.filter(Boolean)[0];
      } else {
        const hit = checks.find(Boolean);
        rawMatched = !!hit;
        if (hit) sample = hit;
      }
    }

    const finalMatch = negative ? !rawMatched : rawMatched;
    return { matched: finalMatch, sample: finalMatch ? (sample || (negative ? 'Negative constraint satisfied' : 'Matched')) : '' };
  }

  /**
   * Parse custom JSON or simplified Nuclei YAML templates entered by the user.
   * Rejects malformed or unsafe active rules cleanly while preserving valid passive templates.
   * @param {string|Array<object>} input
   * @returns {{ templates: Array<object>, errors: Array<string> }}
   */
  static parseCustomTemplates(input) {
    const errors = [];
    let parsedList = [];

    if (Array.isArray(input)) {
      parsedList = input;
    } else if (typeof input === 'string') {
      const trimmed = input.trim();
      if (!trimmed) return { templates: [], errors: [] };

      if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
        try {
          const jsonVal = JSON.parse(trimmed);
          parsedList = Array.isArray(jsonVal) ? jsonVal : [jsonVal];
        } catch (err) {
          return { templates: [], errors: [`Invalid JSON template: ${err.message}`] };
        }
      } else {
        // Simplified browser-safe YAML subset parser supporting id/info/matchers blocks
        const docs = trimmed.split(/\n---\s*\n/).filter(d => d.trim().length > 0);
        for (const doc of docs) {
          const parsedYaml = this._parseSimpleYamlTemplate(doc);
          if (parsedYaml.error) errors.push(parsedYaml.error);
          else if (parsedYaml.template) parsedList.push(parsedYaml.template);
        }
      }
    }

    const valid = [];
    for (const tpl of parsedList) {
      if (!tpl || !tpl.id || !Array.isArray(tpl.matchers) || tpl.matchers.length === 0) {
        errors.push(`Template "${tpl?.id || 'unnamed'}" skipped: requires id and non-empty matchers[].`);
        continue;
      }
      valid.push({
        id: String(tpl.id).trim(),
        mode: tpl.mode === 'active' ? 'active' : 'passive',
        custom: true,
        info: {
          name: tpl.info?.name || tpl.id,
          severity: String(tpl.info?.severity || 'MEDIUM').toUpperCase(),
          category: String(tpl.info?.category || 'ENDPOINT').toUpperCase(),
          cwe: tpl.info?.cwe || 'CWE-200',
          cvss: typeof tpl.info?.cvss === 'number' ? tpl.info.cvss : 4.3,
          description: tpl.info?.description || `Matched declarative template "${tpl.id}".`,
          remediation: tpl.info?.remediation || 'Review configuration and remove unintended exposure.'
        },
        'matchers-condition': tpl['matchers-condition'] || 'and',
        matchers: tpl.matchers
      });
    }

    return { templates: valid, errors };
  }

  static _parseSimpleYamlTemplate(docText) {
    try {
      const lines = docText.split('\n');
      const tpl = { id: '', mode: 'passive', info: {}, 'matchers-condition': 'and', matchers: [] };
      let section = '';
      let curMatcher = null;
      let curListKey = null;

      for (const rawLine of lines) {
        const lineNoComment = rawLine.replace(/\s+#.*$/, '');
        if (!lineNoComment.trim() || lineNoComment.trim().startsWith('#')) continue;
        const indent = rawLine.search(/\S/);
        const trimmed = lineNoComment.trim();

        if (indent === 0) {
          curListKey = null;
          if (trimmed.startsWith('id:')) {
            tpl.id = trimmed.slice(3).trim().replace(/^['"]|['"]$/g, '');
          } else if (trimmed.startsWith('mode:')) {
            tpl.mode = trimmed.slice(5).trim().replace(/^['"]|['"]$/g, '');
          } else if (trimmed.startsWith('matchers-condition:')) {
            tpl['matchers-condition'] = trimmed.slice(19).trim().replace(/^['"]|['"]$/g, '');
          } else if (trimmed === 'info:') {
            section = 'info';
          } else if (trimmed === 'matchers:') {
            section = 'matchers';
          }
          continue;
        }

        if (section === 'info') {
          const sepIdx = trimmed.indexOf(':');
          if (sepIdx > 0) {
            const k = trimmed.slice(0, sepIdx).trim();
            const v = trimmed.slice(sepIdx + 1).trim().replace(/^['"]|['"]$/g, '');
            tpl.info[k] = k === 'cvss' ? parseFloat(v) || 0 : v;
          }
          continue;
        }

        if (section === 'matchers') {
          if (trimmed.startsWith('- ')) {
            const itemStr = trimmed.slice(2).trim();
            if (itemStr.includes(':')) {
              curMatcher = { type: 'word', part: 'all' };
              tpl.matchers.push(curMatcher);
              curListKey = null;
              const sepIdx = itemStr.indexOf(':');
              const k = itemStr.slice(0, sepIdx).trim();
              const v = itemStr.slice(sepIdx + 1).trim().replace(/^['"]|['"]$/g, '');
              curMatcher[k] = v;
            } else if (curMatcher && curListKey) {
              curMatcher[curListKey].push(itemStr.replace(/^['"]|['"]$/g, ''));
            }
            continue;
          }
          const sepIdx = trimmed.indexOf(':');
          if (sepIdx > 0 && curMatcher) {
            const k = trimmed.slice(0, sepIdx).trim();
            const v = trimmed.slice(sepIdx + 1).trim();
            if (!v) {
              curListKey = k;
              if (!Array.isArray(curMatcher[k])) curMatcher[k] = [];
            } else {
              curListKey = null;
              curMatcher[k] = v === 'true' ? true : (v === 'false' ? false : v.replace(/^['"]|['"]$/g, ''));
            }
          }
        }
      }

      if (!tpl.id || tpl.matchers.length === 0) {
        return { error: 'YAML template requires "id:" and at least one entry under "matchers:".' };
      }
      return { template: tpl };
    } catch (err) {
      return { error: `YAML parse error: ${err.message}` };
    }
  }

  /**
   * Passively evaluate all built-in + user-provided templates against observed session telemetry.
   * Zero HTTP requests are performed. Active templates are skipped here per BoundaryEnforcer.
   * @param {object} sessionSnapshot
   * @param {Array<object>} [rawCookies=[]]
   * @param {Array<object>} [customTemplates=[]]
   * @returns {object} { matches, findings, stats }
   */
  static evaluate(sessionSnapshot = {}, rawCookies = [], customTemplates = []) {
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const corpus = this.buildTelemetryCorpus(sessionSnapshot, rawCookies);
    const allTemplates = [
      ...BUILTIN_SECURITY_TEMPLATES,
      ...(Array.isArray(customTemplates) ? customTemplates : [])
    ];

    const matches = [];
    const findings = [];
    let skippedActiveCount = 0;

    for (const tpl of allTemplates) {
      if (!tpl || !tpl.id || !Array.isArray(tpl.matchers) || tpl.matchers.length === 0) continue;

      if (tpl.mode === 'active') {
        const boundary = BoundaryEnforcer.validateOperation({ type: 'ACTIVE_REQUEST', targetUrl });
        if (!boundary.allowed) {
          skippedActiveCount++;
          continue;
        }
      }

      const cond = String(tpl['matchers-condition'] || 'and').toLowerCase();
      const matcherResults = tpl.matchers.map(m => this._evalMatcher(m, corpus));
      const hit = cond === 'or'
        ? matcherResults.some(r => r.matched)
        : matcherResults.every(r => r.matched);

      if (!hit) continue;

      const evidenceSample = matcherResults.filter(r => r.matched).map(r => r.sample).filter(Boolean).slice(0, 2).join(' | ');
      const sev = SEVERITY_LEVELS[tpl.info?.severity] || SEVERITY_LEVELS.MEDIUM;
      const category = FINDING_CATEGORIES[tpl.info?.category] || tpl.info?.category || FINDING_CATEGORIES.ENDPOINT;

      matches.push({
        templateId: tpl.id,
        name: tpl.info?.name || tpl.id,
        severity: sev,
        category,
        cwe: tpl.info?.cwe || 'CWE-200',
        custom: !!tpl.custom,
        evidence: evidenceSample
      });

      findings.push(FindingModel.normalize({
        id: `TPL_${tpl.id.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
        title: tpl.info?.name || tpl.id,
        category,
        severity: sev,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: `template:${tpl.id}`,
        evidence: `Passive template "${tpl.id}" matched observed telemetry: ${evidenceSample}`,
        explanation: tpl.info?.description || `Matched declarative security rule "${tpl.id}".`,
        remediation: tpl.info?.remediation || 'Apply recommended defensive configuration.',
        limitations: 'Evaluates passively captured browser telemetry only; no active follow-up probe was sent.',
        cwe: tpl.info?.cwe || 'CWE-200',
        cvss: typeof tpl.info?.cvss === 'number' ? tpl.info.cvss : 4.3,
        templateId: tpl.id
      }));
    }

    return {
      matches,
      findings,
      stats: {
        templatesEvaluated: allTemplates.length - skippedActiveCount,
        builtinCount: BUILTIN_SECURITY_TEMPLATES.length,
        customCount: Array.isArray(customTemplates) ? customTemplates.length : 0,
        matchedCount: matches.length,
        skippedActiveCount
      }
    };
  }

  /**
   * Run a strictly localhost-gated HTTP GET check for an authorized lab template.
   * Requires enabled ActiveVerificationInterface with loopback host + authorization token.
   * @param {object} template - { id, path, matchers }
   * @param {string} baseOrigin - Must be http(s)://localhost... or 127.0.0.1...
   * @param {import('./active-verifier.js').ActiveVerificationInterface} activeVerifier
   * @param {Function} [fetchFn=globalThis.fetch]
   * @returns {Promise<object>}
   */
  static async runAuthorizedLocalCheck(template, baseOrigin, activeVerifier, fetchFn = null) {
    if (!template || !activeVerifier) {
      return { executed: false, matched: false, reason: 'Template and ActiveVerificationInterface are required.' };
    }
    let checkUrl = baseOrigin;
    try {
      const pathPart = template.path ? String(template.path) : '/';
      checkUrl = new URL(pathPart, baseOrigin).href;
    } catch {
      return { executed: false, matched: false, reason: 'Invalid baseOrigin or template path.' };
    }

    const permission = activeVerifier.canVerify(checkUrl);
    if (!permission.permitted) {
      return { executed: false, matched: false, reason: permission.reason };
    }

    const rateCheck = typeof activeVerifier.checkRateLimit === 'function'
      ? activeVerifier.checkRateLimit()
      : { allowed: true };
    if (!rateCheck.allowed) {
      return { executed: false, matched: false, reason: 'Rate limit exceeded for local verification.' };
    }

    const fn = fetchFn || (typeof fetch === 'function' ? fetch : null);
    if (!fn) {
      return { executed: false, matched: false, reason: 'No fetch implementation available.' };
    }

    try {
      const resp = await fn(checkUrl, { method: 'GET' });
      const bodyText = typeof resp.text === 'function' ? await resp.text() : String(resp.body || '');
      const status = typeof resp.status === 'number' ? resp.status : 0;
      const corpus = {
        body: bodyText.slice(0, 60000),
        header: '',
        headers: '',
        url: checkUrl,
        script: '',
        cookie: '',
        all: `${checkUrl}\n${bodyText.slice(0, 60000)}`,
        statuses: new Set([status])
      };
      const matchers = Array.isArray(template.matchers) ? template.matchers : [];
      const cond = String(template['matchers-condition'] || 'and').toLowerCase();
      const results = matchers.map(m => this._evalMatcher(m, corpus));
      const matched = matchers.length > 0 && (cond === 'or' ? results.some(r => r.matched) : results.every(r => r.matched));

      return {
        executed: true,
        matched,
        url: checkUrl,
        status,
        templateId: template.id || 'local-check',
        evidence: matched ? results.filter(r => r.matched).map(r => r.sample).join(' | ') : 'No matcher hit'
      };
    } catch (err) {
      return { executed: true, matched: false, url: checkUrl, error: err.message };
    }
  }
}
