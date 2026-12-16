// src/security/scope-manager.js
// Bug Bounty Program Scope Parser & URL Boundary Classifier.
// Supports HackerOne / Bugcrowd wildcard domain & exclusion directives (e.g., "*.target.com", "-outofscope.target.com", "!/logout")
// so recon exports, triage queues, CLI URLs, and HAR archives include only explicitly in-scope assets.

export class ScopeManager {
  /**
   * Parse newline or comma-separated scope rules into normalized includes and excludes.
   * @param {string|Array<string>} rawRules
   * @returns {{ includes: Array<object>, excludes: Array<object> }}
   */
  static parseRules(rawRules = '') {
    const tokens = Array.isArray(rawRules)
      ? rawRules.map(String)
      : String(rawRules || '').split(/[\n,;]+/);

    const includes = [];
    const excludes = [];

    for (const rawTok of tokens) {
      const tok = rawTok.trim();
      if (!tok || tok.startsWith('#')) continue;

      const isExclude = tok.startsWith('-') || tok.startsWith('!');
      const pattern = (isExclude ? tok.slice(1) : tok).trim();
      if (!pattern) continue;

      const parsed = this._compilePattern(pattern);
      if (parsed) {
        if (isExclude) excludes.push(parsed);
        else includes.push(parsed);
      }
    }

    return { includes, excludes };
  }

  static _compilePattern(rawPattern) {
    let pat = rawPattern.trim();
    // Strip scheme if supplied
    pat = pat.replace(/^https?:\/\//i, '');

    if (pat.startsWith('/')) {
      // Path exclusion/inclusion e.g. /logout or /api/*
      const escaped = pat.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
      return { kind: 'PATH', raw: rawPattern, regex: new RegExp(`^${escaped}`, 'i') };
    }

    // Host or wildcard host pattern e.g. *.example.com or api.example.com/v1/*
    const slashIdx = pat.indexOf('/');
    const hostPart = slashIdx >= 0 ? pat.slice(0, slashIdx) : pat;
    const pathPart = slashIdx >= 0 ? pat.slice(slashIdx) : '';

    const escapedHost = hostPart
      .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
      .replace(/^\*\\\./, '(?:[a-z0-9-]+\\.)*')
      .replace(/\*/g, '[a-z0-9-]*');

    const hostRegex = new RegExp(`^${escapedHost}$`, 'i');
    const pathRegex = pathPart
      ? new RegExp(`^${pathPart.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}`, 'i')
      : null;

    return { kind: 'HOST', raw: rawPattern, hostRegex, pathRegex };
  }

  static _matchesRule(urlObj, rule) {
    if (!urlObj || !rule) return false;
    if (rule.kind === 'PATH') {
      return rule.regex.test(urlObj.pathname + urlObj.search);
    }
    if (!rule.hostRegex.test(urlObj.hostname)) return false;
    if (rule.pathRegex && !rule.pathRegex.test(urlObj.pathname + urlObj.search)) return false;
    return true;
  }

  /**
   * Evaluate whether a single URL is IN_SCOPE under parsed scope rules (or fallback apex origin).
   * @param {string} targetUrl
   * @param {{ includes: Array<object>, excludes: Array<object> }|string} rulesOrRaw
   * @param {string} [defaultApex='']
   * @returns {{ inScope: boolean, reason: string }}
   */
  static evaluateUrl(targetUrl, rulesOrRaw = '', defaultApex = '') {
    if (!targetUrl || typeof targetUrl !== 'string') {
      return { inScope: false, reason: 'Empty URL' };
    }

    let u;
    try {
      u = new URL(targetUrl);
    } catch {
      return { inScope: false, reason: 'Invalid URL' };
    }

    const rules = (typeof rulesOrRaw === 'string' || Array.isArray(rulesOrRaw))
      ? this.parseRules(rulesOrRaw)
      : (rulesOrRaw || { includes: [], excludes: [] });

    // 1. Explicit exclusion rules always win
    for (const ex of (rules.excludes || [])) {
      if (this._matchesRule(u, ex)) {
        return { inScope: false, reason: `Excluded by rule "${ex.raw}"` };
      }
    }

    // 2. If explicit include rules exist, URL must match at least one
    if (rules.includes && rules.includes.length > 0) {
      for (const inc of rules.includes) {
        if (this._matchesRule(u, inc)) {
          return { inScope: true, reason: `Matched scope rule "${inc.raw}"` };
        }
      }
      return { inScope: false, reason: 'Outside configured program scope' };
    }

    // 3. Default passive scope: same primary apex domain
    if (defaultApex) {
      const host = u.hostname.toLowerCase();
      const apex = defaultApex.toLowerCase();
      if (host === apex || host.endsWith(`.${apex}`)) {
        return { inScope: true, reason: `Matches primary apex "${apex}"` };
      }
      return { inScope: false, reason: `Third-party host outside apex "${apex}"` };
    }

    return { inScope: true, reason: 'Default same-session scope' };
  }

  /**
   * Summarize scope filtering results across a session snapshot.
   */
  static evaluateSession(sessionSnapshot = {}, rawScopeRules = '') {
    const rules = this.parseRules(rawScopeRules);
    const defaultApex = sessionSnapshot.primaryApex || sessionSnapshot.primaryDomain || '';
    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const inScopeUrls = new Set();
    const excludedUrls = new Set();

    const inspectUrl = (url) => {
      if (!url || !url.startsWith('http')) return;
      const verdict = this.evaluateUrl(url, rules, defaultApex);
      if (verdict.inScope) inScopeUrls.add(url);
      else excludedUrls.add(url);
    };

    if (sessionSnapshot.url) inspectUrl(sessionSnapshot.url);
    requests.forEach(r => inspectUrl(r && r.url));
    (sessionSnapshot.runtime?.apis || []).forEach(a => inspectUrl(a && a.url));

    return {
      hasExplicitRules: rules.includes.length > 0 || rules.excludes.length > 0,
      defaultApex,
      inScopeCount: inScopeUrls.size,
      outOfScopeCount: excludedUrls.size,
      inScopeUrls: Array.from(inScopeUrls).slice(0, 300),
      outOfScopeUrls: Array.from(excludedUrls).slice(0, 100)
    };
  }
}
