// src/security/parameter-harvester.js
// Passively harvests and classifies candidate parameter sinks from observed requests,
// HTML form elements/inputs, and client-side JavaScript execution contexts.
// Surfaces attack surfaces for IDOR/BOLA, SSRF/Open Redirects, Auth Token leaks,
// Debug flags, and Dangerous DOM sinks.
// Zero invasive requests; 100% passive telemetry analysis.

export const PARAMETER_SINK_CATEGORIES = {
  IDOR_SINK: 'IDOR_SINK',
  SSRF_REDIRECT: 'SSRF_REDIRECT',
  AUTH_TOKEN: 'AUTH_TOKEN',
  DEBUG_FLAG: 'DEBUG_FLAG',
  DANGEROUS_DOM_SINK: 'DANGEROUS_DOM_SINK'
};

const CATEGORY_DEFINITIONS = {
  [PARAMETER_SINK_CATEGORIES.IDOR_SINK]: {
    name: 'IDOR / BOLA Candidate Sink',
    description: 'Object identifier parameter potentially vulnerable to Broken Object Level Authorization (IDOR)',
    cwe: 'CWE-639',
    cweName: 'Authorization Bypass Through User-Controlled Key',
    cvss: 7.5,
    patterns: [
      /^id$/i,
      /^user_?id$/i,
      /^account_?id$/i,
      /^org_?id$/i,
      /^organization_?id$/i,
      /^uuid$/i,
      /^profile_?id$/i,
      /^doc_?id$/i,
      /^document_?id$/i,
      /^order_?id$/i,
      /^customer_?id$/i,
      /^member_?id$/i,
      /^project_?id$/i,
      /^tenant_?id$/i,
      /^item_?id$/i
    ]
  },
  [PARAMETER_SINK_CATEGORIES.SSRF_REDIRECT]: {
    name: 'SSRF / Open Redirect Sink',
    description: 'URL/destination parameter controlling external HTTP request destinations or browser redirections',
    cwe: 'CWE-601',
    cweName: 'URL Redirection to Untrusted Site (Open Redirect)',
    cvss: 6.1,
    patterns: [
      /^redirect$/i,
      /^redirect_?uri$/i,
      /^redirect_?url$/i,
      /^callback$/i,
      /^callback_?url$/i,
      /^url$/i,
      /^uri$/i,
      /^dest$/i,
      /^destination$/i,
      /^next$/i,
      /^webhook$/i,
      /^webhook_?url$/i,
      /^target$/i,
      /^return_?to$/i,
      /^goto$/i,
      /^forward$/i,
      /^feed$/i
    ]
  },
  [PARAMETER_SINK_CATEGORIES.AUTH_TOKEN]: {
    name: 'Authentication Token / Secret Sink',
    description: 'Authentication credential or API secret transmitted via query strings or form parameters',
    cwe: 'CWE-598',
    cweName: 'Use of GET Request with Sensitive Query Strings',
    cvss: 7.5,
    patterns: [
      /^token$/i,
      /^access_?token$/i,
      /^api_?key$/i,
      /^apikey$/i,
      /^secret$/i,
      /^auth$/i,
      /^auth_?token$/i,
      /^bearer$/i,
      /^session_?id$/i,
      /^jwt$/i
    ]
  },
  [PARAMETER_SINK_CATEGORIES.DEBUG_FLAG]: {
    name: 'Debug / Developer Control Flag',
    description: 'Developer or internal debugging parameter that may toggle verbose outputs or administrative paths',
    cwe: 'CWE-215',
    cweName: 'Insertion of Sensitive Information Into Debugging Code',
    cvss: 5.3,
    patterns: [
      /^debug$/i,
      /^admin$/i,
      /^test$/i,
      /^dev$/i,
      /^dry_?run$/i,
      /^staging$/i,
      /^preview$/i,
      /^verbose$/i,
      /^mock$/i
    ]
  }
};

const DANGEROUS_DOM_SINKS = [
  { name: 'innerHTML', regex: /\.innerHTML\s*=/g, sink: 'Element.innerHTML assignment' },
  { name: 'outerHTML', regex: /\.outerHTML\s*=/g, sink: 'Element.outerHTML assignment' },
  { name: 'document.write', regex: /document\.write(?:ln)?\s*\(/g, sink: 'document.write() invocation' },
  { name: 'eval', regex: /\b(?:window\.)?eval\s*\(/g, sink: 'eval() arbitrary code execution' },
  { name: 'setTimeout_string', regex: /setTimeout\s*\(\s*["'`]/g, sink: 'setTimeout() with code string evaluation' },
  { name: 'Function_constructor', regex: /new\s+Function\s*\(/g, sink: 'Function constructor code compilation' }
];

export class ParameterHarvester {
  /**
   * Categorize parameter name against known high-value vulnerability sinks.
   * @param {string} paramName
   * @returns {string|null} Category identifier or null
   */
  static categorizeParameter(paramName) {
    if (!paramName || typeof paramName !== 'string') return null;
    const clean = paramName.trim();

    for (const [category, def] of Object.entries(CATEGORY_DEFINITIONS)) {
      for (const pattern of def.patterns) {
        if (pattern.test(clean)) {
          return category;
        }
      }
    }
    return null;
  }

  /**
   * Harvest and categorize parameter attack surface from session snapshot telemetry.
   * @param {object} sessionSnapshot
   * @returns {object} { parameters, categories, matrix, stats, findings }
   */
  static harvest(sessionSnapshot) {
    if (!sessionSnapshot) {
      return {
        parameters: [],
        categories: {
          [PARAMETER_SINK_CATEGORIES.IDOR_SINK]: [],
          [PARAMETER_SINK_CATEGORIES.SSRF_REDIRECT]: [],
          [PARAMETER_SINK_CATEGORIES.AUTH_TOKEN]: [],
          [PARAMETER_SINK_CATEGORIES.DEBUG_FLAG]: [],
          [PARAMETER_SINK_CATEGORIES.DANGEROUS_DOM_SINK]: []
        },
        matrix: {},
        stats: { total: 0, idorCount: 0, ssrfCount: 0, authCount: 0, debugCount: 0, domSinkCount: 0 },
        findings: []
      };
    }

    const requests = sessionSnapshot.requests || [];
    const runtime = sessionSnapshot.runtime || {};
    const mainUrl = sessionSnapshot.url || '';

    const harvested = new Map(); // dedupe key -> parameter record
    const domSinksHarvested = new Map(); // dedupe key -> DOM sink record
    const findings = [];

    const addParam = (name, value, endpoint, source, httpMethod = 'GET') => {
      if (!name || typeof name !== 'string') return;
      const cleanName = name.trim();
      if (!cleanName || cleanName.length > 80) return;

      const category = this.categorizeParameter(cleanName);
      if (!category) return;

      const dedupeKey = `${category}|${cleanName.toLowerCase()}|${endpoint}|${httpMethod}`;
      if (!harvested.has(dedupeKey)) {
        const def = CATEGORY_DEFINITIONS[category];
        harvested.set(dedupeKey, {
          name: cleanName,
          category,
          categoryName: def.name,
          value: value ? (value.length > 50 ? `${value.slice(0, 47)}...` : value) : '',
          endpoint,
          method: httpMethod,
          source,
          cwe: def.cwe,
          cweName: def.cweName,
          cvss: def.cvss,
          description: def.description
        });
      }
    };

    // 1. Harvest from Request URLs (Query strings)
    const allUrls = [];
    if (mainUrl) allUrls.push({ url: mainUrl, method: 'GET', source: 'Main Document URL' });
    for (const req of requests) {
      if (req.url) {
        allUrls.push({
          url: req.url,
          method: req.method || 'GET',
          source: `Network Request (${req.type || 'resource'})`,
          postData: req.postData,
          responseBody: req.responseBody
        });
      }
    }

    for (const item of allUrls) {
      let parsed;
      try {
        parsed = new URL(item.url);
      } catch {
        continue;
      }

      const endpoint = parsed.pathname || '/';

      // Query parameters
      for (const [key, val] of parsed.searchParams.entries()) {
        addParam(key, val, endpoint, `${item.source} (Query String)`, item.method);
      }

      // POST data parsing
      if (item.postData && typeof item.postData === 'string') {
        const postStr = item.postData.trim();
        if (postStr.startsWith('{') && postStr.endsWith('}')) {
          try {
            const json = JSON.parse(postStr);
            if (json && typeof json === 'object') {
              for (const [k, v] of Object.entries(json)) {
                addParam(k, typeof v === 'object' ? JSON.stringify(v) : String(v), endpoint, 'POST Body (JSON)', 'POST');
              }
            }
          } catch {}
        } else if (postStr.includes('=')) {
          // URL-encoded form data
          try {
            const searchParams = new URLSearchParams(postStr);
            for (const [k, v] of searchParams.entries()) {
              addParam(k, v, endpoint, 'POST Body (Form URL-Encoded)', 'POST');
            }
          } catch {}
        }
      }
    }

    // 2. Harvest from HTML Form inputs (if present in DOM metrics or strings)
    const domMetrics = runtime.domMetrics || {};
    const forms = domMetrics.forms || runtime.forms || [];
    if (Array.isArray(forms)) {
      for (const form of forms) {
        const formAction = form.action || form.url || '/';
        const formMethod = (form.method || 'GET').toUpperCase();
        const inputs = form.inputs || form.elements || [];
        for (const input of inputs) {
          const inputName = typeof input === 'string' ? input : (input.name || input.id);
          const val = typeof input === 'object' ? (input.value || '') : '';
          addParam(inputName, val, formAction, 'HTML Form Element', formMethod);
        }
      }
    }

    // 3. Harvest dangerous DOM sinks in client scripts or response bodies
    const scriptSources = [];
    if (Array.isArray(domMetrics.scripts)) {
      for (const s of domMetrics.scripts) {
        if (typeof s === 'string') scriptSources.push({ content: s, url: mainUrl });
        else if (s && s.content) scriptSources.push({ content: s.content, url: s.url || mainUrl });
      }
    }
    for (const req of requests) {
      if (req.responseBody && typeof req.responseBody === 'string' && (req.type === 'script' || (req.url && req.url.endsWith('.js')))) {
        scriptSources.push({ content: req.responseBody, url: req.url });
      }
    }

    for (const scriptItem of scriptSources) {
      const code = scriptItem.content;
      if (!code || typeof code !== 'string') continue;

      for (const sinkDef of DANGEROUS_DOM_SINKS) {
        sinkDef.regex.lastIndex = 0;
        if (sinkDef.regex.test(code)) {
          const dedupeKey = `${sinkDef.name}|${scriptItem.url}`;
          if (!domSinksHarvested.has(dedupeKey)) {
            domSinksHarvested.set(dedupeKey, {
              name: sinkDef.name,
              category: PARAMETER_SINK_CATEGORIES.DANGEROUS_DOM_SINK,
              categoryName: 'Dangerous DOM Sink',
              sinkDetail: sinkDef.sink,
              endpoint: scriptItem.url,
              source: 'Client-Side JavaScript Bundle',
              cwe: 'CWE-79',
              cweName: 'Improper Neutralization of Input During Web Page Generation (XSS)',
              cvss: 6.5,
              description: `Client script invokes hazardous DOM sink (${sinkDef.name}), which can facilitate Cross-Site Scripting (DOM XSS) if fed untrusted input.`
            });
          }
        }
      }
    }

    // Assemble arrays and attack surface matrix
    const parametersList = Array.from(harvested.values());
    const domSinksList = Array.from(domSinksHarvested.values());

    const categories = {
      [PARAMETER_SINK_CATEGORIES.IDOR_SINK]: parametersList.filter(p => p.category === PARAMETER_SINK_CATEGORIES.IDOR_SINK),
      [PARAMETER_SINK_CATEGORIES.SSRF_REDIRECT]: parametersList.filter(p => p.category === PARAMETER_SINK_CATEGORIES.SSRF_REDIRECT),
      [PARAMETER_SINK_CATEGORIES.AUTH_TOKEN]: parametersList.filter(p => p.category === PARAMETER_SINK_CATEGORIES.AUTH_TOKEN),
      [PARAMETER_SINK_CATEGORIES.DEBUG_FLAG]: parametersList.filter(p => p.category === PARAMETER_SINK_CATEGORIES.DEBUG_FLAG),
      [PARAMETER_SINK_CATEGORIES.DANGEROUS_DOM_SINK]: domSinksList
    };

    // Attack Surface Matrix: Endpoint -> Parameters mapping
    const matrix = {};
    for (const p of parametersList) {
      if (!matrix[p.endpoint]) matrix[p.endpoint] = [];
      matrix[p.endpoint].push(p);
    }

    // Emit 7-property contract security findings for actionable/high-risk parameter conditions
    // Finding 1: Auth tokens exposed in GET query parameters
    const queryTokens = categories[PARAMETER_SINK_CATEGORIES.AUTH_TOKEN].filter(p => p.source.includes('Query String'));
    if (queryTokens.length > 0) {
      const names = queryTokens.map(t => t.name).join(', ');
      findings.push({
        id: `PARAM_AUTH_TOKEN_QUERY_${Math.random().toString(36).substring(2, 7)}`,
        category: 'ATTACK_SURFACE',
        header: 'Authentication Hygiene',
        title: 'Authentication Secret Transmitted in URL Query Parameter',
        severity: 'HIGH',
        confidence: 'HIGH',
        evidence: `Sensitive token parameter(s) [${names}] observed in URL query string on ${queryTokens[0].endpoint}`,
        explanation: 'Sensitive authentication tokens and API keys passed via query parameters are logged in server access logs, browser history, referer headers, and proxy caches.',
        remediation: 'Pass credentials via HTTP Authorization request headers (e.g., Authorization: Bearer <token>) or encrypted POST request bodies rather than query strings.',
        limitations: 'Directly observed in client network request URLs.',
        affectedUrl: queryTokens[0].endpoint,
        resourceScope: 'SUBRESOURCE',
        partyScope: 'FIRST_PARTY',
        cwe: 'CWE-598',
        cvss: 7.5,
        scoreImpact: -5,
        scoreDeduction: 5,
        scoreExplanation: 'Deducted 5 points for transmitting sensitive authentication tokens in query strings.'
      });
    }

    // Finding 2: Active Debug/Dev parameter flags in client traffic
    if (categories[PARAMETER_SINK_CATEGORIES.DEBUG_FLAG].length > 0) {
      const debugList = categories[PARAMETER_SINK_CATEGORIES.DEBUG_FLAG];
      const names = debugList.map(d => d.name).join(', ');
      findings.push({
        id: `PARAM_DEBUG_FLAG_EXPOSED_${Math.random().toString(36).substring(2, 7)}`,
        category: 'ATTACK_SURFACE',
        header: 'Attack Surface',
        title: 'Active Debugging Parameter Flag Detected in Client Traffic',
        severity: 'LOW',
        confidence: 'HIGH',
        evidence: `Debug parameter(s) [${names}] observed in request to ${debugList[0].endpoint}`,
        explanation: 'Debug and administrative flags exposed in client-facing requests can alter application execution flow, expose internal diagnostics, or bypass standard controls.',
        remediation: 'Strip debug flags and developer mode toggles from production environments.',
        limitations: 'Passively observed in client request telemetry.',
        affectedUrl: debugList[0].endpoint,
        resourceScope: 'SUBRESOURCE',
        partyScope: 'FIRST_PARTY',
        cwe: 'CWE-215',
        cvss: 4.3,
        scoreImpact: 0,
        scoreDeduction: 0,
        scoreExplanation: 'Informational reconnaissance: Debug parameter flagged.'
      });
    }

    // Finding 3: Dangerous DOM Sinks present in client scripts
    if (domSinksList.length > 0) {
      const sinkNames = Array.from(new Set(domSinksList.map(s => s.name))).join(', ');
      findings.push({
        id: `PARAM_DOM_SINK_XSS_${Math.random().toString(36).substring(2, 7)}`,
        category: 'ATTACK_SURFACE',
        header: 'Client Script Hygiene',
        title: 'Client JavaScript Employs Hazardous DOM Sinks',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        evidence: `Observed hazardous DOM sink patterns (${sinkNames}) in client scripts`,
        explanation: 'Direct assignments to innerHTML, outerHTML, or eval() parse input as HTML markup or executable code. If combined with unvalidated user input, this creates Client-Side DOM XSS.',
        remediation: 'Use safe DOM manipulation alternatives such as element.textContent, element.setAttribute, and framework-managed data bindings.',
        limitations: 'Static pattern identification in loaded script content; does not simulate dynamic data flow or injection payloads.',
        affectedUrl: domSinksList[0].endpoint,
        resourceScope: 'SUBRESOURCE',
        partyScope: 'FIRST_PARTY',
        cwe: 'CWE-79',
        cvss: 6.1,
        scoreImpact: -2,
        scoreDeduction: 2,
        scoreExplanation: 'Deducted 2 points for client-side scripts utilizing dangerous DOM sinks.'
      });
    }

    return {
      parameters: parametersList,
      domSinks: domSinksList,
      categories,
      matrix,
      stats: {
        total: parametersList.length + domSinksList.length,
        idorCount: categories[PARAMETER_SINK_CATEGORIES.IDOR_SINK].length,
        ssrfCount: categories[PARAMETER_SINK_CATEGORIES.SSRF_REDIRECT].length,
        authCount: categories[PARAMETER_SINK_CATEGORIES.AUTH_TOKEN].length,
        debugCount: categories[PARAMETER_SINK_CATEGORIES.DEBUG_FLAG].length,
        domSinkCount: domSinksList.length
      },
      findings
    };
  }
}
