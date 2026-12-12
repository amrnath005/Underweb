// src/security/template-upload-auditor.js
// Client-Side Template Injection (CSTI), Unsafe Raw HTML Bindings & File-Upload Hygiene Auditor.
// Covers CWE-1336 / CWE-79 (raw framework template sinks) and CWE-434 (unrestricted upload controls).

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';

const UNSAFE_TEMPLATE_PATTERNS = [
  { framework: 'AngularJS', sink: '$sce.trustAsHtml', regex: /\$sce\.trustAsHtml\s*\(/i },
  { framework: 'Angular', sink: 'bypassSecurityTrustHtml', regex: /bypassSecurityTrust(?:Html|Script|ResourceUrl)\s*\(/i },
  { framework: 'Vue', sink: 'v-html', regex: /\bv-html\s*=/i },
  { framework: 'Svelte', sink: '{@html ...}', regex: /\{@html\s+[^}]+\}/i },
  { framework: 'Handlebars / Mustache', sink: 'Triple-Mustache {{{...}}}', regex: /\{\{\{[^}]+\}\}\}/ }
];

export class TemplateUploadAuditor {
  /**
   * Passively audit template HTML injection bindings, CSTI markers, and file-upload input controls.
   * @param {object} sessionSnapshot
   * @returns {object} { templateSinks, cstiSurfaces, uploadRisks, findings, stats }
   */
  static audit(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const domMetrics = runtime.domMetrics || {};

    const templateSinks = [];
    const cstiSurfaces = [];
    const uploadRisks = [];

    // 1. Inspect DOM-captured template bindings (e.g., elements with v-html / ng-bind-html)
    const domTemplateMarkers = Array.isArray(domMetrics.templateSinks) ? domMetrics.templateSinks : [];
    for (const marker of domTemplateMarkers) {
      if (marker) templateSinks.push(marker);
    }

    // 2. Inspect framework markers for legacy AngularJS CSTI exposure
    const markers = Array.isArray(domMetrics.frameworkMarkers) ? domMetrics.frameworkMarkers : [];
    const hasAngularJs = markers.some(m => m && /AngularJS/i.test(m.framework || ''));
    if (hasAngularJs) {
      cstiSurfaces.push({
        framework: 'AngularJS (1.x)',
        indicator: '[ng-app] runtime expression evaluation'
      });
    }

    // 3. Inspect inline/fetched scripts for unsafe template trust bypasses
    const scriptSources = [
      ...(Array.isArray(runtime.inlineScripts) ? runtime.inlineScripts.map((c, i) => ({ source: `inline-${i + 1}`, code: c })) : []),
      ...(Array.isArray(runtime.fetchedScripts) ? runtime.fetchedScripts : [])
    ];

    const seenSinks = new Set();
    for (const sc of scriptSources) {
      if (!sc || typeof sc.code !== 'string') continue;
      for (const pat of UNSAFE_TEMPLATE_PATTERNS) {
        const m = sc.code.match(pat.regex);
        if (m && !seenSinks.has(`${sc.source}:${pat.sink}`)) {
          const ctxSlice = sc.code.slice(Math.max(0, m.index - 40), Math.min(sc.code.length, m.index + 160));
          const hasSanitizer = /DOMPurify\.sanitize|sanitizeHtml/i.test(ctxSlice);
          if (!hasSanitizer) {
            seenSinks.add(`${sc.source}:${pat.sink}`);
            templateSinks.push({
              framework: pat.framework,
              sink: pat.sink,
              source: sc.source || 'bundle.js'
            });
          }
        }
      }
    }

    // 4. Inspect <input type="file"> upload controls for missing accept / cross-origin targets (CWE-434)
    const fileInputs = Array.isArray(domMetrics.fileInputs) ? domMetrics.fileInputs : [];
    for (const inp of fileInputs) {
      if (!inp) continue;
      const missingAccept = !inp.accept || !String(inp.accept).trim();
      const riskyAccept = /\*\/\*|\.(?:html?|svg|js|exe|sh|php)\b/i.test(String(inp.accept || ''));
      if (missingAccept || riskyAccept || inp.isCrossOrigin) {
        uploadRisks.push({
          name: inp.name || 'file',
          accept: inp.accept || 'Unrestricted (*)',
          formAction: inp.formAction || targetUrl,
          isCrossOrigin: !!inp.isCrossOrigin
        });
      }
    }

    if (templateSinks.length > 0) {
      const sample = templateSinks[0];
      findings.push(FindingModel.normalize({
        id: 'TEMPLATE_UNSAFE_HTML_BINDING',
        title: `Unsafe Template HTML Binding / Trust Bypass Detected (${sample.framework}: ${sample.sink})`,
        category: FINDING_CATEGORIES.XSS,
        severity: SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.POTENTIAL,
        affectedUrl: targetUrl,
        parameter: sample.sink,
        evidence: `Observed ${templateSinks.length} unsanitized template binding(s), e.g., ${sample.framework} "${sample.sink}" in ${sample.source}.`,
        explanation: 'Template directives like v-html, {@html}, triple-mustache bindings, or Angular trust bypass helpers disable default auto-escaping and introduce XSS if dynamic or user-controlled data enters them (CWE-79 / CWE-1336).',
        remediation: 'Avoid raw HTML template bindings; sanitize any unavoidable HTML strings with DOMPurify before binding and eliminate bypassSecurityTrustHtml / $sce.trustAsHtml calls.',
        limitations: 'Static/DOM binding detection; does not verify upstream server sanitization.',
        cwe: 'CWE-79',
        cvss: 6.1
      }));
    }

    if (cstiSurfaces.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'ANGULARJS_CSTI_SURFACE',
        title: 'Legacy AngularJS Template Surface Detected (Client-Side Template Injection Risk)',
        category: FINDING_CATEGORIES.XSS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: 'ng-app',
        evidence: 'DOM carries AngularJS [ng-app] marker whose sandbox was deprecated and removed in AngularJS 1.6+.',
        explanation: 'When server templates reflect unencoded user input inside an AngularJS ng-app DOM subtree, double-curly {{...}} expressions evaluate as JavaScript without requiring <script> tags (CWE-1336).',
        remediation: 'Never reflect server-rendered user input inside AngularJS template roots; migrate away from EOL AngularJS 1.x to modern auto-escaped frameworks.',
        limitations: 'Framework surface indicator; exploitation depends on server-side HTML reflection inside ng-app containers.',
        cwe: 'CWE-1336',
        cvss: 5.4
      }));
    }

    if (uploadRisks.length > 0) {
      const sample = uploadRisks[0];
      findings.push(FindingModel.normalize({
        id: 'FILE_UPLOAD_UNRESTRICTED_INPUT',
        title: `File Upload Control Lacks Strict Extension/MIME Restrictions (${uploadRisks.length})`,
        category: FINDING_CATEGORIES.PARAMETER,
        severity: (sample.isCrossOrigin || /\.svg|\.html/i.test(sample.accept)) ? SEVERITY_LEVELS.MEDIUM : SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: sample.formAction || targetUrl,
        parameter: sample.name,
        evidence: `<input type="file" name="${sample.name}"> declares accept="${sample.accept}" targeting "${sample.formAction}".`,
        explanation: 'Unrestricted file upload forms (or forms permitting SVG/HTML uploads) create stored XSS and unrestricted file-upload exposure unless the backend strictly verifies magic bytes, strips active SVG scripts, and serves uploads from a separate sandbox domain (CWE-434).',
        remediation: 'Restrict client accept attributes to safe formats, enforce server-side MIME/magic-byte allowlists, serve user uploads from an isolated domain with Content-Disposition: attachment, and block raw SVG/HTML execution.',
        limitations: 'Client-side DOM control audit; server-side upload validation cannot be observed passively.',
        cwe: 'CWE-434',
        cvss: 4.3
      }));
    }

    return {
      templateSinks,
      cstiSurfaces,
      uploadRisks,
      findings,
      stats: {
        templateSinksCount: templateSinks.length,
        cstiSurfacesCount: cstiSurfaces.length,
        uploadRisksCount: uploadRisks.length
      }
    };
  }
}
