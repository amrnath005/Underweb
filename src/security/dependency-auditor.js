// src/security/dependency-auditor.js
// Rule-based security analysis engine evaluating client-side dependencies for known vulnerabilities and advisories.
// Operates strictly on reliably observed versions (from globals, script URLs, meta tags).
// Does NOT speculate, infer, or flag dependencies without reliable version evidence.

/**
 * Curated advisory database for prominent client-side libraries.
 * Each entry specifies: affected range evaluator, CVE identifiers, severity, summary, and fixedIn version.
 */
export const DEPENDENCY_ADVISORIES = [
  {
    name: 'jQuery',
    id: 'jquery',
    aliases: ['jquery', 'jquery.js'],
    advisories: [
      {
        cve: 'CVE-2020-11022',
        summary: 'Regex in jQuery.htmlPrefilter allows XSS during HTML execution',
        severity: 'HIGH',
        minVersion: '1.2.0',
        maxVersion: '3.4.1',
        fixedIn: '3.5.0'
      },
      {
        cve: 'CVE-2019-11358',
        summary: 'Prototype pollution in jQuery.extend(true, {}, ...)',
        severity: 'MEDIUM',
        minVersion: '1.0.0',
        maxVersion: '3.3.1',
        fixedIn: '3.4.0'
      },
      {
        cve: 'CVE-2015-9251',
        summary: 'Cross-site scripting (XSS) in jQuery.ajax with crossDomain=true and dataType=script',
        severity: 'MEDIUM',
        minVersion: '1.0.0',
        maxVersion: '2.2.4',
        fixedIn: '3.0.0'
      }
    ]
  },
  {
    name: 'Lodash',
    id: 'lodash',
    aliases: ['lodash', 'lodash.js'],
    advisories: [
      {
        cve: 'CVE-2021-23337',
        summary: 'Command injection / Prototype pollution via template function',
        severity: 'HIGH',
        minVersion: '0.1.0',
        maxVersion: '4.17.20',
        fixedIn: '4.17.21'
      },
      {
        cve: 'CVE-2019-10744',
        summary: 'Prototype pollution in defaultsDeep function',
        severity: 'HIGH',
        minVersion: '0.1.0',
        maxVersion: '4.17.11',
        fixedIn: '4.17.12'
      }
    ]
  },
  {
    name: 'Bootstrap',
    id: 'bootstrap',
    aliases: ['bootstrap', 'bootstrap.js', 'bootstrap.min.js'],
    advisories: [
      {
        cve: 'CVE-2019-8331',
        summary: 'XSS in tooltip and popover plugins via data-template attribute',
        severity: 'MEDIUM',
        minVersion: '3.0.0',
        maxVersion: '3.4.0',
        fixedIn: '3.4.1'
      },
      {
        cve: 'CVE-2018-14041',
        summary: 'XSS via collapse data-parent attribute',
        severity: 'MEDIUM',
        minVersion: '4.0.0',
        maxVersion: '4.1.1',
        fixedIn: '4.1.2'
      }
    ]
  },
  {
    name: 'AngularJS',
    id: 'angularjs',
    aliases: ['angularjs', 'angular', 'angular.js'],
    advisories: [
      {
        cve: 'CVE-2020-35769',
        summary: 'Prototype pollution in angular.copy() leading to potential bypasses',
        severity: 'HIGH',
        minVersion: '1.0.0',
        maxVersion: '1.7.9',
        fixedIn: '1.8.0'
      },
      {
        cve: 'CVE-2019-14863',
        summary: 'XSS in jqlite / DOM manipulation helpers',
        severity: 'MEDIUM',
        minVersion: '1.0.0',
        maxVersion: '1.7.8',
        fixedIn: '1.7.9'
      }
    ]
  },
  {
    name: 'Moment.js',
    id: 'momentjs',
    aliases: ['moment', 'moment.js'],
    advisories: [
      {
        cve: 'CVE-2022-31129',
        summary: 'Regular Expression Denial of Service (ReDoS) when parsing invalid rfc2822 date strings',
        severity: 'HIGH',
        minVersion: '2.0.0',
        maxVersion: '2.29.3',
        fixedIn: '2.29.4'
      }
    ]
  },
  {
    name: 'DOMPurify',
    id: 'dompurify',
    aliases: ['dompurify', 'purify'],
    advisories: [
      {
        cve: 'CVE-2026-144292',
        summary: 'Template expression reconstruction bypass under SAFE_FOR_TEMPLATES leading to XSS',
        severity: 'HIGH',
        minVersion: '1.0.0',
        maxVersion: '3.4.99',
        fixedIn: '3.5.0'
      },
      {
        cve: 'CVE-2026-0540',
        summary: 'Mutation-XSS via rawtext/wrapper element re-parsing bypass',
        severity: 'HIGH',
        minVersion: '3.1.3',
        maxVersion: '3.3.1',
        fixedIn: '3.3.2'
      }
    ]
  },
  {
    name: 'Axios',
    id: 'axios',
    aliases: ['axios', 'axios.min.js'],
    advisories: [
      {
        cve: 'CVE-2025-27152',
        summary: 'SSRF and credential leakage when passing absolute URLs despite configured baseURL',
        severity: 'HIGH',
        minVersion: '0.1.0',
        maxVersion: '1.8.1',
        fixedIn: '1.8.2'
      },
      {
        cve: 'CVE-2025-62718',
        summary: 'NO_PROXY normalization bypass leading to proxy/loopback SSRF',
        severity: 'MEDIUM',
        minVersion: '1.0.0',
        maxVersion: '1.15.0',
        fixedIn: '1.15.1'
      }
    ]
  },
  {
    name: 'Handlebars',
    id: 'handlebars',
    aliases: ['handlebars', 'handlebars.min.js'],
    advisories: [
      {
        cve: 'CVE-2026-33916',
        summary: 'Prototype pollution leading to XSS through resolvePartial() property lookup',
        severity: 'HIGH',
        minVersion: '4.0.0',
        maxVersion: '4.7.8',
        fixedIn: '4.7.9'
      },
      {
        cve: 'CVE-2021-23383',
        summary: 'Prototype pollution when compiling templates with untrusted compilation options',
        severity: 'CRITICAL',
        minVersion: '0.1.0',
        maxVersion: '4.7.6',
        fixedIn: '4.7.7'
      }
    ]
  },
  {
    name: 'Marked',
    id: 'marked',
    aliases: ['marked', 'marked.min.js'],
    advisories: [
      {
        cve: 'CVE-2022-21680',
        summary: 'Inefficient regular expression complexity (ReDoS) in Markdown block/inline parsing',
        severity: 'HIGH',
        minVersion: '0.1.0',
        maxVersion: '4.0.9',
        fixedIn: '4.0.10'
      },
      {
        cve: 'CVE-2017-1000427',
        summary: 'XSS via data: URIs parsed in Markdown links and images',
        severity: 'MEDIUM',
        minVersion: '0.1.0',
        maxVersion: '0.3.6',
        fixedIn: '0.3.7'
      }
    ]
  },
  {
    name: 'Next.js',
    id: 'nextjs',
    aliases: ['next.js', 'nextjs'],
    advisories: [
      {
        cve: 'CVE-2025-29927',
        summary: 'Middleware authorization bypass via x-middleware-subrequest header',
        severity: 'CRITICAL',
        minVersion: '14.0.0',
        maxVersion: '14.2.24',
        fixedIn: '14.2.25'
      },
      {
        cve: 'CVE-2025-29927',
        summary: 'Middleware authorization bypass via x-middleware-subrequest header (15.x branch)',
        severity: 'CRITICAL',
        minVersion: '15.0.0',
        maxVersion: '15.2.2',
        fixedIn: '15.2.3'
      }
    ]
  },
  {
    name: 'Chart.js',
    id: 'chartjs',
    aliases: ['chart.js', 'chartjs', 'chart.min.js'],
    advisories: [
      {
        cve: 'CVE-2020-7746',
        summary: 'Prototype pollution via options parameter during deep object merging',
        severity: 'HIGH',
        minVersion: '0.1.0',
        maxVersion: '2.9.3',
        fixedIn: '2.9.4'
      }
    ]
  },
  {
    name: 'Quill',
    id: 'quill',
    aliases: ['quill', 'quill.js', 'quill.min.js'],
    advisories: [
      {
        cve: 'CVE-2025-15056',
        summary: 'Stored/DOM XSS via HTML export feature mishandling crafted attributes',
        severity: 'HIGH',
        minVersion: '0.1.0',
        maxVersion: '2.0.3',
        fixedIn: '2.0.4'
      }
    ]
  },
  {
    name: 'Swiper',
    id: 'swiper',
    aliases: ['swiper', 'swiper.js', 'swiper-bundle'],
    advisories: [
      {
        cve: 'CVE-2026-27212',
        summary: 'Prototype pollution via extendDefaults helper on untrusted slider configs',
        severity: 'HIGH',
        minVersion: '6.5.1',
        maxVersion: '12.1.1',
        fixedIn: '12.1.2'
      }
    ]
  }
];

export class DependencyAuditor {
  /**
   * Extract library versions from license headers, bundle banners, and external script CDN URLs.
   * Allows detecting CVEs inside minified/chunked Webpack/Vite bundles that strip URL versions.
   * @param {Array<object>} fetchedScripts - Array of { source, code }
   * @param {Array<string>} [scriptUrls=[]] - Optional script URLs loaded on the page
   * @returns {Array<object>} Synthetic tech descriptors { id, name, version, source }
   */
  static extractVersionsFromScripts(fetchedScripts = [], scriptUrls = []) {
    const scripts = Array.isArray(fetchedScripts) ? fetchedScripts : [];
    const urls = Array.isArray(scriptUrls) ? scriptUrls : [];
    const extracted = [];
    const seen = new Set();
    const recordVersion = (id, name, version, source) => {
      if (!version) return;
      const key = `${id}:${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        extracted.push({ id, name, version, source: source || 'Production JS Bundle' });
      }
    };

    const bannerRules = [
      { id: 'jquery', name: 'jQuery', regex: /jQuery\s+(?:JavaScript\s+Library\s+)?v?(\d+\.\d+\.\d+)/i },
      { id: 'lodash', name: 'Lodash', regex: /@license[\s\S]{0,60}?Lodash\s+(?:<https[^>]+>\s+)?v?(\d+\.\d+\.\d+)|\bLodash\s+v?(\d+\.\d+\.\d+)/i },
      { id: 'bootstrap', name: 'Bootstrap', regex: /Bootstrap\s+v?(\d+\.\d+\.\d+)/i },
      { id: 'angularjs', name: 'AngularJS', regex: /AngularJS\s+v?(\d+\.\d+\.\d+)/i },
      { id: 'momentjs', name: 'Moment.js', regex: /moment\.js[\s\S]{0,40}?version\s*:\s*["']?(\d+\.\d+\.\d+)|\/\/!\s*moment\.js[\s\S]{0,20}?(\d+\.\d+\.\d+)/i },
      { id: 'dompurify', name: 'DOMPurify', regex: /DOMPurify\s+v?(\d+\.\d+\.\d+)/i },
      { id: 'axios', name: 'Axios', regex: /axios\s+v?(\d+\.\d+\.\d+)/i },
      { id: 'handlebars', name: 'Handlebars', regex: /handlebars\s+v?(\d+\.\d+\.\d+)/i },
      { id: 'marked', name: 'Marked', regex: /marked\s+v?(\d+\.\d+\.\d+)/i },
      { id: 'nextjs', name: 'Next.js', regex: /\bNext\.js\s+v?(\d+\.\d+\.\d+)/i },
      { id: 'chartjs', name: 'Chart.js', regex: /\bChart\.js\s+v?(\d+\.\d+\.\d+)/i },
      { id: 'quill', name: 'Quill', regex: /\bQuill(?:\s+Editor)?\s+v?(\d+\.\d+\.\d+)/i },
      { id: 'swiper', name: 'Swiper', regex: /\bSwiper\s+v?(\d+\.\d+\.\d+)/i }
    ];

    const urlRules = [
      { id: 'jquery', name: 'jQuery', regex: /jquery[/@-]v?(\d+\.\d+\.\d+)/i },
      { id: 'lodash', name: 'Lodash', regex: /lodash(?:\.js)?[/@-]v?(\d+\.\d+\.\d+)/i },
      { id: 'bootstrap', name: 'Bootstrap', regex: /bootstrap[/@-]v?(\d+\.\d+\.\d+)/i },
      { id: 'dompurify', name: 'DOMPurify', regex: /dompurify[/@-]v?(\d+\.\d+\.\d+)/i },
      { id: 'axios', name: 'Axios', regex: /axios[/@-]v?(\d+\.\d+\.\d+)/i },
      { id: 'handlebars', name: 'Handlebars', regex: /handlebars[/@-]v?(\d+\.\d+\.\d+)/i },
      { id: 'marked', name: 'Marked', regex: /marked[/@-]v?(\d+\.\d+\.\d+)/i },
      { id: 'chartjs', name: 'Chart.js', regex: /(?:chart\.?js|chartjs)[/@-]v?(\d+\.\d+\.\d+)/i },
      { id: 'quill', name: 'Quill', regex: /\bquill[/@-]v?(\d+\.\d+\.\d+)/i },
      { id: 'swiper', name: 'Swiper', regex: /\bswiper[/@-]v?(\d+\.\d+\.\d+)/i }
    ];

    const collectedUrls = new Set(urls.filter(Boolean));

    for (const item of scripts) {
      if (!item) continue;
      if (item.source && String(item.source).startsWith('http')) collectedUrls.add(item.source);
      if (item.url && String(item.url).startsWith('http')) collectedUrls.add(item.url);
      if (typeof item.code !== 'string') continue;

      // Check header and footer banners plus small library slices
      const sample = item.code.slice(0, 6000) + '\n' + item.code.slice(-2000);
      for (const rule of bannerRules) {
        const m = sample.match(rule.regex);
        const ver = m ? (m[1] || m[2] || m[3]) : null;
        if (ver) {
          recordVersion(rule.id, rule.name, ver, item.source || 'Production JS Bundle');
        }
      }
    }

    for (const rawUrl of collectedUrls) {
      for (const rule of urlRules) {
        const m = String(rawUrl).match(rule.regex);
        if (m && m[1]) {
          recordVersion(rule.id, rule.name, m[1], rawUrl);
        }
      }
    }

    return extracted;
  }

  /**
   * Compare two semver strings (supports major.minor.patch[-prerelease]).
   * Returns -1 if v1 < v2, 1 if v1 > v2, 0 if v1 === v2.
   * @param {string} v1
   * @param {string} v2
   * @returns {number}
   */
  static compareSemver(v1, v2) {
    if (!v1 || !v2) return 0;
    const clean1 = String(v1).replace(/^[^\d]*/, '').split('-')[0];
    const clean2 = String(v2).replace(/^[^\d]*/, '').split('-')[0];

    const parts1 = clean1.split('.').map(n => parseInt(n, 10) || 0);
    const parts2 = clean2.split('.').map(n => parseInt(n, 10) || 0);

    const maxLen = Math.max(parts1.length, parts2.length);
    for (let i = 0; i < maxLen; i++) {
      const p1 = parts1[i] || 0;
      const p2 = parts2[i] || 0;
      if (p1 > p2) return 1;
      if (p1 < p2) return -1;
    }
    return 0;
  }

  /**
   * Check if a version falls within [minVersion, maxVersion] inclusive.
   * @param {string} version
   * @param {string} minVersion
   * @param {string} maxVersion
   * @returns {boolean}
   */
  static isVersionInRange(version, minVersion, maxVersion) {
    if (!version) return false;
    const gteMin = this.compareSemver(version, minVersion) >= 0;
    const lteMax = this.compareSemver(version, maxVersion) <= 0;
    return gteMin && lteMax;
  }

  /**
   * Audit detected technologies with observed versions against known security advisories.
   * @param {Array<object>} detectedTechnologies - Array of EvidenceRecord objects or tech findings
   * @returns {Array<object>} Security findings adhering to the 7-property contract
   */
  static audit(detectedTechnologies = []) {
    const findings = [];
    if (!Array.isArray(detectedTechnologies)) return findings;

    for (const tech of detectedTechnologies) {
      if (!tech || !tech.name) continue;

      // Only evaluate if a reliable version was observed
      const version = tech.version || null;
      if (!version || typeof version !== 'string') continue;

      const techId = (tech.id || '').toLowerCase();
      const techName = tech.name.toLowerCase();

      // Find matching advisory definition
      const def = DEPENDENCY_ADVISORIES.find(d =>
        d.id === techId ||
        d.name.toLowerCase() === techName ||
        d.aliases.some(a => techName.includes(a) || techId.includes(a))
      );

      if (!def) continue;

      // Check each advisory
      for (const adv of def.advisories) {
        if (this.isVersionInRange(version, adv.minVersion, adv.maxVersion)) {
          findings.push({
            id: `OUTDATED_DEPENDENCY_${def.name.toUpperCase()}_${adv.cve.replace(/[^A-Z0-9]/gi, '_')}`,
            category: 'DEPENDENCIES',
            title: `Outdated Client-Side Dependency (${def.name} v${version})`,
            severity: adv.severity,
            confidence: 'HIGH',
            evidence: `Observed ${def.name} version ${version} (Affected: ${adv.minVersion} - ${adv.maxVersion})`,
            observed: `${def.name} v${version}`,
            expected: `>= ${adv.fixedIn}`,
            explanation: `The publicly loaded ${def.name} v${version} matches advisory ${adv.cve}: ${adv.summary}.`,
            description: `The publicly loaded ${def.name} v${version} matches advisory ${adv.cve}: ${adv.summary}.`,
            remediation: `Upgrade ${def.name} to version ${adv.fixedIn} or higher in production bundles.`,
            limitations: `Passive inspection confirms presence of ${def.name} v${version} in client runtime; it cannot prove whether the specific vulnerable API (${adv.summary.slice(0, 30)}...) is invoked by application code.`,
            findingType: 'POTENTIAL',
            isControlMissing: false,
            isConfirmedExploit: false,
            scoreImpact: adv.severity === 'HIGH' ? -6 : -3,
            scoreDeduction: adv.severity === 'HIGH' ? 6 : 3,
            scoreExplanation: `Deducted ${adv.severity === 'HIGH' ? 6 : 3} points for publicly exposed client dependency with known advisory (${adv.cve}).`,
            cve: adv.cve,
            fixedIn: adv.fixedIn,
            affectedUrl: tech.source || tech.website || 'Client Asset Bundle',
            resourceScope: 'SUBRESOURCE',
            partyScope: 'FIRST_PARTY',
            resourceType: 'script'
          });
        }
      }
    }

    return findings;
  }
}
