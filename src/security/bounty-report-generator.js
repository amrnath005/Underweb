// src/security/bounty-report-generator.js
// Submission-ready bug bounty report generator for HackerOne, Bugcrowd, and Intigriti.
// Includes a full CVSS v3.1 calculator, CWE correlation engine, reproducible curl commands,
// and step-by-step reproduction instructions.

export const CVSS_METRICS_V31 = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.20 },
  AC: { L: 0.77, H: 0.44 },
  PR: {
    U: { N: 0.85, L: 0.62, H: 0.27 },
    C: { N: 0.85, L: 0.68, H: 0.50 }
  },
  UI: { N: 0.85, R: 0.62 },
  C: { N: 0.00, L: 0.22, H: 0.56 },
  I: { N: 0.00, L: 0.22, H: 0.56 },
  A: { N: 0.00, L: 0.22, H: 0.56 }
};

export const CWE_CATALOG = {
  'CWE-798': {
    id: 'CWE-798',
    name: 'Use of Hard-coded Credentials',
    url: 'https://cwe.mitre.org/data/definitions/798.html',
    description: 'The software contains hard-coded authentication credentials such as passwords, cryptographic keys, or cloud access tokens in client-accessible assets.'
  },
  'CWE-200': {
    id: 'CWE-200',
    name: 'Exposure of Sensitive Information to an Unauthorized Actor',
    url: 'https://cwe.mitre.org/data/definitions/200.html',
    description: 'The product exposes sensitive data to actors who are not explicitly authorized to view or access that information.'
  },
  'CWE-639': {
    id: 'CWE-639',
    name: 'Authorization Bypass Through User-Controlled Key',
    url: 'https://cwe.mitre.org/data/definitions/639.html',
    description: 'The system uses client-provided parameter values (e.g. user_id, doc_id) to access objects directly without robust server-side authorization checks (IDOR/BOLA).'
  },
  'CWE-601': {
    id: 'CWE-601',
    name: 'URL Redirection to Untrusted Site (Open Redirect)',
    url: 'https://cwe.mitre.org/data/definitions/601.html',
    description: 'The application accepts user-controlled input specifying a redirection target URL without validating that the target is a trusted origin.'
  },
  'CWE-209': {
    id: 'CWE-209',
    name: 'Generation of Error Message Containing Sensitive Information',
    url: 'https://cwe.mitre.org/data/definitions/209.html',
    description: 'The software generates error messages containing internal diagnostics, database query syntax, or server environment paths.'
  },
  'CWE-918': {
    id: 'CWE-918',
    name: 'Server-Side Request Forgery (SSRF)',
    url: 'https://cwe.mitre.org/data/definitions/918.html',
    description: 'The web server fetches a remote resource specified by an arbitrary user-controlled URL without verifying the destination.'
  },
  'CWE-215': {
    id: 'CWE-215',
    name: 'Insertion of Sensitive Information Into Debugging Code',
    url: 'https://cwe.mitre.org/data/definitions/215.html',
    description: 'The product contains debugging code or active debug parameters in production that disclose diagnostics or bypass controls.'
  },
  'CWE-79': {
    id: 'CWE-79',
    name: 'Improper Neutralization of Input During Web Page Generation (XSS)',
    url: 'https://cwe.mitre.org/data/definitions/79.html',
    description: 'The client or server does not neutralize untrusted user input before placing it in the DOM or HTTP output, enabling Cross-Site Scripting.'
  },
  'CWE-552': {
    id: 'CWE-552',
    name: 'Files or Directories Accessible to External Parties',
    url: 'https://cwe.mitre.org/data/definitions/552.html',
    description: 'The product makes sensitive configuration, database dump, or source files accessible via standard web requests.'
  },
  'CWE-530': {
    id: 'CWE-530',
    name: 'Exposure of Backup File to an Unauthorized Control Sphere',
    url: 'https://cwe.mitre.org/data/definitions/530.html',
    description: 'The application stores backup files (.bak, .old) in locations accessible to unauthorized external actors.'
  },
  'CWE-532': {
    id: 'CWE-532',
    name: 'Insertion of Sensitive Information into Log File',
    url: 'https://cwe.mitre.org/data/definitions/532.html',
    description: 'Log files containing system details, sessions, or credentials are published or accessible over the web.'
  },
  'CWE-732': {
    id: 'CWE-732',
    name: 'Incorrect Permission Assignment for Critical Resource',
    url: 'https://cwe.mitre.org/data/definitions/732.html',
    description: 'Permissions granted to a cloud resource (e.g. storage SAS token) grant excessive privileges such as write or delete.'
  },
  'CWE-524': {
    id: 'CWE-524',
    name: 'Use of Cache-Control Containing Sensitive Information',
    url: 'https://cwe.mitre.org/data/definitions/524.html',
    description: 'Sensitive cloud assets or user data are returned without private, no-store caching directives.'
  },
  'CWE-598': {
    id: 'CWE-598',
    name: 'Use of GET Request with Sensitive Query Strings',
    url: 'https://cwe.mitre.org/data/definitions/598.html',
    description: 'Sensitive authentication credentials or session tokens are passed in URL query strings of GET requests.'
  }
};

export class BountyReportGenerator {
  /**
   * Standard CVSS v3.1 roundup function per specification:
   * Smallest number greater than or equal to input with 1 decimal digit.
   * @param {number} input
   * @returns {number}
   */
  static cvssRoundup(input) {
    const intInput = Math.round(input * 100000);
    if (intInput % 10000 === 0) {
      return intInput / 100000;
    }
    return (Math.floor(intInput / 10000) + 1) / 10;
  }

  /**
   * Calculate CVSS v3.1 Base Score, Severity, and Vector String.
   * Accepts either a vector string (e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)
   * or a metrics map { av, ac, pr, ui, s, c, i, a }.
   * @param {string|object} vectorOrMetrics
   * @returns {{ score: number, severity: string, vector: string, metrics: object }}
   */
  static calculateCvss(vectorOrMetrics) {
    const m = {
      av: 'N',
      ac: 'L',
      pr: 'N',
      ui: 'N',
      s: 'U',
      c: 'N',
      i: 'N',
      a: 'N'
    };

    if (typeof vectorOrMetrics === 'string') {
      const parts = vectorOrMetrics.replace(/^CVSS:3\.[01]\/?/, '').split('/');
      for (const p of parts) {
        const [k, v] = p.split(':');
        if (k && v) {
          const key = k.toLowerCase();
          if (m[key] !== undefined) {
            m[key] = v.toUpperCase();
          }
        }
      }
    } else if (vectorOrMetrics && typeof vectorOrMetrics === 'object') {
      for (const [k, v] of Object.entries(vectorOrMetrics)) {
        const key = k.toLowerCase();
        if (m[key] !== undefined && typeof v === 'string') {
          m[key] = v.toUpperCase();
        }
      }
    }

    const scopeChanged = m.s === 'C';

    const avVal = CVSS_METRICS_V31.AV[m.av] || 0.85;
    const acVal = CVSS_METRICS_V31.AC[m.ac] || 0.77;
    const prVal = (scopeChanged ? CVSS_METRICS_V31.PR.C[m.pr] : CVSS_METRICS_V31.PR.U[m.pr]) || 0.85;
    const uiVal = CVSS_METRICS_V31.UI[m.ui] || 0.85;
    const cVal = CVSS_METRICS_V31.C[m.c] || 0.0;
    const iVal = CVSS_METRICS_V31.I[m.i] || 0.0;
    const aVal = CVSS_METRICS_V31.A[m.a] || 0.0;

    // ISS (Impact Sub Score)
    const iss = 1 - ((1 - cVal) * (1 - iVal) * (1 - aVal));

    // Impact
    let impact = 0;
    if (scopeChanged) {
      impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
    } else {
      impact = 6.42 * iss;
    }

    // Exploitability
    const exploitability = 8.22 * avVal * acVal * prVal * uiVal;

    let baseScore = 0;
    if (impact <= 0) {
      baseScore = 0.0;
    } else if (scopeChanged) {
      baseScore = this.cvssRoundup(Math.min(1.08 * (impact + exploitability), 10.0));
    } else {
      baseScore = this.cvssRoundup(Math.min(impact + exploitability, 10.0));
    }

    let severity = 'NONE';
    if (baseScore === 0.0) severity = 'NONE';
    else if (baseScore <= 3.9) severity = 'LOW';
    else if (baseScore <= 6.9) severity = 'MEDIUM';
    else if (baseScore <= 8.9) severity = 'HIGH';
    else severity = 'CRITICAL';

    const vector = `CVSS:3.1/AV:${m.av}/AC:${m.ac}/PR:${m.pr}/UI:${m.ui}/S:${m.s}/C:${m.c}/I:${m.i}/A:${m.a}`;

    return {
      score: baseScore,
      severity,
      vector,
      metrics: { ...m }
    };
  }

  /**
   * Derive candidate CVSS v3.1 vector and score from a finding.
   * @param {object} finding
   * @returns {{ score: number, severity: string, vector: string }}
   */
  static deriveCvssFromFinding(finding) {
    if (finding.cvssVector) {
      return this.calculateCvss(finding.cvssVector);
    }

    const cwe = finding.cwe || '';
    const sev = finding.severity || 'MEDIUM';

    // Derive metrics based on vulnerability class
    if (cwe === 'CWE-798' && (finding.id?.includes('DB_') || sev === 'CRITICAL')) {
      // Database URI or Admin Credential leak
      return this.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'); // 9.8
    } else if (cwe === 'CWE-798') {
      // High-privilege API key / secret
      return this.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N'); // 8.2
    } else if (cwe === 'CWE-639') {
      // IDOR / BOLA
      return this.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N'); // 8.1
    } else if (cwe === 'CWE-601') {
      // Open Redirect
      return this.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'); // 6.1
    } else if (cwe === 'CWE-918') {
      // SSRF
      return this.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N'); // 8.6
    } else if (cwe === 'CWE-79') {
      // DOM XSS
      return this.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'); // 6.1
    } else if (cwe === 'CWE-209' || cwe === 'CWE-532') {
      // Error trace / logs
      return this.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'); // 5.3
    } else if (cwe === 'CWE-552' || cwe === 'CWE-530') {
      // Backup / .env exposure
      return this.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'); // 7.5
    }

    if (sev === 'CRITICAL') return this.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N');
    if (sev === 'HIGH') return this.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N');
    if (sev === 'LOW') return this.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N');
    return this.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N');
  }

  /**
   * Correlate CWE ID to enriched catalog entry.
   * @param {string} cweId
   * @returns {object}
   */
  static getCweDetails(cweId) {
    if (!cweId) return { id: 'CWE-200', name: 'Information Exposure', url: 'https://cwe.mitre.org/data/definitions/200.html', description: 'Sensitive information exposure.' };
    const clean = cweId.toUpperCase().trim();
    return CWE_CATALOG[clean] || {
      id: clean,
      name: 'Security Weakness',
      url: `https://cwe.mitre.org/data/definitions/${clean.replace('CWE-', '')}.html`,
      description: 'Documented Common Weakness Enumeration category.'
    };
  }

  /**
   * Generate reproducible, safely masked curl command.
   * @param {object} finding
   * @param {object} [context={}]
   * @returns {string}
   */
  static generateCurlCommand(finding, context = {}) {
    const targetUrl = finding.affectedUrl || context.targetUrl || 'https://target.example.com';
    const method = (finding.method || 'GET').toUpperCase();

    let curl = `curl -i -s -k -X ${method} "${targetUrl}"`;
    curl += ` \\\n  -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Underweb-Audit/1.3.0"`;
    curl += ` \\\n  -H "Accept: */*"`;

    if (finding.category === 'AUTH_TOKEN' && finding.rawSecret) {
      curl += ` \\\n  -H "Authorization: Bearer ${finding.maskedValue || '••••••••'}"`;
    }

    if (method === 'POST') {
      if (finding.postData) {
        const isJson = typeof finding.postData === 'string' && finding.postData.trim().startsWith('{');
        curl += ` \\\n  -H "Content-Type: ${isJson ? 'application/json' : 'application/x-www-form-urlencoded'}"`;
        curl += ` \\\n  --data '${String(finding.postData).replace(/'/g, "'\\''")}'`;
      } else if (finding.name && finding.value !== undefined) {
        curl += ` \\\n  -H "Content-Type: application/x-www-form-urlencoded"`;
        curl += ` \\\n  --data "${encodeURIComponent(finding.name)}=${encodeURIComponent(finding.value)}"`;
      }
    }

    return curl;
  }

  /**
   * Generate step-by-step reproduction instructions.
   * @param {object} finding
   * @param {object} [context={}]
   * @returns {string}
   */
  static generateReproductionSteps(finding, context = {}) {
    const targetUrl = finding.affectedUrl || context.targetUrl || 'Target Endpoint';
    const curl = this.generateCurlCommand(finding, context);

    let steps = `1. Navigate to or target the affected URL / endpoint:\n   \`${targetUrl}\`\n\n`;
    steps += `2. Execute the following terminal request to observe the in-flight response without altering backend state:\n\`\`\`bash\n${curl}\n\`\`\`\n\n`;
    steps += `3. Inspect the returned HTTP payload or response headers.\n\n`;
    steps += `4. Confirm the presence of the exposed artifact:\n\`\`\`text\n${finding.maskedValue || finding.evidence || finding.observed || 'Sensitive pattern'}\n\`\`\`\n\n`;
    steps += `5. Verify that no administrative authorization or elevated session was required to receive this data.`;

    return steps;
  }

  /**
   * Generate submission-ready HackerOne Markdown report.
   * @param {object} finding
   * @param {object} [context={}]
   * @returns {string}
   */
  static generateHackerOneReport(finding, context = {}) {
    const targetUrl = context.targetUrl || finding.affectedUrl || 'Target Web Asset';
    const cwe = this.getCweDetails(finding.cwe);
    const cvss = this.deriveCvssFromFinding(finding);
    const now = new Date().toISOString().split('T')[0];
    const curl = this.generateCurlCommand(finding, context);
    const steps = this.generateReproductionSteps(finding, context);

    return `# ${finding.title}

## Vulnerability Details
- **Target Asset:** \`${targetUrl}\`
- **Vulnerability Type:** ${cwe.id} — ${cwe.name}
- **Severity Rating:** **${cvss.severity}** (Base Score: \`${cvss.score}\`)
- **CVSS v3.1 Vector:** \`${cvss.vector}\`
- **Discovery Date:** ${now}
- **Discovery Method:** Passive Client-Side Telemetry Inspection (Underweb)

---

## 1. Summary
A security exposure was passively observed in client-facing telemetry on \`${targetUrl}\`:
> ${finding.explanation || finding.description}

This asset is accessible over standard network requests without requiring elevated privileges.

---

## 2. Steps to Reproduce
${steps}

---

## 3. Proof of Concept (PoC)
Terminal execution command:
\`\`\`bash
${curl}
\`\`\`

**Observed Evidence (Safely Masked for Safe Disclosure):**
\`\`\`text
${finding.maskedValue || finding.evidence || finding.observed}
\`\`\`

---

## 4. Impact Assessment
${finding.impact || 'An unauthorized attacker can leverage this exposure to bypass authorization controls, access internal data, or conduct lateral movement against cloud infrastructure.'}

- **Confidentiality:** ${cvss.metrics.c === 'H' ? 'HIGH' : cvss.metrics.c === 'L' ? 'LOW' : 'NONE'}
- **Integrity:** ${cvss.metrics.i === 'H' ? 'HIGH' : cvss.metrics.i === 'L' ? 'LOW' : 'NONE'}
- **Availability:** ${cvss.metrics.a === 'H' ? 'HIGH' : cvss.metrics.a === 'L' ? 'LOW' : 'NONE'}

---

## 5. Remediation Guidance
${finding.remediation || 'Remove sensitive credentials and endpoints from client-facing assets, enforce server-side authorization checks, and apply strict cache-control directives.'}

### Recommended Defensive Fixes:
1. Revoke and rotate any leaked secrets or cloud tokens immediately.
2. Restrict sensitive resources to authenticated server-side execution contexts.
3. Apply least-privilege policies to cloud storage presigned signatures.

---
*Report formatted for HackerOne submission by Underweb.*
`;
  }

  /**
   * Generate submission-ready Bugcrowd Markdown report.
   * @param {object} finding
   * @param {object} [context={}]
   * @returns {string}
   */
  static generateBugcrowdReport(finding, context = {}) {
    const targetUrl = context.targetUrl || finding.affectedUrl || 'Target Web Asset';
    const cwe = this.getCweDetails(finding.cwe);
    const cvss = this.deriveCvssFromFinding(finding);
    const curl = this.generateCurlCommand(finding, context);
    const steps = this.generateReproductionSteps(finding, context);

    return `### Title
${finding.title}

### Target URL / Endpoint
\`${targetUrl}\`

### Vulnerability Type
- **CWE:** ${cwe.id} (${cwe.name})
- **CVSS v3.1:** \`${cvss.vector}\` (Score: **${cvss.score}**, ${cvss.severity})

### Vulnerability Description
${finding.explanation || finding.description}

### Steps to Reproduce
${steps}

### HTTP Request Proof of Concept
\`\`\`bash
${curl}
\`\`\`

### Technical Evidence
\`\`\`text
${finding.maskedValue || finding.evidence || finding.observed}
\`\`\`

### Business & Technical Impact
${finding.impact || 'Unauthorized access to confidential data or abuse of backend application APIs.'}

### Suggested Remediation
${finding.remediation || 'Sanitize server responses and enforce access controls.'}
`;
  }

  /**
   * Generate submission-ready Intigriti Markdown report.
   * @param {object} finding
   * @param {object} [context={}]
   * @returns {string}
   */
  static generateIntigritiReport(finding, context = {}) {
    const targetUrl = context.targetUrl || finding.affectedUrl || 'Target Web Asset';
    const cwe = this.getCweDetails(finding.cwe);
    const cvss = this.deriveCvssFromFinding(finding);
    const curl = this.generateCurlCommand(finding, context);
    const steps = this.generateReproductionSteps(finding, context);

    return `# [Intigriti Submission] ${finding.title}

- **Endpoint:** \`${targetUrl}\`
- **Weakness:** ${cwe.id} - ${cwe.name}
- **Severity:** ${cvss.severity} (CVSS:3.1 Base Score: ${cvss.score})
- **CVSS String:** \`${cvss.vector}\`

## Executive Summary
${finding.explanation || finding.description}

## Reproduction Steps
${steps}

## Reproduction PoC (cURL)
\`\`\`bash
${curl}
\`\`\`

## Redacted Proof
\`\`\`text
${finding.maskedValue || finding.evidence || finding.observed}
\`\`\`

## Security & Business Impact
${finding.impact || 'Breach of confidential data or circumvention of security controls.'}

## Recommended Solution
${finding.remediation || 'Restrict exposure and ensure credentials are never bundled into client responses.'}
`;
  }

  /**
   * Master report generator supporting multiple bug bounty platforms.
   * @param {object} finding
   * @param {object} [options={}]
   * @returns {string}
   */
  static generateReport(finding, options = {}) {
    if (!finding) return '';
    const platform = (options.platform || 'hackerone').toLowerCase();

    if (platform === 'bugcrowd') {
      return this.generateBugcrowdReport(finding, options);
    } else if (platform === 'intigriti') {
      return this.generateIntigritiReport(finding, options);
    }
    return this.generateHackerOneReport(finding, options);
  }
}
