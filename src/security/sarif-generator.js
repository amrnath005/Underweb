// src/security/sarif-generator.js
// Standard OASIS SARIF 2.1.0 Exporter for Underweb Security Findings.
// Produces compliant JSON reports consumed by GitHub Code Scanning, IDEs, and CI/CD pipelines.

export class SarifGenerator {
  /**
   * Convert an array of Underweb Security Findings into OASIS SARIF 2.1.0 JSON format.
   * @param {Array<object>} findings
   * @param {object} [metadata={}]
   * @returns {object} SARIF 2.1.0 compliant object
   */
  static generate(findings = [], metadata = {}) {
    const targetUrl = metadata.targetUrl || metadata.url || 'https://target.local';
    const timestamp = metadata.timestamp || new Date().toISOString();

    const rulesMap = new Map();
    const results = [];

    for (const f of (findings || [])) {
      if (!f) continue;
      const ruleId = f.id || f.title.replace(/\s+/g, '_').toUpperCase();

      if (!rulesMap.has(ruleId)) {
        rulesMap.set(ruleId, {
          id: ruleId,
          name: f.title || ruleId,
          shortDescription: {
            text: f.title || ruleId
          },
          fullDescription: {
            text: f.explanation || f.description || f.title || 'Security finding description.'
          },
          help: {
            text: f.remediation || 'Remediate by implementing recommended defensive controls.'
          },
          properties: {
            category: f.category || 'DEFENSIVE',
            cwe: f.cwe || 'CWE-200',
            precision: f.confidence === 'HIGH' ? 'very-high' : (f.confidence === 'MEDIUM' ? 'high' : 'medium')
          }
        });
      }

      // Map Underweb Severity to SARIF level (error, warning, note)
      let level = 'warning';
      if (f.severity === 'CRITICAL' || f.severity === 'HIGH') {
        level = 'error';
      } else if (f.severity === 'INFO' || f.severity === 'LOW') {
        level = 'note';
      }

      const uri = f.affectedUrl || targetUrl;

      results.push({
        ruleId,
        level,
        message: {
          text: `${f.title}: ${f.evidence || f.explanation || 'Finding details'}`
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: uri || 'https://unknown-target.local'
              },
              region: {
                startLine: f.line || f.startLine || 1,
                startColumn: f.column || f.startColumn || 1
              }
            }
          }
        ],
        properties: {
          underwebSeverity: f.severity,
          confidence: f.confidence,
          verificationStatus: f.verificationStatus || 'potential',
          impact: f.impact || f.explanation,
          cwe: f.cwe || null,
          cvss: f.cvss || 0.0,
          cvssVector: f.cvssVector || null,
          parameter: f.parameter || null,
          detectedAt: f.detectedAt || timestamp
        }
      });
    }

    return {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'Underweb',
              fullName: 'Underweb — Website Intelligence & Architecture Explorer',
              version: '1.3.0',
              informationUri: 'https://github.com/amrnath005/Underweb',
              rules: Array.from(rulesMap.values())
            }
          },
          results
        }
      ]
    };
  }

  /**
   * Serialize SARIF output to formatted JSON string.
   * @param {Array<object>} findings
   * @param {object} [metadata={}]
   * @returns {string}
   */
  static serialize(findings = [], metadata = {}) {
    const sarifObj = this.generate(findings, metadata);
    return JSON.stringify(sarifObj, null, 2);
  }
}
