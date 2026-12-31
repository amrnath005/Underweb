// src/security/sarif-generator.js
// Standard OASIS SARIF 2.1.0 Exporter for Underweb Security Findings.
// Produces CI-grade JSON reports consumed by GitHub Code Scanning, IDEs, and PR security gates,
// including security-severity scores, Markdown help/fix guides, taint codeFlows, and stable fingerprints.

const SEVERITY_ORDER = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4
};

function defaultCvssFor(severity = 'LOW') {
  const s = String(severity || 'LOW').toUpperCase();
  if (s === 'CRITICAL') return 9.5;
  if (s === 'HIGH') return 7.5;
  if (s === 'MEDIUM') return 5.3;
  if (s === 'LOW') return 3.1;
  return 0.0;
}

function stableHash(input = '') {
  let h = 2166136261;
  const str = String(input);
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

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
      const ruleId = f.id || String(f.title || 'UNDERWEB_FINDING').replace(/\s+/g, '_').toUpperCase();
      const sev = String(f.severity || 'LOW').toUpperCase();
      const numericScore = (typeof f.cvss === 'number' && f.cvss > 0) ? f.cvss : defaultCvssFor(sev);
      const bp = f.blueprint || {};
      const pe = f.plainEnglish || {};

      if (!rulesMap.has(ruleId)) {
        const cweClean = String(f.cwe || 'CWE-200').toUpperCase();
        const cweNum = cweClean.replace('CWE-', '');
        const tags = ['security', String(f.category || 'DEFENSIVE').toLowerCase()];
        if (/^\d+$/.test(cweNum)) {
          tags.push(`external/cwe/cwe-${cweNum}`);
        }

        const helpMdLines = [
          `### ${f.title || ruleId}`,
          pe.whatIsOpen || f.explanation || 'Observed passive security finding.',
          '',
          '**How an Attacker Could Abuse This:**',
          bp.howHackersAbuse || pe.hackerAngle || f.impact || 'Review exposure and apply least-privilege defenses.',
          '',
          '**Exact Fix:**',
          `\`\`\`${bp.fixLanguage || 'text'}`,
          bp.exactFix || f.remediation || 'Apply recommended defensive hardening.',
          '```'
        ];
        if (bp.verifyFix) {
          helpMdLines.push('', '**Verify Fix:**', bp.verifyFix);
        }

        rulesMap.set(ruleId, {
          id: ruleId,
          name: f.title || ruleId,
          shortDescription: {
            text: f.title || ruleId
          },
          fullDescription: {
            text: f.explanation || f.description || f.title || 'Security finding description.'
          },
          helpUri: /^\d+$/.test(cweNum) ? `https://cwe.mitre.org/data/definitions/${cweNum}.html` : 'https://github.com/amrnath005/Underweb',
          help: {
            text: f.remediation || 'Remediate by implementing recommended defensive controls.',
            markdown: helpMdLines.join('\n')
          },
          properties: {
            category: f.category || 'DEFENSIVE',
            cwe: cweClean,
            tags,
            'security-severity': numericScore.toFixed(1),
            precision: f.confidence === 'HIGH' ? 'very-high' : (f.confidence === 'MEDIUM' ? 'high' : 'medium')
          }
        });
      }

      // Map Underweb Severity to SARIF level (error, warning, note)
      let level = 'warning';
      if (sev === 'CRITICAL' || sev === 'HIGH') {
        level = 'error';
      } else if (sev === 'INFO' || sev === 'LOW') {
        level = 'note';
      }

      const uri = f.affectedUrl || targetUrl;
      const startLine = Math.max(1, Number(f.line || f.startLine || 1));
      const startColumn = Math.max(1, Number(f.column || f.startColumn || 1));

      const resultObj = {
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
                startLine,
                startColumn
              }
            }
          }
        ],
        partialFingerprints: {
          primaryLocationLineHash: stableHash(`${ruleId}|${uri}|${startLine}|${f.parameter || ''}`)
        },
        properties: {
          underwebSeverity: sev,
          confidence: f.confidence,
          verificationStatus: f.verificationStatus || 'potential',
          priorityOrder: bp.priorityOrder || null,
          impact: f.impact || f.explanation,
          cwe: f.cwe || null,
          cvss: numericScore,
          cvssVector: f.cvssVector || null,
          parameter: f.parameter || null,
          detectedAt: f.detectedAt || timestamp
        }
      };

      // Attach OASIS SARIF codeFlows when a static AST taintTrace is available
      if (f.taintTrace) {
        const hops = Array.isArray(f.taintTrace)
          ? f.taintTrace
          : String(f.taintTrace).split(/\s*->\s*/).filter(Boolean);
        if (hops.length >= 2) {
          resultObj.codeFlows = [
            {
              threadFlows: [
                {
                  locations: hops.map((hop, idx) => ({
                    location: {
                      physicalLocation: {
                        artifactLocation: { uri: uri || 'https://unknown-target.local' },
                        region: { startLine, startColumn }
                      },
                      message: {
                        text: idx === 0
                          ? `Source: ${hop}`
                          : (idx === hops.length - 1 ? `Sink: ${hop}` : `Flow step: ${hop}`)
                      }
                    }
                  }))
                }
              ]
            }
          ];
        }
      }

      if (bp.exactFix || f.remediation) {
        resultObj.fixes = [
          {
            description: {
              text: String(bp.verifyFix ? `${f.remediation || 'Apply fix.'} (${bp.verifyFix})` : (f.remediation || 'Apply recommended fix.')).slice(0, 400)
            }
          }
        ];
      }

      results.push(resultObj);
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
              version: '1.4.0',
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
   * Evaluate a CI/CD quality gate summary from findings against a severity threshold.
   * @param {Array<object>} findings
   * @param {{ failOn?: 'CRITICAL'|'HIGH'|'MEDIUM'|'LOW' }} [options={}]
   * @returns {{ passed: boolean, exitCode: number, threshold: string, counts: object, blockingFindings: Array<object> }}
   */
  static buildCiSummary(findings = [], options = {}) {
    const threshold = String(options.failOn || 'HIGH').toUpperCase();
    const minRank = SEVERITY_ORDER[threshold] ?? SEVERITY_ORDER.HIGH;
    const list = Array.isArray(findings) ? findings : [];
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: list.length };
    const blockingFindings = [];

    for (const f of list) {
      if (!f) continue;
      const sev = String(f.severity || 'LOW').toUpperCase();
      if (sev === 'CRITICAL') counts.critical++;
      else if (sev === 'HIGH') counts.high++;
      else if (sev === 'MEDIUM') counts.medium++;
      else if (sev === 'LOW') counts.low++;
      else counts.info++;

      const rank = SEVERITY_ORDER[sev] ?? 0;
      if (rank >= minRank) {
        blockingFindings.push({
          id: f.id,
          severity: sev,
          title: f.title,
          cwe: f.cwe || '',
          affectedUrl: f.affectedUrl || '',
          line: f.line || 1
        });
      }
    }

    const passed = blockingFindings.length === 0;
    return {
      passed,
      exitCode: passed ? 0 : 1,
      threshold,
      counts,
      blockingFindings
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
