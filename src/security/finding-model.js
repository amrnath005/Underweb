// src/security/finding-model.js
// Unified Security Finding data model and normalization contract.
// Conforms strictly to both the 7-property contract (title, severity, evidence, confidence,
// explanation, remediation, limitations) and the extended autonomous security engineering schema:
// id, category, severity, confidence, verificationStatus, affectedUrl, parameter, evidence,
// impact, remediation, references, detectedAt, cwe, cvss, cvssVector, retestStatus.

export const SEVERITY_LEVELS = {
  CRITICAL: 'CRITICAL',
  HIGH: 'HIGH',
  MEDIUM: 'MEDIUM',
  LOW: 'LOW',
  INFO: 'INFO'
};

export const VERIFICATION_STATUS = {
  OBSERVED: 'observed',
  POTENTIAL: 'potential',
  VERIFIED: 'verified',
  INCONCLUSIVE: 'inconclusive'
};

export const CONFIDENCE_LEVELS = {
  HIGH: 'HIGH',
  MEDIUM: 'MEDIUM',
  LOW: 'LOW'
};

export const RETEST_STATUS = {
  UNTESTED: 'untested',
  PENDING: 'pending',
  VERIFIED: 'verified',
  FAILED: 'failed',
  NOT_APPLICABLE: 'not_applicable'
};

export const FINDING_CATEGORIES = {
  XSS: 'XSS',
  CSP: 'CSP',
  ENDPOINT: 'ENDPOINT',
  PARAMETER: 'PARAMETER',
  SESSION: 'SESSION',
  ACCESS_CONTROL: 'ACCESS_CONTROL',
  TRANSPORT: 'TRANSPORT',
  HEADERS: 'HEADERS',
  COOKIES: 'COOKIES',
  CORS: 'CORS',
  LEAKS: 'LEAKS',
  MIXED_CONTENT: 'MIXED_CONTENT',
  DEPENDENCY: 'DEPENDENCY',
  STORAGE: 'STORAGE',
  POSTMESSAGE: 'POSTMESSAGE',
  FRAUD_SHIELD: 'FRAUD_SHIELD',
  OAUTH: 'OAUTH',
  SERVICE_WORKER: 'SERVICE_WORKER'
};

export class FindingModel {
  /**
   * Normalize an incoming finding to conform strictly to all contracts.
   * @param {object} raw
   * @returns {object} Canonical Security Finding
   */
  static normalize(raw = {}) {
    const rawSev = String(raw.severity || 'LOW').toUpperCase();
    const severity = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(rawSev)
      ? rawSev
      : 'LOW';

    const rawConf = String(raw.confidence || 'MEDIUM').toUpperCase();
    const confidence = ['HIGH', 'MEDIUM', 'LOW'].includes(rawConf)
      ? rawConf
      : 'MEDIUM';

    // Verification Status: observed | potential | verified | inconclusive
    let verificationStatus = raw.verificationStatus;
    if (!verificationStatus) {
      if (raw.isConfirmedExploit === true || raw.verified === true) {
        verificationStatus = VERIFICATION_STATUS.VERIFIED;
      } else if (raw.findingType === 'CONFIRMED') {
        verificationStatus = VERIFICATION_STATUS.OBSERVED;
      } else if (raw.findingType === 'POTENTIAL' || raw.isControlMissing === true) {
        verificationStatus = VERIFICATION_STATUS.POTENTIAL;
      } else if (raw.findingType === 'INFORMATIONAL') {
        verificationStatus = VERIFICATION_STATUS.OBSERVED;
      } else {
        verificationStatus = VERIFICATION_STATUS.POTENTIAL;
      }
    }

    const id = raw.id || raw.header || (raw.title ? raw.title.replace(/\s+/g, '_').toUpperCase() : 'SECURITY_FINDING');
    const title = raw.title || id;
    const category = raw.category || 'DEFENSIVE';
    const explanation = raw.explanation || raw.description || 'Observed defensive security finding.';
    const remediation = raw.remediation || 'Review configuration and implement defensive controls.';
    const limitations = raw.limitations || 'Passive observation evaluates client-visible artifacts; does not verify active exploitability.';
    const affectedUrl = raw.affectedUrl || '';
    const parameter = raw.parameter || '';
    const impact = raw.impact || (explanation ? `${explanation} Impact level: ${severity}.` : `Potential ${severity.toLowerCase()} security impact.`);
    const references = Array.isArray(raw.references) ? raw.references : [];
    const detectedAt = raw.detectedAt || new Date().toISOString();
    const cwe = raw.cwe || '';
    const cvss = typeof raw.cvss === 'number' ? raw.cvss : (raw.cvssScore || 0);
    const cvssVector = raw.cvssVector || '';
    const retestStatus = raw.retestStatus || (verificationStatus === VERIFICATION_STATUS.VERIFIED ? RETEST_STATUS.VERIFIED : RETEST_STATUS.UNTESTED);

    // Primary evidence string representation (satisfying 7-property contract)
    const evidence = raw.evidence !== undefined && raw.evidence !== null
      ? String(raw.evidence)
      : (raw.observed !== undefined ? String(raw.observed) : 'Observed telemetry');

    // Structured evidence array
    let evidenceDetails = [];
    if (Array.isArray(raw.evidenceDetails)) {
      evidenceDetails = raw.evidenceDetails;
    } else if (Array.isArray(raw.evidenceList)) {
      evidenceDetails = raw.evidenceList;
    } else {
      evidenceDetails = [{
        type: raw.evidenceSource || 'TELEMETRY',
        description: evidence,
        sanitizedValue: raw.observedValue || raw.observed || evidence,
        source: raw.source || raw.evidenceSource || 'Browser'
      }];
    }

    const isControlMissing = raw.isControlMissing !== undefined
      ? raw.isControlMissing
      : (verificationStatus === VERIFICATION_STATUS.POTENTIAL || category === 'HEADERS' || category === 'COOKIES');

    const isConfirmedExploit = raw.isConfirmedExploit !== undefined
      ? raw.isConfirmedExploit
      : (verificationStatus === VERIFICATION_STATUS.VERIFIED);

    const deduction = raw.scoreDeduction !== undefined
      ? raw.scoreDeduction
      : Math.abs(raw.scoreImpact || 0);

    return {
      // 7-Property Mandatory Contract
      title,
      severity,
      evidence,
      confidence,
      explanation,
      remediation,
      limitations,

      // Extended Unified Security Finding Schema
      id,
      category,
      verificationStatus,
      affectedUrl,
      parameter,
      evidenceDetails,
      evidenceList: evidenceDetails,
      impact,
      references,
      detectedAt,
      cwe,
      cvss,
      cvssVector,
      retestStatus,

      // Pipeline & Score Integration Properties
      observed: raw.observed !== undefined ? raw.observed : (raw.observedValue || evidence),
      expected: raw.expected !== undefined ? raw.expected : (raw.expectedCondition || 'Secure baseline configuration'),
      description: explanation,
      findingType: raw.findingType || (verificationStatus === VERIFICATION_STATUS.VERIFIED ? 'CONFIRMED' : (verificationStatus === VERIFICATION_STATUS.OBSERVED ? 'CONFIRMED' : 'POTENTIAL')),
      isControlMissing,
      isConfirmedExploit,
      scoreDeduction: deduction,
      scoreImpact: raw.scoreImpact !== undefined ? raw.scoreImpact : -deduction,
      scoreExplanation: raw.scoreExplanation || `Deducted ${deduction} points from security posture score for ${title}.`,
      resourceScope: raw.resourceScope || (raw.isMainDocument ? 'MAIN_DOCUMENT' : 'SUBRESOURCE'),
      partyScope: raw.partyScope || (raw.isFirstParty ? 'FIRST_PARTY' : 'THIRD_PARTY'),
      isMainDocument: !!raw.isMainDocument,
      isFirstParty: raw.isFirstParty !== false,

      // Traceability & Metadata
      canaryUsed: raw.canaryUsed || null,
      sinkContext: raw.sinkContext || null,
      sourceLocation: raw.sourceLocation || null,
      line: raw.line || raw.startLine || 1,
      column: raw.column || raw.startColumn || 1,
      taintTrace: raw.taintTrace || null,
      templateId: raw.templateId || null
    };
  }

  /**
   * Generate unique deduplication fingerprint for a finding.
   * @param {object} finding
   * @returns {string}
   */
  static getFingerprint(finding) {
    const cat = finding.category || 'DEF';
    const id = finding.id || finding.title || '';
    const url = (finding.affectedUrl || '').split('?')[0].toLowerCase();
    const param = (finding.parameter || '').toLowerCase();
    return `${cat}::${id}::${url}::${param}`;
  }
}
