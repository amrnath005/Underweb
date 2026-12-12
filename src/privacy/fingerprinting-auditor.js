// src/privacy/fingerprinting-auditor.js
// Covert Browser Fingerprinting & Anti-Tracking Auditor.
// Inspects passive runtime API readouts (Canvas toDataURL/getImageData, WebGL GPU renderer,
// AudioContext fingerprinting, Navigator hardware probes) without modifying page execution.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from '../security/finding-model.js';

const VECTOR_WEIGHTS = {
  CANVAS_READOUT: { label: 'Canvas Image Fingerprint', weight: 30 },
  WEBGL_GPU_PROBE: { label: 'WebGL GPU Vendor/Renderer Probe', weight: 25 },
  AUDIO_FINGERPRINT: { label: 'AudioContext Signal Probe', weight: 25 },
  HARDWARE_ENUMERATION: { label: 'CPU/Memory Hardware Probe', weight: 15 },
  MEDIA_DEVICES_ENUM: { label: 'Audio/Video Device Enumeration', weight: 20 }
};

export class FingerprintingAuditor {
  /**
   * Audit runtime browser fingerprinting signals.
   * @param {object} sessionSnapshot
   * @returns {object} { riskLevel, score, vectorsDetected, callCount, findings }
   */
  static audit(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || 'https://target.local/';
    const runtime = sessionSnapshot.runtime || {};
    const events = Array.isArray(runtime.fingerprintingEvents) ? runtime.fingerprintingEvents : [];

    const vectorCounts = new Map();
    for (const evt of events) {
      if (!evt || !evt.vector) continue;
      vectorCounts.set(evt.vector, (vectorCounts.get(evt.vector) || 0) + 1);
    }

    const vectorsDetected = Array.from(vectorCounts.entries()).map(([vector, count]) => ({
      vector,
      label: (VECTOR_WEIGHTS[vector] && VECTOR_WEIGHTS[vector].label) || vector,
      count,
      weight: (VECTOR_WEIGHTS[vector] && VECTOR_WEIGHTS[vector].weight) || 10
    }));

    const score = Math.min(100, vectorsDetected.reduce((acc, v) => acc + v.weight, 0));
    let riskLevel = 'NONE';
    if (score >= 55 || vectorsDetected.length >= 3) riskLevel = 'HIGH';
    else if (score >= 25 || vectorsDetected.length >= 2) riskLevel = 'MEDIUM';
    else if (vectorsDetected.length === 1) riskLevel = 'LOW';

    if (riskLevel === 'HIGH' || riskLevel === 'MEDIUM') {
      findings.push(FindingModel.normalize({
        id: 'PRIVACY_COVERT_BROWSER_FINGERPRINTING',
        title: `Covert Browser Fingerprinting Vectors Observed (${vectorsDetected.length} Surface${vectorsDetected.length > 1 ? 's' : ''})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: riskLevel === 'HIGH' ? SEVERITY_LEVELS.MEDIUM : SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: vectorsDetected.map(v => v.vector).join(', '),
        evidence: `Observed ${events.length} fingerprinting probe(s): ${vectorsDetected.map(v => `${v.label} (${v.count}x)`).join(', ')}.`,
        explanation: 'Scripts accessed multiple device-identifying browser APIs (Canvas readout, WebGL GPU strings, AudioContext, or hardware specs), which can track users persistently across sites without cookies (CWE-359).',
        remediation: 'Restrict unnecessary third-party tracking scripts and disclose client telemetry collection transparently under user consent policies.',
        limitations: 'Passive API observation; legitimate anti-bot SDKs or graphics/audio web apps may also read Canvas/WebGL APIs.',
        cwe: 'CWE-359',
        cvss: 0.0
      }));
    }

    return {
      riskLevel,
      score,
      vectorsDetected,
      callCount: events.length,
      findings
    };
  }
}
