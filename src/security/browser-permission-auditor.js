// src/security/browser-permission-auditor.js
// Passive Sensitive Browser API & Permissions-Policy Cross-Check Auditor (Category 47).
// Detects client-side usage of powerful Web APIs (camera/mic, geolocation, clipboard read,
// USB, Bluetooth, Serial, MIDI, Notifications, BroadcastChannel) and verifies whether
// Permissions-Policy constrains them.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { Parsers } from '../utils/parsers.js';

const SENSITIVE_WEB_APIS = [
  { key: 'camera/microphone', policy: 'camera', re: /\b(?:navigator\.mediaDevices\.getUserMedia|getUserMedia)\s*\(/ },
  { key: 'geolocation', policy: 'geolocation', re: /\bnavigator\.geolocation\.(?:getCurrentPosition|watchPosition)\s*\(/ },
  { key: 'clipboard-read', policy: 'clipboard-read', re: /\bnavigator\.clipboard\.read(?:Text)?\s*\(/ },
  { key: 'usb', policy: 'usb', re: /\bnavigator\.usb\.requestDevice\s*\(/ },
  { key: 'bluetooth', policy: 'bluetooth', re: /\bnavigator\.bluetooth\.requestDevice\s*\(/ },
  { key: 'serial', policy: 'serial', re: /\bnavigator\.serial\.requestPort\s*\(/ },
  { key: 'midi', policy: 'midi', re: /\bnavigator\.requestMIDIAccess\s*\(/ },
  { key: 'display-capture', policy: 'display-capture', re: /\bgetDisplayMedia\s*\(/ },
  { key: 'notifications', policy: null, re: /\bNotification\.requestPermission\s*\(/ },
  { key: 'broadcast-channel', policy: null, re: /\bnew\s+BroadcastChannel\s*\(/ }
];

export class BrowserPermissionAuditor {
  /**
   * Scan captured script bodies for powerful browser API usage and cross-check Permissions-Policy.
   * @param {object} [sessionSnapshot={}]
   * @param {Record<string, string>|Array<object>} [mainHeadersRaw={}]
   * @returns {object} { detectedApis, unrestrictedApis, findings, stats }
   */
  static analyze(sessionSnapshot = {}, mainHeadersRaw = {}) {
    const mainUrl = String(sessionSnapshot?.url || '');
    const runtime = sessionSnapshot?.runtime || {};
    const headers = Parsers.normalizeHeaders(mainHeadersRaw);
    const ppRaw = String(headers.get('permissions-policy') || '').toLowerCase();

    const scripts = [
      ...(Array.isArray(sessionSnapshot?.scriptContents) ? sessionSnapshot.scriptContents.map(s => ({ source: s.url || mainUrl, code: s.content || '' })) : []),
      ...(Array.isArray(runtime.inlineScripts) ? runtime.inlineScripts.map((code, i) => ({ source: `${mainUrl}#inline-${i + 1}`, code: String(code || '') })) : []),
      ...(Array.isArray(runtime.fetchedScripts) ? runtime.fetchedScripts.map(s => ({ source: s.source || mainUrl, code: s.code || '' })) : [])
    ].filter(s => s.code);

    const detectedMap = new Map();
    for (const sc of scripts) {
      for (const api of SENSITIVE_WEB_APIS) {
        if (!detectedMap.has(api.key) && api.re.test(sc.code)) {
          const policyControlled = api.policy ? new RegExp(`\\b${api.policy}\\s*=`).test(ppRaw) : true;
          detectedMap.set(api.key, {
            api: api.key,
            policyDirective: api.policy,
            policyControlled,
            source: sc.source
          });
        }
      }
    }

    const detectedApis = Array.from(detectedMap.values());
    const unrestrictedApis = detectedApis.filter(d => d.policyDirective && !d.policyControlled);
    const findings = [];

    if (unrestrictedApis.length > 0) {
      const directiveSample = unrestrictedApis.map(u => `${u.policyDirective}=(self)`).join(', ');
      findings.push(FindingModel.normalize({
        id: 'PERM_API_UNRESTRICTED_BY_POLICY',
        title: `Sensitive Browser API(s) Used Without Permissions-Policy (${unrestrictedApis.map(u => u.api).join(', ')})`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: unrestrictedApis[0].source || mainUrl,
        parameter: 'Permissions-Policy',
        evidence: unrestrictedApis.map(u => `${u.api} in ${u.source}`).slice(0, 4).join(' | '),
        explanation: 'Client code invokes powerful hardware/clipboard browser APIs while no explicit `Permissions-Policy` directive restricts which origins or frames may access them.',
        remediation: `Restrict required capabilities to first-party origin only: \`Permissions-Policy: ${directiveSample}\`.`,
        limitations: 'Static regex check across captured scripts; confirm whether calls belong to active user flows or dormant library code.',
        cwe: 'CWE-1021',
        cvss: 3.1,
        findingType: 'CONFIRMED',
        isControlMissing: true
      }));
    }

    return {
      detectedApis,
      unrestrictedApis,
      findings,
      stats: {
        detectedCount: detectedApis.length,
        unrestrictedCount: unrestrictedApis.length
      }
    };
  }
}
