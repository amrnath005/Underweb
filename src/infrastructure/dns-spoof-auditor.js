// src/infrastructure/dns-spoof-auditor.js
// Passive & Opt-In DNS Email-Spoofing (SPF, DMARC, CAA) & Certificate Transparency (CT) Auditor.
// Zero unsolicited external network requests on page load: network queries run ONLY when the user
// explicitly invokes fetchOptInDnsAndCt(domain). analyzeRecords() operates 100% offline/passively.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from '../security/finding-model.js';

export class DnsSpoofAuditor {
  /**
   * Parse and evaluate raw SPF TXT, DMARC TXT, CAA records, and CT log entries.
   * @param {string} domain
   * @param {object} records - { txtRecords: string[], dmarcRecords: string[], caaRecords: string[], ctDomains: string[] }
   * @returns {object} { domain, spf, dmarc, caa, ctDomains, findings, emailSpoofRisk }
   */
  static analyzeRecords(domain = '', records = {}) {
    const findings = [];
    const txtRecords = Array.isArray(records.txtRecords) ? records.txtRecords : [];
    const dmarcRecords = Array.isArray(records.dmarcRecords) ? records.dmarcRecords : [];
    const caaRecords = Array.isArray(records.caaRecords) ? records.caaRecords : [];
    const ctDomains = Array.isArray(records.ctDomains) ? [...new Set(records.ctDomains)].slice(0, 100) : [];

    // 1. SPF Analysis
    const spfRecord = txtRecords.find(r => /v=spf1\b/i.test(r)) || null;
    let spfStatus = 'MISSING';
    if (spfRecord) {
      if (/\+all\b/i.test(spfRecord)) spfStatus = 'PERMISSIVE_PLUS_ALL';
      else if (/-all\b/i.test(spfRecord)) spfStatus = 'STRICT_HARDFAIL';
      else if (/~all\b/i.test(spfRecord)) spfStatus = 'SOFTFAIL';
      else spfStatus = 'PRESENT';
    }

    // 2. DMARC Analysis
    const allTxt = [...txtRecords, ...dmarcRecords];
    const dmarcRecord = allTxt.find(r => /v=DMARC1\b/i.test(r)) || null;
    let dmarcPolicy = 'MISSING';
    if (dmarcRecord) {
      const pMatch = dmarcRecord.match(/\bp\s*=\s*(none|quarantine|reject)/i);
      dmarcPolicy = pMatch ? pMatch[1].toLowerCase() : 'UNSPECIFIED';
    }

    // 3. CAA Analysis
    const hasCaa = caaRecords.length > 0;

    let emailSpoofRisk = 'LOW';
    if (!dmarcRecord || dmarcPolicy === 'none' || spfStatus === 'MISSING' || spfStatus === 'PERMISSIVE_PLUS_ALL') {
      emailSpoofRisk = 'HIGH';
    } else if (dmarcPolicy === 'quarantine' || spfStatus === 'SOFTFAIL') {
      emailSpoofRisk = 'MEDIUM';
    }

    if (!dmarcRecord || dmarcPolicy === 'none') {
      findings.push(FindingModel.normalize({
        id: 'DNS_DMARC_WEAK_OR_MISSING',
        title: !dmarcRecord
          ? `Missing DMARC Policy on ${domain} (Phishing Email Spoofing Risk)`
          : `Weak DMARC Policy (p=none) on ${domain} Does Not Block Spoofed Emails`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: SEVERITY_LEVELS.MEDIUM,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: domain,
        parameter: `_dmarc.${domain}`,
        evidence: dmarcRecord || 'No v=DMARC1 TXT record observed.',
        explanation: 'Without a DMARC policy set to p=quarantine or p=reject, attackers can send phishing emails pretending to come directly from this domain (CWE-290).',
        remediation: `Publish TXT record at _dmarc.${domain}: "v=DMARC1; p=reject; rua=mailto:security@${domain}; sp=reject; adkim=s; aspf=s".`,
        limitations: 'Evaluates public DNS TXT policy; mail receivers enforce policy based on domain alignment.',
        cwe: 'CWE-290',
        cvss: 5.3
      }));
    }

    if (!spfRecord || spfStatus === 'PERMISSIVE_PLUS_ALL') {
      findings.push(FindingModel.normalize({
        id: 'DNS_SPF_MISSING_OR_PERMISSIVE',
        title: spfStatus === 'PERMISSIVE_PLUS_ALL'
          ? `Dangerous "+all" SPF Record Allows Any Server to Spoof ${domain}`
          : `Missing SPF TXT Record on ${domain}`,
        category: FINDING_CATEGORIES.HEADERS,
        severity: spfStatus === 'PERMISSIVE_PLUS_ALL' ? SEVERITY_LEVELS.HIGH : SEVERITY_LEVELS.LOW,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: domain,
        parameter: domain,
        evidence: spfRecord || 'No v=spf1 TXT record found.',
        explanation: 'SPF authorizes which mail servers may send email for your domain. Missing SPF or "+all" weakens anti-phishing validation.',
        remediation: 'Publish a strict SPF TXT record ending in "-all" listing only authorized mail senders.',
        limitations: 'Public DNS TXT record inspection.',
        cwe: 'CWE-290',
        cvss: spfStatus === 'PERMISSIVE_PLUS_ALL' ? 6.5 : 0.0
      }));
    }

    if (!hasCaa) {
      findings.push(FindingModel.normalize({
        id: 'DNS_CAA_RECORD_MISSING',
        title: `Missing CAA DNS Record on ${domain}`,
        category: FINDING_CATEGORIES.TRANSPORT,
        severity: SEVERITY_LEVELS.INFO,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: domain,
        parameter: 'CAA',
        evidence: 'No DNS CAA (Certification Authority Authorization) record present.',
        explanation: 'Without a CAA record, any trusted Certificate Authority can issue TLS certificates for your domain.',
        remediation: `Add a DNS CAA record restricting issuance to your chosen CA (e.g., 0 issue "letsencrypt.org").`,
        limitations: 'Informational best-practice hardening control.',
        cwe: 'CWE-295',
        cvss: 0.0
      }));
    }

    return {
      domain,
      spf: { status: spfStatus, record: spfRecord },
      dmarc: { policy: dmarcPolicy, record: dmarcRecord },
      caa: { present: hasCaa, records: caaRecords },
      ctDomains,
      emailSpoofRisk,
      findings
    };
  }

  /**
   * Opt-in ONLY passive lookup via Cloudflare DoH and crt.sh Certificate Transparency logs.
   * Only runs when explicitly triggered by the user in the UI.
   * @param {string} domain
   * @returns {Promise<object>}
   */
  static async fetchOptInDnsAndCt(domain) {
    const cleanDomain = String(domain || '').trim().toLowerCase().replace(/:\d+$/, '');
    if (!cleanDomain || typeof fetch !== 'function') {
      return this.analyzeRecords(cleanDomain, {});
    }

    const queryDoh = async (name, type) => {
      try {
        const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = ctrl ? setTimeout(() => ctrl.abort(), 3500) : null;
        const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, {
          headers: { Accept: 'application/dns-json' },
          signal: ctrl ? ctrl.signal : undefined
        });
        if (timer) clearTimeout(timer);
        if (!res.ok) return [];
        const data = await res.json();
        return Array.isArray(data.Answer) ? data.Answer.map(a => String(a.data || '').replace(/^"|"$/g, '')) : [];
      } catch {
        return [];
      }
    };

    const queryCt = async (apex) => {
      try {
        const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = ctrl ? setTimeout(() => ctrl.abort(), 4000) : null;
        const res = await fetch(`https://crt.sh/?q=${encodeURIComponent('%.' + apex)}&output=json`, {
          signal: ctrl ? ctrl.signal : undefined
        });
        if (timer) clearTimeout(timer);
        if (!res.ok) return [];
        const rows = await res.json();
        if (!Array.isArray(rows)) return [];
        const names = new Set();
        rows.slice(0, 120).forEach(r => {
          String(r.name_value || '').split('\n').forEach(n => {
            const cleaned = n.trim().toLowerCase().replace(/^\*\./, '');
            if (cleaned && cleaned.endsWith(apex)) names.add(cleaned);
          });
        });
        return Array.from(names);
      } catch {
        return [];
      }
    };

    const [txtRecords, dmarcRecords, caaRecords, ctDomains] = await Promise.all([
      queryDoh(cleanDomain, 'TXT'),
      queryDoh(`_dmarc.${cleanDomain}`, 'TXT'),
      queryDoh(cleanDomain, 'CAA'),
      queryCt(cleanDomain)
    ]);

    return this.analyzeRecords(cleanDomain, { txtRecords, dmarcRecords, caaRecords, ctDomains });
  }
}
