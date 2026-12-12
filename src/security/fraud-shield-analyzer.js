// src/security/fraud-shield-analyzer.js
// Pre-Attack Fraud, Phishing, Skimmer & Brand-Impersonation Early-Warning Engine.
// Operates 100% passively on client-side DOM, URL, form, and runtime telemetry to alert
// users BEFORE they submit credentials, payment details, or Web3 wallet signatures.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { DomainUtils } from '../utils/domain-utils.js';

export const FRAUD_RISK_LEVELS = {
  CRITICAL: 'CRITICAL',
  HIGH: 'HIGH',
  MEDIUM: 'MEDIUM',
  LOW: 'LOW',
  SAFE: 'SAFE'
};

const PROTECTED_BRANDS = [
  { brand: 'paypal', official: ['paypal.com', 'paypalobjects.com'] },
  { brand: 'google', official: ['google.com', 'googleapis.com', 'accounts.google.com', 'youtube.com'] },
  { brand: 'microsoft', official: ['microsoft.com', 'live.com', 'office.com', 'microsoftonline.com'] },
  { brand: 'apple', official: ['apple.com', 'icloud.com'] },
  { brand: 'amazon', official: ['amazon.com', 'aws.amazon.com'] },
  { brand: 'github', official: ['github.com', 'githubusercontent.com'] },
  { brand: 'metamask', official: ['metamask.io'] },
  { brand: 'coinbase', official: ['coinbase.com'] },
  { brand: 'binance', official: ['binance.com', 'binance.us'] },
  { brand: 'chase', official: ['chase.com'] },
  { brand: 'wellsfargo', official: ['wellsfargo.com'] },
  { brand: 'bankofamerica', official: ['bankofamerica.com'] },
  { brand: 'netflix', official: ['netflix.com'] },
  { brand: 'stripe', official: ['stripe.com'] },
  { brand: 'cloudflare', official: ['cloudflare.com'] },
  { brand: 'facebook', official: ['facebook.com', 'fb.com', 'meta.com'] },
  { brand: 'instagram', official: ['instagram.com'] },
  { brand: 'linkedin', official: ['linkedin.com'] }
];

const SUSPICIOUS_TLDS = new Set([
  'xyz', 'top', 'click', 'loan', 'work', 'gq', 'tk', 'ml', 'cf', 'ga', 'buzz', 'icu', 'cam', 'rest'
]);

const PHISHING_KEYWORDS = [
  'login', 'signin', 'verify', 'secure', 'update', 'confirm', 'wallet', 'claim', 'airdrop', 'support', 'billing', 'recover'
];

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

export class FraudShieldAnalyzer {
  /**
   * Analyze a session snapshot for pre-attack fraud, phishing, skimmer, and drainer indicators.
   * @param {object} sessionSnapshot
   * @returns {object} { riskLevel, riskScore, alerts, findings, stats }
   */
  static analyze(sessionSnapshot = {}) {
    const findings = [];
    const alerts = [];
    const targetUrl = sessionSnapshot.url || '';
    let hostname = '';
    let apexDomain = '';
    let protocol = '';

    try {
      const parsed = new URL(targetUrl);
      hostname = parsed.hostname.toLowerCase();
      protocol = parsed.protocol.toLowerCase();
      apexDomain = DomainUtils.getApexDomain(hostname);
    } catch {
      hostname = (sessionSnapshot.primaryDomain || '').toLowerCase();
      apexDomain = DomainUtils.getApexDomain(hostname);
    }

    const domMetrics = (sessionSnapshot.runtime && sessionSnapshot.runtime.domMetrics) || {};
    const fraudTelemetry = (sessionSnapshot.runtime && sessionSnapshot.runtime.fraudTelemetry) || {};
    const forms = Array.isArray(domMetrics.forms) ? domMetrics.forms : (Array.isArray(fraudTelemetry.forms) ? fraudTelemetry.forms : []);
    const beacons = Array.isArray(fraudTelemetry.beacons) ? fraudTelemetry.beacons : [];
    const sensitiveListeners = Array.isArray(fraudTelemetry.sensitiveInputListeners) ? fraudTelemetry.sensitiveInputListeners : [];
    const walletCalls = Array.isArray(fraudTelemetry.walletCalls) ? fraudTelemetry.walletCalls : [];

    const hasPasswordForm = forms.some(f => f.hasPassword) || !!fraudTelemetry.hasPasswordField;
    const hasPaymentForm = forms.some(f => f.hasPayment) || !!fraudTelemetry.hasPaymentField;

    let riskScore = 0;

    // 1. IDN Homograph / Punycode Detection
    if (hostname.includes('xn--') || /[^\x00-\x7F]/.test(hostname)) {
      const severity = (hasPasswordForm || hasPaymentForm) ? SEVERITY_LEVELS.CRITICAL : SEVERITY_LEVELS.HIGH;
      riskScore += (hasPasswordForm || hasPaymentForm) ? 45 : 30;
      const alertMsg = `Potential IDN Homograph / Punycode lookalike domain detected (${hostname}). Verify domain authenticity before entering data.`;
      alerts.push({ level: severity, type: 'HOMOGRAPH_DOMAIN', message: alertMsg });

      findings.push(FindingModel.normalize({
        id: 'FRAUD_HOMOGRAPH_PUNYCODE_DOMAIN',
        title: `Potential IDN Homograph / Punycode Lookalike Domain (${hostname})`,
        category: FINDING_CATEGORIES.FRAUD_SHIELD || 'FRAUD_SHIELD',
        severity,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl || hostname,
        parameter: hostname,
        evidence: `Hostname "${hostname}" contains Punycode ("xn--") or non-ASCII confusable characters${hasPasswordForm ? ' alongside a password input form' : ''}.`,
        explanation: 'Attackers register Internationalized Domain Names (IDNs) with visually identical Unicode characters (e.g., Cyrillic "а" instead of Latin "a") to impersonate trusted brands and harvest credentials.',
        remediation: 'Verify the exact ASCII/Punycode domain in the address bar and never enter credentials or approve transactions on unverified lookalike domains.',
        limitations: 'Passive domain encoding heuristic; legitimate international domains may also use Punycode.',
        cwe: 'CWE-1007',
        cvss: severity === SEVERITY_LEVELS.CRITICAL ? 8.1 : 6.5
      }));
    }

    // 2. Brand Impersonation & Typosquatting Check
    if (hostname && apexDomain) {
      const sld = apexDomain.split('.')[0] || '';
      const sldTokens = sld.split('-').filter(Boolean);
      const tld = apexDomain.split('.').slice(1).join('.');
      const isSuspiciousTld = SUSPICIOUS_TLDS.has(tld);
      const hasPhishKeyword = PHISHING_KEYWORDS.some(kw => hostname.includes(kw));

      const normalizeLeet = (str) => str.replace(/1/g, 'l').replace(/0/g, 'o').replace(/3/g, 'e').replace(/5/g, 's');

      for (const entry of PROTECTED_BRANDS) {
        const isOfficial = entry.official.some(off => apexDomain === off || hostname.endsWith(`.${off}`));
        if (isOfficial) continue;

        const containsBrand = hostname.includes(entry.brand) || normalizeLeet(hostname).includes(entry.brand);
        let minDist = levenshtein(sld, entry.brand);
        for (const tok of sldTokens) {
          if (tok.length >= 4) {
            minDist = Math.min(minDist, levenshtein(tok, entry.brand), levenshtein(normalizeLeet(tok), entry.brand));
          }
        }
        const isTyposquat = minDist <= 2 && sldTokens.some(t => t.length >= 4 && Math.abs(t.length - entry.brand.length) <= 2);

        if ((containsBrand && (hasPhishKeyword || isSuspiciousTld || hasPasswordForm || hasPaymentForm)) || isTyposquat) {
          const severity = (hasPasswordForm || hasPaymentForm || walletCalls.length > 0)
            ? SEVERITY_LEVELS.CRITICAL
            : SEVERITY_LEVELS.HIGH;
          riskScore += severity === SEVERITY_LEVELS.CRITICAL ? 50 : 35;

          const reason = isTyposquat
            ? `Typosquatted domain "${apexDomain}" closely resembles "${entry.brand}" (edit distance ${minDist}).`
            : `Domain "${hostname}" embeds brand keyword "${entry.brand}" outside official domains (${entry.official.join(', ')}).`;

          alerts.push({
            level: severity,
            type: 'BRAND_IMPERSONATION',
            message: `Possible ${entry.brand.toUpperCase()} impersonation detected on ${hostname}. Do NOT enter passwords or recovery phrases.`
          });

          findings.push(FindingModel.normalize({
            id: `FRAUD_BRAND_IMPERSONATION_${entry.brand.toUpperCase()}`,
            title: `Suspected Brand Impersonation / Typosquatting (${entry.brand} on ${apexDomain})`,
            category: FINDING_CATEGORIES.FRAUD_SHIELD || 'FRAUD_SHIELD',
            severity,
            confidence: isTyposquat ? CONFIDENCE_LEVELS.HIGH : CONFIDENCE_LEVELS.MEDIUM,
            verificationStatus: VERIFICATION_STATUS.OBSERVED,
            affectedUrl: targetUrl || hostname,
            parameter: apexDomain,
            evidence: `${reason}${hasPasswordForm ? ' Page actively renders a password login form.' : ''}`,
            explanation: 'Phishing kits frequently host cloned login or wallet pages on typosquatted domains or domains combining a trusted brand name with words like "login", "verify", or "secure".',
            remediation: `Navigate directly to the official domain (${entry.official[0]}) via a trusted bookmark instead of following links.`,
            limitations: 'Heuristic brand-similarity check; fan sites or legitimate third-party integrations may occasionally reference brand names.',
            cwe: 'CWE-451',
            cvss: severity === SEVERITY_LEVELS.CRITICAL ? 8.8 : 7.1
          }));
          break;
        }
      }
    }

    // 3. Cross-Origin or Insecure Credential Form Harvesting
    for (const form of forms) {
      if (!form) continue;
      const isSensitiveForm = !!(form.hasPassword || form.hasPayment);
      if (!isSensitiveForm || !form.action) continue;

      let actionUrl;
      try {
        actionUrl = new URL(form.action, targetUrl || 'https://localhost');
      } catch {
        continue;
      }

      const actionApex = DomainUtils.getApexDomain(actionUrl.hostname);
      const isCrossOriginSubmit = apexDomain && actionApex && actionApex !== apexDomain;
      const isInsecureHttpSubmit = actionUrl.protocol === 'http:' && protocol === 'https:';

      if (isCrossOriginSubmit || isInsecureHttpSubmit) {
        riskScore += 45;
        const issueType = isInsecureHttpSubmit ? 'cleartext HTTP endpoint' : `external domain "${actionUrl.hostname}"`;
        alerts.push({
          level: FRAUD_RISK_LEVELS.CRITICAL,
          type: 'CREDENTIAL_HARVEST_FORM',
          message: `DANGER: Sensitive login/payment form submits data to ${issueType}!`
        });

        findings.push(FindingModel.normalize({
          id: `FRAUD_FORM_EXFIL_${actionApex.replace(/[^A-Za-z0-9]/g, '_').toUpperCase()}`,
          title: `Sensitive Form Submits Credentials to ${isInsecureHttpSubmit ? 'Cleartext HTTP' : 'External Domain'} (${actionUrl.hostname})`,
          category: FINDING_CATEGORIES.FRAUD_SHIELD || 'FRAUD_SHIELD',
          severity: SEVERITY_LEVELS.CRITICAL,
          confidence: CONFIDENCE_LEVELS.HIGH,
          verificationStatus: VERIFICATION_STATUS.OBSERVED,
          affectedUrl: targetUrl || hostname,
          parameter: form.action,
          evidence: `Form containing ${form.hasPassword ? 'password' : 'payment'} fields has action="${form.action}" (target apex: ${actionApex}, page apex: ${apexDomain || 'unknown'}).`,
          explanation: 'A sensitive form configured to transmit credentials or payment card data to an unrelated third-party domain or unencrypted HTTP endpoint is a strong indicator of credential harvesting or form hijacking.',
          remediation: 'Do not submit credentials on this page. Ensure legitimate applications submit authentication forms strictly to same-origin HTTPS endpoints.',
          limitations: 'Observed from DOM form action attribute; legitimate SSO/payment gateways may use dedicated domains (verify destination carefully).',
          cwe: isInsecureHttpSubmit ? 'CWE-319' : 'CWE-200',
          cvss: 8.6
        }));
      }
    }

    // 4. Magecart / Payment Skimmer & Beacon Exfiltration Behavior
    const thirdPartyBeacons = beacons.filter(b => {
      try {
        const bApex = DomainUtils.getApexDomain(new URL(b.url, targetUrl || 'https://localhost').hostname);
        return apexDomain && bApex && bApex !== apexDomain;
      } catch {
        return false;
      }
    });

    if ((hasPaymentForm || hasPasswordForm) && (thirdPartyBeacons.length > 0 || sensitiveListeners.length > 0)) {
      const hasBoth = thirdPartyBeacons.length > 0 && sensitiveListeners.length > 0;
      const severity = hasBoth ? SEVERITY_LEVELS.CRITICAL : SEVERITY_LEVELS.HIGH;
      riskScore += hasBoth ? 40 : 25;

      alerts.push({
        level: severity,
        type: 'SKIMMER_BEHAVIOR',
        message: `Suspicious keystroke/input monitoring (${sensitiveListeners.length} listeners) or third-party beacon exfiltration (${thirdPartyBeacons.length}) on sensitive form page.`
      });

      findings.push(FindingModel.normalize({
        id: 'FRAUD_BEHAVIORAL_SKIMMER_TELEMETRY',
        title: 'Suspicious Input Monitoring & Third-Party Beacon on Sensitive Form (Skimmer Indicator)',
        category: FINDING_CATEGORIES.FRAUD_SHIELD || 'FRAUD_SHIELD',
        severity,
        confidence: hasBoth ? CONFIDENCE_LEVELS.HIGH : CONFIDENCE_LEVELS.MEDIUM,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl || hostname,
        parameter: thirdPartyBeacons[0]?.url || 'input-listener',
        evidence: `Observed ${sensitiveListeners.length} dynamic input/change listeners on sensitive fields and ${thirdPartyBeacons.length} third-party sendBeacon dispatches.`,
        explanation: 'Magecart-style web skimmers attach JavaScript listeners to password or payment inputs and exfiltrate typed values asynchronously via navigator.sendBeacon or fetch.',
        remediation: 'Audit all third-party scripts with Subresource Integrity (SRI) and strict Content-Security-Policy connect-src directives.',
        limitations: 'Behavioral telemetry observation; legitimate analytics or fraud-prevention SDKs may also monitor non-sensitive input events.',
        cwe: 'CWE-506',
        cvss: hasBoth ? 8.4 : 6.8
      }));
    }

    // 5. Web3 Wallet Drainer / Blind Signing Heuristics
    const riskyWalletCalls = walletCalls.filter(w =>
      /eth_sign$|eth_sendTransaction|setApprovalForAll|permit/i.test(w.method || '')
    );
    if (riskyWalletCalls.length > 0) {
      const hasBlindSign = riskyWalletCalls.some(w => /^eth_sign$/i.test(w.method || ''));
      const severity = hasBlindSign ? SEVERITY_LEVELS.CRITICAL : SEVERITY_LEVELS.HIGH;
      riskScore += hasBlindSign ? 40 : 20;

      alerts.push({
        level: severity,
        type: 'WALLET_DRAINER_RISK',
        message: hasBlindSign
          ? 'CRITICAL: Site invoked deprecated blind-signing method "eth_sign" — common crypto-drainer technique!'
          : `Site invoked high-privilege Web3 transaction/approval method (${riskyWalletCalls[0].method}). Verify contract details carefully.`
      });

      findings.push(FindingModel.normalize({
        id: `FRAUD_WEB3_RISKY_RPC_${hasBlindSign ? 'ETH_SIGN' : 'APPROVAL'}`,
        title: hasBlindSign
          ? 'Deprecated Blind-Signing Web3 Call Detected (eth_sign Drainer Risk)'
          : 'High-Privilege Web3 Token Approval / Transaction Request Observed',
        category: FINDING_CATEGORIES.FRAUD_SHIELD || 'FRAUD_SHIELD',
        severity,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl || hostname,
        parameter: riskyWalletCalls[0].method,
        evidence: `Observed ${riskyWalletCalls.length} sensitive Web3 RPC invocation(s): ${riskyWalletCalls.map(w => w.method).join(', ')}.`,
        explanation: 'Crypto-drainer kits abuse legacy eth_sign blind signatures or unlimited ERC-20/721 setApprovalForAll/permit approvals to transfer assets without clear user visibility.',
        remediation: 'Reject eth_sign blind signature requests and verify spender addresses and token allowances before signing any Web3 prompt.',
        limitations: 'Passive RPC call observation; legitimate dApps also request standard token approvals.',
        cwe: 'CWE-284',
        cvss: hasBlindSign ? 8.5 : 6.5
      }));
    }

    const boundedScore = Math.min(100, riskScore);
    let riskLevel = FRAUD_RISK_LEVELS.SAFE;
    if (boundedScore >= 60 || alerts.some(a => a.level === FRAUD_RISK_LEVELS.CRITICAL)) {
      riskLevel = FRAUD_RISK_LEVELS.CRITICAL;
    } else if (boundedScore >= 30 || alerts.some(a => a.level === FRAUD_RISK_LEVELS.HIGH)) {
      riskLevel = FRAUD_RISK_LEVELS.HIGH;
    } else if (boundedScore > 0) {
      riskLevel = FRAUD_RISK_LEVELS.MEDIUM;
    }

    return {
      riskLevel,
      riskScore: boundedScore,
      alerts,
      findings,
      stats: {
        alertsCount: alerts.length,
        formsInspected: forms.length,
        hasPasswordForm,
        hasPaymentForm,
        thirdPartyBeaconsCount: thirdPartyBeacons.length,
        sensitiveListenersCount: sensitiveListeners.length,
        walletCallsCount: riskyWalletCalls.length
      }
    };
  }
}
