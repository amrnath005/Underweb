// tests/fraud-shield.test.js
// Automated test suite for Pre-Attack Fraud & Phishing Early-Warning Shield (Panel 14).

import { FraudShieldAnalyzer, FRAUD_RISK_LEVELS } from '../src/security/fraud-shield-analyzer.js';

export function runFraudShieldTests(suite, assert) {
  suite('Pre-Attack Fraud & Phishing Early-Warning Shield (Panel 14)', () => {
    // 1. Safe Official Domain
    const safeReport = FraudShieldAnalyzer.analyze({
      url: 'https://accounts.google.com/signin',
      runtime: {
        domMetrics: {
          forms: [{ action: 'https://accounts.google.com/auth', method: 'POST', hasPassword: true, hasPayment: false }]
        }
      }
    });
    assert(safeReport.riskLevel === FRAUD_RISK_LEVELS.SAFE, 'Official google.com login is marked SAFE');
    assert(safeReport.alerts.length === 0, 'No false-positive alerts on official domain');

    // 2. Punycode / Homograph Domain with Password Form
    const homographReport = FraudShieldAnalyzer.analyze({
      url: 'https://xn--pypal-4ve.com/login',
      runtime: {
        domMetrics: {
          forms: [{ action: 'https://xn--pypal-4ve.com/submit', method: 'POST', hasPassword: true, hasPayment: false }]
        }
      }
    });
    assert(homographReport.riskLevel === FRAUD_RISK_LEVELS.CRITICAL, 'Homograph domain with password form is CRITICAL');
    assert(homographReport.alerts.some(a => a.type === 'HOMOGRAPH_DOMAIN'), 'Emits HOMOGRAPH_DOMAIN alert');
    assert(homographReport.findings.some(f => f.cwe === 'CWE-1007'), 'Maps homograph finding to CWE-1007');

    // 3. Typosquatted Brand + Cross-Origin Credential Harvesting
    const phishReport = FraudShieldAnalyzer.analyze({
      url: 'https://paypa1-secure-login.xyz/signin',
      runtime: {
        domMetrics: {
          forms: [{ action: 'https://evil-collector.top/steal', method: 'POST', hasPassword: true, hasPayment: false }]
        }
      }
    });
    assert(phishReport.riskLevel === FRAUD_RISK_LEVELS.CRITICAL, 'Typosquatted brand + cross-origin form is CRITICAL');
    assert(phishReport.alerts.some(a => a.type === 'BRAND_IMPERSONATION'), 'Detects brand impersonation');
    assert(phishReport.alerts.some(a => a.type === 'CREDENTIAL_HARVEST_FORM'), 'Detects cross-origin credential harvest form');

    // 4. Magecart Skimmer / Third-Party Beacon Telemetry
    const skimmerReport = FraudShieldAnalyzer.analyze({
      url: 'https://shop.example.com/checkout',
      runtime: {
        domMetrics: {
          forms: [{ action: 'https://shop.example.com/pay', method: 'POST', hasPassword: false, hasPayment: true }]
        },
        fraudTelemetry: {
          beacons: [{ url: 'https://exfil-skimmer.io/collect' }],
          sensitiveInputListeners: [{ eventType: 'input', fieldType: 'text', fieldName: 'cardnumber' }],
          walletCalls: []
        }
      }
    });
    assert(skimmerReport.riskLevel === FRAUD_RISK_LEVELS.CRITICAL, 'Payment form with input listener + 3rd-party beacon is CRITICAL');
    assert(skimmerReport.alerts.some(a => a.type === 'SKIMMER_BEHAVIOR'), 'Emits SKIMMER_BEHAVIOR alert');

    // 5. Web3 Blind Signing (eth_sign) Drainer Detection
    const drainerReport = FraudShieldAnalyzer.analyze({
      url: 'https://airdrop-claim.io/',
      runtime: {
        fraudTelemetry: {
          beacons: [],
          sensitiveInputListeners: [],
          walletCalls: [{ method: 'eth_sign' }]
        }
      }
    });
    assert(drainerReport.riskLevel === FRAUD_RISK_LEVELS.CRITICAL, 'Deprecated eth_sign blind-signing triggers CRITICAL');
    assert(drainerReport.alerts.some(a => a.type === 'WALLET_DRAINER_RISK'), 'Emits WALLET_DRAINER_RISK alert');

    // 6. 7-Property Finding Contract Conformance
    const sampleFinding = phishReport.findings[0];
    assert(sampleFinding && typeof sampleFinding.title === 'string', 'Finding has title');
    assert(typeof sampleFinding.severity === 'string', 'Finding has severity');
    assert(typeof sampleFinding.evidence === 'string', 'Finding has evidence');
    assert(typeof sampleFinding.confidence === 'string', 'Finding has confidence');
    assert(typeof sampleFinding.explanation === 'string', 'Finding has explanation');
    assert(typeof sampleFinding.remediation === 'string', 'Finding has remediation');
    assert(typeof sampleFinding.limitations === 'string', 'Finding has limitations');
  });
}
