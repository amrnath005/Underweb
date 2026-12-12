// tests/blast-deobf-dns.test.js
// Automated test suite for BlastRadiusCalculator, JsLexerDeobfuscator, and DnsSpoofAuditor.

import { BlastRadiusCalculator } from '../src/security/blast-radius-calculator.js';
import { JsLexerDeobfuscator } from '../src/security/js-lexer-deobfuscator.js';
import { JsAstAuditor } from '../src/security/js-ast-auditor.js';
import { DnsSpoofAuditor } from '../src/infrastructure/dns-spoof-auditor.js';

export function runBlastDeobfDnsTests(suite, assert) {
  suite('Blast-Radius Calculator, JS Lexer Deobfuscator & Passive DNS/CT Auditor', () => {
    // 1. BlastRadiusCalculator
    const highBlast = BlastRadiusCalculator.calculate(
      {
        baseline: { cspActive: false },
        storageAudit: {
          storageKeys: [{ storageType: 'localStorage', key: 'auth_token', isSensitive: true }],
          tokens: [{ source: 'localStorage' }]
        },
        hydrationAudit: {
          leakedPaths: [{ type: 'SECRET_KEY' }, { type: 'PII_DATA' }]
        },
        graphql: { stats: { mutationCount: 2 } },
        idorStudio: { stats: { mutatingCount: 1 } }
      },
      {},
      [{ name: 'connect.sid', httpOnly: false }]
    );
    assert(highBlast.riskTier === 'SEVERE', 'High exposure assigns SEVERE blast radius');
    assert(highBlast.counts.exposedCookies === 1, 'Counts 1 JS-readable session cookie');
    assert(highBlast.counts.exposedStorageSecrets === 1, 'Counts 1 exposed localStorage secret');
    assert(highBlast.counts.reachableMutations === 3, 'Counts 3 reachable mutations');
    assert(highBlast.impactBullets.length >= 4, 'Provides concrete impact breakdown bullets');

    const lowBlast = BlastRadiusCalculator.calculate(
      { baseline: { cspActive: true }, cspAnalysis: { resilienceScore: 85 } },
      {},
      [{ name: 'session_id', httpOnly: true }]
    );
    assert(lowBlast.riskTier === 'CONTAINED' && lowBlast.blastScore === 0, 'HttpOnly + Strict CSP yields CONTAINED blast radius');

    // 2. JsLexerDeobfuscator + JsAstAuditor Integration
    const obfCode = 'const ep = "/api/" + "v1/" + "admin"; const hexPath = "\\x2finternal\\x2fmetrics"; eval(atob("YWxlcnQoMSk="));';
    const deob = JsLexerDeobfuscator.deobfuscate(obfCode);
    assert(deob.foldedLiterals.includes('/api/v1/admin'), 'Folds concatenated path segments statically');
    assert(deob.decodedStrings.some(d => d.kind === 'ESCAPED_STRING' && d.value === '/internal/metrics'), 'Decodes hex-escaped route string');
    assert(deob.decodedStrings.some(d => d.kind === 'BASE64_ATOB' && d.value === 'alert(1)'), 'Decodes static atob payload safely');

    const jsAstRes = JsAstAuditor.analyze({
      url: 'https://target.com/',
      runtime: { inlineScripts: [obfCode] }
    });
    assert(jsAstRes.hiddenRoutes.includes('/api/v1/admin'), 'JsAstAuditor discovers concatenated /api/v1/admin hidden route');
    assert(jsAstRes.hiddenRoutes.includes('/internal/metrics'), 'JsAstAuditor discovers hex-decoded /internal/metrics route');

    // 3. DnsSpoofAuditor
    const weakDns = DnsSpoofAuditor.analyzeRecords('target.com', {
      txtRecords: ['v=spf1 +all'],
      dmarcRecords: [],
      caaRecords: [],
      ctDomains: ['dev.target.com', 'staging.target.com']
    });
    assert(weakDns.emailSpoofRisk === 'HIGH', 'Permissive SPF +all and missing DMARC marked HIGH email spoof risk');
    assert(weakDns.spf.status === 'PERMISSIVE_PLUS_ALL', 'Identifies +all SPF flaw');
    assert(weakDns.dmarc.policy === 'MISSING', 'Identifies missing DMARC policy');
    assert(weakDns.ctDomains.length === 2, 'Collects CT subdomains');
    assert(weakDns.findings.some(f => f.cwe === 'CWE-290'), 'Maps email spoof findings to CWE-290');

    const strongDns = DnsSpoofAuditor.analyzeRecords('secure.com', {
      txtRecords: ['v=spf1 include:_spf.example.com -all'],
      dmarcRecords: ['v=DMARC1; p=reject; rua=mailto:sec@secure.com'],
      caaRecords: ['0 issue "letsencrypt.org"'],
      ctDomains: []
    });
    assert(strongDns.emailSpoofRisk === 'LOW', 'Strict SPF -all + DMARC p=reject + CAA marked LOW spoof risk');
  });
}
