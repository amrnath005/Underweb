// tests/v2-hardening-privacy-diff.test.js
// Automated test suite for HardeningPackGenerator, FingerprintingAuditor,
// MediaHygieneAuditor (redacted), Expanded CVEs, and SessionDiffEngine.

import { HardeningPackGenerator } from '../src/security/hardening-pack-generator.js';
import { FingerprintingAuditor } from '../src/privacy/fingerprinting-auditor.js';
import { MediaHygieneAuditor } from '../src/security/media-hygiene-auditor.js';
import { DependencyAuditor } from '../src/security/dependency-auditor.js';
import { SessionDiffEngine } from '../src/security/session-diff-engine.js';

export function runV2HardeningPrivacyDiffTests(suite, assert) {
  suite('Hardening Pack, Fingerprinting, Redacted Media Hygiene, Modern CVEs & Session Diff', () => {
    // 1. HardeningPackGenerator
    const mockReport = {
      baseline: { cspActive: false, hstsActive: false, clickjackingProtected: false, nosniffActive: false, referrerPolicyActive: null },
      isolationMatrix: { isolation: { coop: null, coep: null, corp: null } },
      swCacheAudit: { stats: { cacheDeceptionRiskCount: 1 } }
    };
    const nextPack = HardeningPackGenerator.generate(mockReport, [{ name: 'Next.js' }]);
    assert(nextPack.platform === 'Next.js' && nextPack.filename === 'next.config.js', 'Auto-selects Next.js config when Next.js detected');
    assert(nextPack.content.includes('Content-Security-Policy'), 'Next.js pack includes missing CSP');
    assert(nextPack.content.includes('Cross-Origin-Opener-Policy'), 'Next.js pack includes COOP');

    const vercelPack = HardeningPackGenerator.generate(mockReport, [{ name: 'Vercel' }]);
    assert(vercelPack.filename === 'vercel.json' && vercelPack.content.includes('"headers"'), 'Generates valid Vercel vercel.json');

    const nginxPack = HardeningPackGenerator.generate(mockReport, [], 'nginx');
    assert(nginxPack.filename === 'underweb-security-headers.conf' && nginxPack.content.includes('add_header'), 'Generates Nginx add_header block');

    // 2. FingerprintingAuditor
    const fpReport = FingerprintingAuditor.audit({
      url: 'https://tracker-test.com/',
      runtime: {
        fingerprintingEvents: [
          { vector: 'CANVAS_READOUT', detail: 'toDataURL' },
          { vector: 'WEBGL_GPU_PROBE', detail: 'UNMASKED_RENDERER_WEBGL' },
          { vector: 'AUDIO_FINGERPRINT', detail: 'AudioContext.createOscillator' }
        ]
      }
    });
    assert(fpReport.riskLevel === 'HIGH', 'Flags 3 fingerprinting vectors as HIGH risk');
    assert(fpReport.findings.some(f => f.cwe === 'CWE-359'), 'Maps covert fingerprinting to CWE-359');

    // 3. MediaHygieneAuditor (Strictly Defensive & Redacted)
    const secretQueryToken = 'SECRET_SIGNATURE_TOKEN_DO_NOT_LEAK_999';
    const mediaReport = MediaHygieneAuditor.audit({
      url: 'https://courses.example.com/lesson/1',
      requests: [
        {
          url: `https://cdn.example.com/courses/101/playlist.m3u8?X-Amz-Signature=${secretQueryToken}&X-Amz-Expires=86400&X-Amz-Credential=AKIATEST&X-Amz-Date=20261211T000000Z`,
          responseHeaders: {
            'content-type': 'application/vnd.apple.mpegurl',
            'cache-control': 'public, max-age=3600',
            'access-control-allow-origin': '*'
          }
        }
      ],
      runtime: {
        hydrationStates: {
          __NEXT_DATA__: { props: { isSubscribed: false } }
        }
      }
    });
    const serializedOutput = JSON.stringify(mediaReport);
    assert(!serializedOutput.includes(secretQueryToken), 'Strictly redacts signed URL tokens/queries from MediaHygiene output');
    assert(mediaReport.stats.cacheExposureCount === 1, 'Detects public Cache-Control on media route');
    assert(mediaReport.stats.longTtlCount === 1, 'Detects excessive signed URL TTL (> 900s)');
    assert(mediaReport.stats.clientEntitlementCount === 1, 'Detects client-side subscription flag in hydration state');
    assert(mediaReport.findings.some(f => f.cwe === 'CWE-602'), 'Maps client entitlement flag to CWE-602');

    // 4. Expanded Modern CVE Advisories
    const modernDeps = [
      { id: 'dompurify', name: 'DOMPurify', version: '3.2.0' },
      { id: 'axios', name: 'Axios', version: '1.7.9' },
      { id: 'handlebars', name: 'Handlebars', version: '4.7.6' },
      { id: 'marked', name: 'Marked', version: '4.0.8' },
      { id: 'nextjs', name: 'Next.js', version: '14.2.20' }
    ];
    const cveFindings = DependencyAuditor.audit(modernDeps);
    assert(cveFindings.some(f => f.cve === 'CVE-2026-0540'), 'Flags vulnerable DOMPurify v3.2.0');
    assert(cveFindings.some(f => f.cve === 'CVE-2025-27152'), 'Flags vulnerable Axios v1.7.9');
    assert(cveFindings.some(f => f.cve === 'CVE-2021-23383'), 'Flags vulnerable Handlebars v4.7.6');
    assert(cveFindings.some(f => f.cve === 'CVE-2022-21680'), 'Flags vulnerable Marked v4.0.8');
    assert(cveFindings.some(f => f.cve === 'CVE-2025-29927'), 'Flags vulnerable Next.js v14.2.20');

    // 5. SessionDiffEngine Regression Check
    const baseSess = {
      url: 'https://app.example.com/',
      primaryDomain: 'app.example.com',
      stats: { totalRequests: 10 },
      thirdPartyDomains: ['cdn.example.com'],
      requests: [{ url: 'https://app.example.com/', type: 'main_frame', status: 200, responseHeaders: { 'strict-transport-security': 'max-age=31536000', 'content-security-policy': "default-src 'self'", 'x-content-type-options': 'nosniff', 'x-frame-options': 'SAMEORIGIN' } }]
    };
    const currSess = {
      url: 'https://app.example.com/',
      primaryDomain: 'app.example.com',
      stats: { totalRequests: 15 },
      thirdPartyDomains: ['cdn.example.com', 'evil-tracker.io'],
      requests: [{ url: 'https://app.example.com/', type: 'main_frame', status: 200, responseHeaders: { 'content-type': 'text/html' } }]
    };
    const diff = SessionDiffEngine.compare(currSess, baseSess);
    assert(diff.status === 'REGRESSION_DETECTED', 'SessionDiffEngine flags dropped security headers as REGRESSION_DETECTED');
    assert(diff.scoreDelta < 0, 'Score delta is negative when controls regress');
    assert(diff.newThirdPartyDomains.includes('evil-tracker.io'), 'Identifies newly added third-party domain');
  });
}
