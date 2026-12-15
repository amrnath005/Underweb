// tests/recon-5x5.test.js
// Tests OriginReconAggregator (cross-page origin persistence), BundleStreamScanner (full multi-MB scan),
// Cross-Tab Passive IdorDiffStudio comparison, false-positive guard calibration, CSP violations,
// and Next.js Middleware / Cloudflare / Supabase RLS hardening packs.

import fs from 'fs';
import { SessionManager } from '../src/background/session-manager.js';
import { BundleStreamScanner } from '../src/security/bundle-stream-scanner.js';
import { JsAstAuditor } from '../src/security/js-ast-auditor.js';
import { DomNavigationAuditor } from '../src/security/dom-navigation-auditor.js';
import { IdorDiffStudio } from '../src/security/idor-diff-studio.js';
import { HardeningPackGenerator } from '../src/security/hardening-pack-generator.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';

export function runRecon5x5Tests(suite, assert) {
  suite('5/5 Passive Recon Accumulation, Stream Scanner, Cross-Tab Diff & Stack Packs', () => {
    // 1. Multi-page origin continuity on same apex (prevents navigation resets wiping APIs/headers)
    const sm = new SessionManager();
    const s1 = sm.getOrCreate(501, 'https://app.example.com/work');
    s1.security.headers = { 'content-security-policy': "default-src 'self'" };
    s1.recordRequest({ requestId: 'api_1', url: 'https://app.example.com/api/v1/projects', method: 'GET', type: 'fetch' });
    s1.runtime.apis = [{ url: 'https://app.example.com/api/v1/projects', method: 'GET', response: '{"ok":true}' }];
    s1.runtime.cspViolations = [{ violatedDirective: 'script-src', blockedURI: 'https://cdn.blocked.example/x.js' }];

    sm.resetTab(501, 'https://app.example.com/pricing');
    const s2 = sm.get(501);
    assert(s2.requests.some(r => r.url.includes('/api/v1/projects')), 'Preserves prior same-origin requests across page navigation');
    assert(s2.runtime.apis.length === 1 && s2.runtime.visitedPaths.length === 2, 'Accumulates visited paths and APIs across navigations');
    assert(s2.security.headers['content-security-policy'] === "default-src 'self'", 'Carries over baseline headers across same-origin navigation');

    // Cross-site navigation still isolates completely cleanly
    sm.resetTab(501, 'https://unrelated-other.org/');
    const s3 = sm.get(501);
    assert(s3.requests.length === 0, 'Clears prior session cleanly on cross-origin navigation');

    // 2. BundleStreamScanner finds deep routes past 150KB without storing giant strings
    const deepPadding = 'a'.repeat(200000);
    const bigBundle = `${deepPadding} const route = "/internal/vault-admin"; /* jQuery v3.4.1 */ //# sourceMappingURL=app.js.map`;
    const art = BundleStreamScanner.scanChunk('https://app.example.com/static/chunk.js', bigBundle);
    assert(art.routes.includes('/internal/vault-admin'), 'BundleStreamScanner extracts routes past 150KB boundary');
    assert(art.dependencyBanners.some(b => b.library === 'jQuery' && b.version === '3.4.1'), 'Extracts deep dependency banner past 150KB');
    assert(art.sourceMappingUrl === 'app.js.map', 'Extracts trailing sourceMappingURL past 150KB');

    const astWithArtifact = JsAstAuditor.analyze({
      url: 'https://app.example.com/',
      runtime: { bundleArtifacts: [art] }
    });
    assert(astWithArtifact.hiddenRoutes.includes('/internal/vault-admin'), 'JsAstAuditor ingests deep routes from bundleArtifacts');

    // 3. DomNavigationAuditor false-positive suppression on guarded relative redirects
    const safeRedirectAudit = DomNavigationAuditor.audit({
      url: 'https://app.example.com/',
      runtime: {
        inlineScripts: [
          'const next = new URLSearchParams(location.search).get("next"); if (next && next.startsWith("/") && !next.startsWith("//")) location.href = next;'
        ]
      }
    });
    assert(safeRedirectAudit.redirectVectors.length === 0, 'Suppresses false-positive when relative-path redirect guard is present');

    // 4. Cross-tab passive IdorDiffStudio snapshot comparison
    const crossDiff = IdorDiffStudio.compareRecordedTabSnapshots(
      { runtime: { apis: [{ url: 'https://app.example.com/api/profile?id=1', method: 'GET', status: 200, response: '{"id":1,"email":"a@b.com"}' }] } },
      { runtime: { apis: [{ url: 'https://app.example.com/api/profile?id=2', method: 'GET', status: 200, response: '{"id":2,"email":"b@b.com"}' }] } }
    );
    assert(crossDiff.comparedCount === 1 && crossDiff.findings.some(f => f.cwe === 'CWE-639'), 'Passively compares shared endpoints across two captured snapshots');

    // 5. Next.js Middleware, Cloudflare & Supabase RLS Hardening Packs
    const nextMw = HardeningPackGenerator.generate({ baasSurface: { backends: [{ endpoint: 'https://xyz.supabase.co' }] } }, [], 'nextjs-middleware');
    assert(nextMw.filename === 'middleware.ts' && nextMw.content.includes('crypto.randomUUID()') && nextMw.content.includes('https://xyz.supabase.co'), 'Generates Next.js nonce middleware.ts with BaaS connect-src');
    const cfPack = HardeningPackGenerator.generate({}, [], 'cloudflare');
    const supaPack = HardeningPackGenerator.generate({}, [], 'supabase-rls');
    assert(cfPack.filename === 'cloudflare-security-headers.txt' && supaPack.content.includes('ROW LEVEL SECURITY'), 'Generates Cloudflare & Supabase RLS hardening templates');

    // 6. SecurityAnalyzer carries CSP violations & Bundle Artifacts + Manifest check
    const secWithViolations = SecurityAnalyzer.analyze({
      url: 'https://app.example.com/',
      primaryDomain: 'app.example.com',
      runtime: { cspViolations: [{ violatedDirective: 'script-src', blockedURI: 'https://evil.example/a.js' }], bundleArtifacts: [art] }
    });
    assert(secWithViolations.cspViolations.length === 1 && secWithViolations.bundleArtifactsCount === 1, 'Exposes cspViolations and bundleArtifactsCount on SecurityAnalyzer');

    const manifest = JSON.parse(fs.readFileSync('manifest.json', 'utf8'));
    assert(manifest.manifest_version === 3 && manifest.permissions.includes('scripting'), 'Manifest V3 retains scripting permission for CSP-safe MAIN-world telemetry');
  });
}
