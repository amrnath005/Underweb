// tests/devqa-lazychunks.test.js
// Automated QA Suite 50:
// - Dynamic import() lazy chunk extraction & strictly same-origin URL resolution
// - Localhost-only Pre-Production Dev QA verification checks (headers, untrusted CORS echo, alphanumeric canary reflection)

import { BundleStreamScanner } from '../src/security/bundle-stream-scanner.js';
import { MessageRouter } from '../src/background/message-router.js';
import { JsAstAuditor } from '../src/security/js-ast-auditor.js';
import { LocalLabMode } from '../src/security/local-lab-mode.js';
import { ActiveVerificationInterface } from '../src/security/active-verifier.js';

export function runDevQaLazyChunkTests(suite, assert) {
  suite('Suite 50a: Dynamic import() Lazy Chunk Discovery & Same-Origin Resolution', () => {
    const bundleCode = `
      const routes = {
        admin: () => import("./chunks/admin-settings.js"),
        external: () => import("https://cdn.thirdparty.example/bad.js"),
        nextMod: "/_next/static/chunks/billing-panel.js"
      };
    `;
    const scanned = BundleStreamScanner.scanChunk('https://app.target.local/static/app.js', bundleCode);
    assert(Array.isArray(scanned.lazyChunks) && scanned.lazyChunks.length >= 2, 'Extracts lazy import() and chunk manifest paths');
    assert(scanned.lazyChunks.includes('./chunks/admin-settings.js'), 'Extracts relative dynamic import chunk path');
    assert(scanned.lazyChunks.includes('/_next/static/chunks/billing-panel.js'), 'Extracts static Next chunk manifest path');

    const resolved = MessageRouter.resolveLazyChunkUrls(
      ['./chunks/admin-settings.js', '/_next/static/chunks/billing-panel.js', 'https://evil.example/payload.js'],
      'https://app.target.local/static/app.js',
      'https://app.target.local'
    );
    assert(resolved.includes('https://app.target.local/static/chunks/admin-settings.js'), 'Resolves relative lazy chunk against base script URL');
    assert(resolved.includes('https://app.target.local/_next/static/chunks/billing-panel.js'), 'Resolves root-relative lazy chunk on page origin');
    assert(!resolved.some(u => u.includes('evil.example')), 'Rejects third-party origins strictly');

    const astAudit = JsAstAuditor.analyze({
      url: 'https://app.target.local',
      runtime: { inlineScripts: [bundleCode] }
    });
    assert((astAudit.lazyChunks || []).length >= 2 && astAudit.stats.lazyChunksCount >= 2, 'JsAstAuditor surfaces lazyChunks count cleanly');
  });
}

export async function runDevQaAsyncTests(suite, assert) {
  const results = [];

  // Rejects external third-party origin
  const remoteVerifier = new ActiveVerificationInterface({ enabled: true, authorizationToken: 'dev-qa-token' });
  const externalBlock = await LocalLabMode.runPreProductionDevQa('https://production.example.com', remoteVerifier);
  results.push({ ok: externalBlock.executed === false, msg: 'Blocks Pre-Prod Dev QA on external production origin even with token' });

  // Succeeds on loopback localhost with mock fetch verifying header/CORS/alphanumeric canary QA
  const mockFetch = async (url, opts = {}) => {
    const reqOrigin = opts.headers && opts.headers.Origin;
    if (reqOrigin) {
      return {
        status: 200,
        headers: {
          'access-control-allow-origin': reqOrigin,
          'access-control-allow-credentials': 'true'
        },
        text: async () => '{}'
      };
    }
    if (url.includes('UNDERWEB_CANARY_')) {
      const u = new URL(url);
      const val = u.searchParams.get('q') || '';
      return {
        status: 200,
        headers: { 'content-type': 'text/html' },
        text: async () => `<html><body>Echo: ${val}</body></html>`
      };
    }
    return {
      status: 200,
      headers: { 'x-content-type-options': 'nosniff' },
      text: async () => 'ok'
    };
  };

  const qaRes = await LocalLabMode.runPreProductionDevQa('http://127.0.0.1:5173', remoteVerifier, { canaryParam: 'q' }, mockFetch);
  const hdrChk = qaRes.checks.find(c => c.id === 'HEADER_BASELINE_QA');
  const corsChk = qaRes.checks.find(c => c.id === 'CORS_ECHO_QA');
  const refChk = qaRes.checks.find(c => c.id === 'CANARY_REFLECTION_QA');

  results.push({ ok: qaRes.executed === true && qaRes.checks.length === 3, msg: 'Executes all 3 loopback Dev QA checks cleanly' });
  results.push({ ok: !!hdrChk && hdrChk.status === 'WARN' && hdrChk.detail.includes('Content-Security-Policy'), msg: 'Flags missing CSP in local Header Baseline QA' });
  results.push({ ok: !!corsChk && corsChk.status === 'WARN', msg: 'Flags unsafe untrusted Origin + Credentials echo on local server' });
  results.push({ ok: !!refChk && refChk.status === 'WARN' && /^UNDERWEB_CANARY_[A-Z0-9]+$/.test(refChk.canary), msg: 'Uses strictly alphanumeric benign canary for HTML reflection check' });

  suite('Suite 50b: Pre-Production Loopback Dev QA Gate & Checks', () => {
    results.forEach(r => assert(r.ok, r.msg));
  });
}
