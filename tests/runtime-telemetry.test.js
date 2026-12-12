// tests/runtime-telemetry.test.js
// Tests MV3 storage quota snapshot bounding (TabSession.getStorageSnapshot),
// MessageRouter.mergeHarvestedResources & RESCAN_ACTIVE_TAB registration,
// plus SecurityAnalyzer priority triage ordering.

import { TabSession, SessionManager } from '../src/background/session-manager.js';
import { MessageRouter } from '../src/background/message-router.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';

export function runRuntimeTelemetryTests(suite, assert) {
  suite('Live Telemetry Resilience, MV3 Quota Bounds & Rescan Routing', () => {
    // 1. Storage snapshot compact bounds vs full in-memory snapshot
    const session = new TabSession(77, 'https://live.target.com/app');
    const hugeBundle = 'x'.repeat(120000);
    session.runtime.fetchedScripts = Array.from({ length: 8 }, (_, i) => ({
      source: `https://live.target.com/chunk-${i}.js`,
      code: hugeBundle
    }));
    session.runtime.apis = Array.from({ length: 40 }, (_, i) => ({
      url: `https://live.target.com/api/item/${i}`,
      response: 'y'.repeat(25000)
    }));

    const fullSnap = session.getSnapshot();
    const compactSnap = session.getStorageSnapshot();
    const fullSize = JSON.stringify(fullSnap).length;
    const compactSize = JSON.stringify(compactSnap).length;

    assert(fullSnap.runtime.fetchedScripts.length === 8, 'Retains full 8 bundles in live memory snapshot');
    assert(compactSnap.runtime.fetchedScripts.length === 6, 'Bounds persisted fetchedScripts count to 6 in storage snapshot');
    assert(compactSize < fullSize && compactSize < 500000, 'Compacts persisted storage snapshot well under MV3 quota limits');

    // 2. MessageRouter merges unseen harvestedResources cleanly when partial requests exist
    const sm = new SessionManager();
    const router = new MessageRouter(sm);
    const tabSess = sm.getOrCreate(99, 'https://live.target.com/');
    tabSess.recordRequest({ requestId: 'pre_1', url: 'https://live.target.com/favicon.ico', method: 'GET', type: 'image' });

    assert(typeof router.handlers.get('CONTENT_TELEMETRY') === 'function', 'CONTENT_TELEMETRY handler registered');
    assert(typeof router.handlers.get('RESCAN_ACTIVE_TAB') === 'function', 'RESCAN_ACTIVE_TAB handler registered');

    MessageRouter.mergeHarvestedResources(tabSess, [
      { requestId: 'pre_1', url: 'https://live.target.com/favicon.ico', method: 'GET', type: 'image' },
      { requestId: 'res_app_js', url: 'https://live.target.com/app.js', method: 'GET', type: 'script' }
    ]);

    assert(tabSess.requests.some(r => r.url === 'https://live.target.com/app.js'), 'Merges unseen harvestedResources when partial requests already exist');
    assert(tabSess.requests.filter(r => r.url === 'https://live.target.com/favicon.ico').length === 1, 'Deduplicates already recorded URLs cleanly');

    // 3. Plaintext HTTP + Missing CSP surfaces immediate actionable priority findings
    const liveSec = SecurityAnalyzer.analyze({
      url: 'http://legacy.target.com/login',
      primaryDomain: 'legacy.target.com',
      requests: [{ url: 'http://legacy.target.com/login', type: 'main_frame', status: 200, responseHeaders: { 'content-type': 'text/html' } }]
    });
    assert(liveSec.findings.some(f => f.severity === 'CRITICAL' || f.severity === 'HIGH'), 'Surfaces priority high/critical findings for Overview & Popup triage');
  });
}
