// tests/hydration-inspector.test.js
// Automated test suite for SSR Hydration & Client-State Leak Inspector.

import { HydrationStateInspector } from '../src/security/hydration-state-inspector.js';

export function runHydrationInspectorTests(suite, assert) {
  suite('SSR Hydration & Client-State Leak Inspector', () => {
    const report = HydrationStateInspector.inspect({
      url: 'https://app.target.com/dashboard',
      runtime: {
        hydrationStates: {
          __NEXT_DATA__: {
            props: {
              pageProps: {
                user: {
                  email: 'alice@target.com',
                  isAdmin: true,
                  apiKey: 'sk_live_secret_987654321'
                }
              }
            }
          }
        }
      }
    });

    assert(report.stats.storesInspected === 1, 'Inspected 1 hydration store (__NEXT_DATA__)');
    assert(report.stats.secretCount === 1, 'Detected 1 leaked secret key in hydration state');
    assert(report.stats.privilegeFlagCount === 1, 'Detected 1 client-side privilege flag (isAdmin)');
    assert(report.stats.piiCount === 1, 'Detected 1 serialized PII field (email)');
    assert(report.findings.some(f => f.id === 'HYDRATION_STATE_SECRET_LEAK' && f.severity === 'CRITICAL'), 'Emits CRITICAL finding for hydration secret leak');
    assert(report.findings.some(f => f.id === 'HYDRATION_CLIENT_PRIVILEGE_FLAGS' && f.cwe === 'CWE-602'), 'Emits CWE-602 finding for client-side privilege flag');
    assert(report.leakedPaths.some(l => l.path.includes('__NEXT_DATA__.props.pageProps.user.apiKey') && l.preview.includes('***')), 'Masks leaked secret preview in hydration path');
  });
}
