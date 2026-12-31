// tests/suite54-cli-escaping.test.js
// Automated QA Suite 54:
// - Dashboard format-utils (escapeHtml incl. single quote, sanitizeUrl, csvSafeCell formula neutralization)
// - Modular export-utils (buildNetworkCsv, buildExecutiveMarkdown)
// - HarImporter (HAR 1.2 parsing, wrapped IndexedDB snapshots, plain snapshots)
// - Headless CI CLI (bin/underweb-cli.js: summary, SARIF 2.1.0, --fail-on exit codes, --baseline regression gate)

import fs from 'fs';
import os from 'os';
import path from 'path';
import { execFileSync } from 'child_process';
import { escapeHtml, sanitizeUrl, csvSafeCell } from '../src/ui/dashboard/panels/format-utils.js';
import { buildNetworkCsv, buildExecutiveMarkdown } from '../src/ui/dashboard/panels/export-utils.js';
import { HarImporter } from '../src/security/har-importer.js';

export function runSuite54Tests(suite, assert) {
  suite('Suite 54a: Self-Security Escaping, URL Guard & CSV Formula Neutralization', () => {
    const escaped = escapeHtml(`<script>alert('x"&')</script>`);
    assert(!escaped.includes('<script>') && escaped.includes('&#39;') && escaped.includes('&quot;') && escaped.includes('&amp;'), 'escapeHtml escapes <, >, &, ", and single quotes');
    assert(escapeHtml(42) === '42' && escapeHtml(null) === '', 'escapeHtml safely handles numbers and null');

    assert(sanitizeUrl('https://example.com/a') === 'https://example.com/a', 'sanitizeUrl allows https URLs');
    assert(sanitizeUrl('javascript:alert(1)') === '#' && sanitizeUrl('data:text/html,hi') === '#', 'sanitizeUrl blocks javascript: and data: schemes');

    assert(csvSafeCell('=CMD|"/c calc"!A0') === `"'=CMD|""/c calc""!A0"`, 'csvSafeCell neutralizes formula prefix and doubles quotes');
    assert(csvSafeCell('+SUM(A1:A2)').startsWith(`"'+`), 'csvSafeCell neutralizes leading + formula');
    assert(csvSafeCell('safe-value') === '"safe-value"', 'csvSafeCell quotes safe strings without prefixing');

    const csv = buildNetworkCsv([{ url: 'https://example.com/?q=a,"b"', method: '=GET', status: 200, category: 'API', size: 120, duration: 15 }]);
    assert(csv.includes('"\'=GET"') && csv.includes('""b""'), 'buildNetworkCsv escapes quotes and formula prefixes in exported rows');

    const md = buildExecutiveMarkdown(
      { primaryDomain: 'example.com', url: 'https://example.com', stats: { totalRequests: 2 } },
      { grade: 'B', score: 82, findings: [], veteranChains: [] },
      [{ name: 'React', category: 'Frontend', confidence: 'HIGH', explanation: 'Detected' }],
      [{ method: 'GET', path: '/api/v1/health', apiType: 'REST' }]
    );
    assert(md.includes('Underweb Executive Security & Architecture Report: example.com') && md.includes('/api/v1/health'), 'buildExecutiveMarkdown renders modular executive report');
  });

  suite('Suite 54b: HarImporter & Headless CI CLI End-to-End', () => {
    const sampleHar = {
      log: {
        version: '1.2',
        pages: [{ title: 'Shop App', startedDateTime: '2026-12-30T10:00:00.000Z' }],
        entries: [
          {
            time: 25,
            request: { method: 'GET', url: 'https://shop.example.org/', httpVersion: 'HTTP/2', headers: [] },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [{ name: 'Content-Type', value: 'text/html' }],
              content: { size: 100, mimeType: 'text/html', text: '<html></html>' }
            }
          },
          {
            time: 40,
            request: { method: 'POST', url: 'https://shop.example.org/api/pay', httpVersion: 'HTTP/2', headers: [] },
            response: {
              status: 500,
              statusText: 'Internal Server Error',
              headers: [{ name: 'Content-Type', value: 'application/json' }],
              content: { size: 90, mimeType: 'application/json', text: 'Error at /srv/app/pay.js:12:4' }
            }
          }
        ]
      }
    };

    const parsed = HarImporter.parseHar(sampleHar);
    assert(parsed.primaryDomain === 'shop.example.org' && parsed.requests.length === 2 && parsed.runtime.apis.length === 1, 'HarImporter converts HAR 1.2 into canonical Underweb snapshot');
    assert(HarImporter.loadSession({ id: 5, snapshot: parsed }).id === 5, 'HarImporter unwraps IndexedDB wrapper snapshots');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uw-cli-'));
    const curPath = path.join(tmpDir, 'current.har');
    const basePath = path.join(tmpDir, 'baseline.har');
    const sarifPath = path.join(tmpDir, 'out.sarif');

    try {
      fs.writeFileSync(curPath, JSON.stringify(sampleHar), 'utf8');
      const cleanBaseHar = {
        log: {
          version: '1.2',
          entries: [
            {
              time: 10,
              request: { method: 'GET', url: 'https://shop.example.org/', httpVersion: 'HTTP/2', headers: [] },
              response: {
                status: 200,
                headers: [
                  { name: 'Content-Type', value: 'text/html' },
                  { name: 'Strict-Transport-Security', value: 'max-age=31536000' },
                  { name: 'Content-Security-Policy', value: "default-src 'self'; script-src 'self';" }
                ],
                content: { size: 40, mimeType: 'text/html', text: '<html></html>' }
              }
            }
          ]
        }
      };
      fs.writeFileSync(basePath, JSON.stringify(cleanBaseHar), 'utf8');

      // 1. SARIF output with --fail-on NONE passes cleanly (exit 0)
      execFileSync(process.execPath, ['bin/underweb-cli.js', '--input', curPath, '--format', 'sarif', '--output', sarifPath, '--fail-on', 'NONE'], { encoding: 'utf8' });
      const sarifObj = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
      assert(sarifObj.version === '2.1.0' && sarifObj.runs[0].tool.driver.version === '1.4.0' && sarifObj.runs[0].results.length >= 1, 'CLI outputs v1.4.0 SARIF 2.1.0 file cleanly');

      // 2. --fail-on HIGH with baseline regression exits non-zero (1)
      let failedExit = 0;
      try {
        execFileSync(process.execPath, ['bin/underweb-cli.js', '--input', curPath, '--baseline', basePath, '--fail-on', 'HIGH'], { encoding: 'utf8', stdio: 'pipe' });
      } catch (err) {
        failedExit = err.status || 1;
      }
      assert(failedExit === 1, 'CLI exits 1 when HIGH finding or baseline regression gate fails');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
}
