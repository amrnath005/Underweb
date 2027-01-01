// tests/browser-smoke.mjs
// Zero-dependency Real-Browser Headless Smoke E2E Check (Chromium / Edge).
// Serves Underweb's actual UI HTML + ES modules over loopback HTTP and verifies with --headless=new --dump-dom
// that dashboard.html (5 nav groups, 20 panels, sidebarFilterInput) and popup.html render real DOM cleanly.

import fs from 'fs';
import os from 'os';
import http from 'http';
import path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);
const ROOT = path.resolve('.');
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.json': 'application/json'
};

const BROWSER_CANDIDATES = [
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome'
];

const browserPath = BROWSER_CANDIDATES.find(p => fs.existsSync(p));
if (!browserPath) {
  console.log('SKIP: No local Chromium/Edge binary found for browser smoke test.');
  process.exit(process.argv.includes('--strict') ? 1 : 0);
}

const server = http.createServer((req, res) => {
  const reqPath = (req.url || '/').split('?')[0];
  const filePath = path.join(ROOT, reqPath === '/' ? 'src/ui/dashboard/dashboard.html' : reqPath);
  if (!filePath.startsWith(ROOT) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    res.writeHead(404);
    res.end('Not found');
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
  fs.createReadStream(filePath).pipe(res);
});

await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const port = server.address().port;
const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uw-smoke-'));

try {
  const dumpDom = async (relUrl) => {
    const { stdout } = await execFileAsync(browserPath, [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      `--user-data-dir=${userDataDir}`,
      '--virtual-time-budget=3000',
      '--dump-dom',
      `http://127.0.0.1:${port}${relUrl}`
    ], { encoding: 'utf8', timeout: 30000, maxBuffer: 10 * 1024 * 1024 });
    return stdout || '';
  };

  const dashDom = await dumpDom('/src/ui/dashboard/dashboard.html?demo=true');
  const checks = [
    ['Dashboard renders sidebarFilterInput', dashDom.includes('id="sidebarFilterInput"')],
    ['Dashboard renders 5 nav-group sections', (dashDom.match(/class="nav-group"/g) || []).length === 5],
    ['Dashboard renders all 20 tab sections', (dashDom.match(/<section[^>]+id="tab-/g) || []).length === 20],
    ['Dashboard renders runtimeBugsList container', dashDom.includes('id="runtimeBugsList"')],
    ['Dashboard renders Tab 05 live finding filters', dashDom.includes('id="findingsSearchInput"') && dashDom.includes('id="findingsSeverityFilter"') && dashDom.includes('id="findingsTriageFilter"')],
    ['Dashboard renders Tab 05 vendor risk & Tab 06 rule pack controls', dashDom.includes('id="thirdPartyRiskList"') && dashDom.includes('id="btnExportCustomRules"') && dashDom.includes('id="btnImportCustomRules"')],
    ['Dashboard renders Tab 05 hygiene strip & findings CSV button', dashDom.includes('id="surfaceHygieneList"') && dashDom.includes('id="btnExportFilteredFindingsCsv"')],
    ['Dashboard renders Tab 18 offline dropzone & trend chart', dashDom.includes('id="offlineImportDropzone"') && dashDom.includes('id="historyTrendChart"')],
    ['Dashboard ES modules hydrated target host or playground', dashDom.includes('id="targetHostname"')]
  ];

  const popupDom = await dumpDom('/src/ui/popup/popup.html');
  checks.push(
    ['Popup renders popupSignalLeadBadge', popupDom.includes('id="popupSignalLeadBadge"')],
    ['Popup renders quick actions bar', popupDom.includes('id="btnPopupExportHar"')]
  );

  let failed = 0;
  for (const [label, ok] of checks) {
    console.log(`  ${ok ? '✔ PASS' : '✖ FAIL'}: ${label}`);
    if (!ok) failed++;
  }
  console.log(`\nBrowser Smoke (${path.basename(browserPath)}): ${checks.length - failed} Passed, ${failed} Failed`);
  if (failed > 0) process.exitCode = 1;
} finally {
  server.close();
  try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch {}
}
