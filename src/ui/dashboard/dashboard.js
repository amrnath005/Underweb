// Apply saved theme immediately
(function initTheme() {
  const saved = localStorage.getItem('uw-theme') || 'light';
  document.documentElement.setAttribute('data-theme', saved);
})();

import { FingerprintEngine } from '../../detection/fingerprint-engine.js';
import { CdnDetector } from '../../infrastructure/cdn-detector.js';
import { HostingDetector } from '../../infrastructure/hosting-detector.js';
import { InfrastructureGraph } from '../../infrastructure/infrastructure-graph.js';
import { ArchitectureInferenceEngine } from '../../architecture/inference-engine.js';
import { GraphBuilder } from '../../architecture/graph-builder.js';
import { GraphRenderer } from '../graph/graph-renderer.js';
import { ShortestPath } from '../../algorithms/shortest-path.js';
import { Centrality } from '../../algorithms/centrality.js';
import { WebsiteDnaChart } from '../components/dna-chart.js';
import { RequestTimeline } from '../../network/request-timeline.js';
import { TimelineRenderer } from '../timeline/timeline-renderer.js';
import { ApiDetector } from '../../network/api-detector.js';
import { TrackerDetector } from '../../privacy/tracker-detector.js';
import { PrivacyAnalyzer } from '../../privacy/privacy-analyzer.js';
import { SecurityAnalyzer } from '../../security/security-analyzer.js';
import { BountyReportBuilder } from '../../security/bounty-report-builder.js';
import { BountyReportGenerator } from '../../security/bounty-report-generator.js';
import { SourceTreeReconstructor } from '../../security/source-tree-reconstructor.js';
import { IdorDiffStudio } from '../../security/idor-diff-studio.js';
import { HardeningPackGenerator } from '../../security/hardening-pack-generator.js';
import { SessionDiffEngine } from '../../security/session-diff-engine.js';
import { DnsSpoofAuditor } from '../../infrastructure/dns-spoof-auditor.js';
import { ComplianceMatrix } from '../../security/compliance-matrix.js';
import { TemplateEngine } from '../../security/template-engine.js';
import { LocalLabMode } from '../../security/local-lab-mode.js';
import { ActiveVerificationInterface } from '../../security/active-verifier.js';
import { BountyTriageFilter } from '../../security/bounty-triage-filter.js';
import { HarExporter } from '../../security/har-exporter.js';
import { KNOWLEDGE_BASE } from '../../../data/providers.js';
import { StorageManager } from '../../storage/indexeddb.js';
import { TimeUtils } from '../../utils/time-utils.js';
import { GraphExporter } from '../../architecture/graph-exporter.js';
import { DEMO_SNAPSHOTS } from '../../../data/demo-snapshots.js';

let currentTabId = null;
let currentSession = null;
let currentBountyMarkdown = '';
let currentBountySarifObj = null;
let currentSourceTree = null;
let currentSecurityReport = null;
let currentRoutesList = [];
let currentActiveBountyFinding = null;
let currentBountyPlatform = 'hackerone';
let graphRenderer = null;
let activeGraph = null;
let detectedTechs = [];
let catalogedApis = [];
let detectedTrackers = [];
let isRecordingClick = false;
let plainEnglishMode = localStorage.getItem('uw-plain-mode') !== 'false';
let lastObservedCookies = [];

function getCustomRuleOptions() {
  const rawTpl = localStorage.getItem('uw-custom-templates') || '';
  const rawWords = localStorage.getItem('uw-custom-seclist') || '';
  const scopeRules = localStorage.getItem('uw-scope-rules') || '';
  const parsedTpl = rawTpl ? TemplateEngine.parseCustomTemplates(rawTpl) : { templates: [], errors: [] };
  const words = rawWords.split(',').map(w => w.trim()).filter(Boolean);
  return {
    customTemplates: parsedTpl.templates || [],
    customSecListWords: words,
    scopeRules
  };
}

function createEmptySession(tabId, url = '', title = '') {
  let host = '';
  let apex = '';
  if (url) {
    try {
      const u = new URL(url);
      host = u.hostname;
      const parts = host.split('.');
      apex = parts.length > 2 ? parts.slice(-2).join('.') : host;
    } catch {}
  }

  return {
    tabId: tabId || 0,
    url: url || '',
    title: title || (host ? host : 'Awaiting Target Tab'),
    favicon: '',
    startTime: Date.now(),
    primaryDomain: host || 'Ready to Inspect',
    primaryApex: apex || '',
    stats: {
      totalRequests: 0,
      totalBytes: 0,
      firstPartyCount: 0,
      thirdPartyCount: 0,
      apiCount: 0,
      scriptCount: 0,
      stylesheetCount: 0,
      imageCount: 0,
      fontCount: 0,
      trackerCount: 0,
      websocketCount: 0
    },
    domainsCount: host ? 1 : 0,
    firstPartyDomainsCount: host ? 1 : 0,
    thirdPartyDomainsCount: 0,
    ipAddresses: [],
    protocols: [],
    domains: host ? [host] : [],
    thirdPartyDomains: [],
    firstPartyDomains: host ? [host] : [],
    requests: [],
    runtime: {
      globals: [],
      frameworks: [],
      libraries: [],
      apis: [],
      storage: {
        localStorageCount: 0,
        localStorageKeys: [],
        sessionStorageCount: 0,
        indexedDbDatabases: [],
        cookies: []
      },
      permissions: {},
      domMetrics: {}
    },
    security: {
      isHttps: url ? url.startsWith('https://') : false,
      headers: {},
      csp: null,
      hsts: null,
      cors: {}
    },
    interactionLogs: []
  };
}

document.addEventListener('DOMContentLoaded', async () => {
  // 1. Resolve Target Tab ID
  const urlParams = new URLSearchParams(window.location.search);
  const tabIdParam = urlParams.get('tabId');

  if (tabIdParam) {
    currentTabId = parseInt(tabIdParam, 10);
  } else if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.query) {
    try {
      // Pick the most recently accessed active web tab in the current window
      const tabs = await chrome.tabs.query({ currentWindow: true });
      const webTabs = tabs
        .filter(t => t.url && (t.url.startsWith('http://') || t.url.startsWith('https://')))
        .sort((a, b) => (b.lastAccessed || 0) - (a.lastAccessed || 0));
      if (webTabs.length > 0) currentTabId = webTabs[0].id;
    } catch {}
  }

  // 2. Initialize Navigation
  setupNavigation();
  const tabParam = urlParams.get('tab');
  if (tabParam) {
    const targetNav = document.querySelector(`.nav-item[data-tab="${tabParam}"]`);
    if (targetNav) targetNav.click();
  }

  // 3. Initialize Graph Canvas
  const canvas = document.getElementById('architectureCanvas');
  if (canvas) {
    graphRenderer = new GraphRenderer(canvas, {
      onNodeSelect: handleNodeSelect
    });
  }

  // 4. Setup Event Listeners
  setupActions();

  // 5. Initial Data Load & Live Tab Sync
  await loadSessionData();
  startLiveSessionSync();
});

function setupNavigation() {
  const navItems = document.querySelectorAll('.nav-item');
  navItems.forEach(item => {
    item.addEventListener('click', () => {
      const tabId = item.getAttribute('data-tab');
      navItems.forEach(n => n.classList.remove('active'));
      item.classList.add('active');

      document.querySelectorAll('.tab-panel').forEach(panel => {
        panel.classList.remove('active');
      });
      const targetPanel = document.getElementById(tabId);
      if (targetPanel) {
        targetPanel.classList.add('active');
      }

      // If switching to architecture canvas, resize and warm up physics
      if (tabId === 'tab-architecture' && graphRenderer) {
        graphRenderer.alpha = 0.8;
      }
    });
  });
}

function updateThemeIcon(theme) {
  const icon = document.getElementById('themeIcon');
  if (!icon) return;
  if (theme === 'dark') {
    icon.innerHTML = '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path>';
  } else {
    icon.innerHTML = '<circle cx="12" cy="12" r="5"></circle><line x1="12" y1="1" x2="12" y2="3"></line><line x1="12" y1="21" x2="12" y2="23"></line><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line><line x1="1" y1="12" x2="3" y2="12"></line><line x1="21" y1="12" x2="23" y2="12"></line><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line>';
  }
}

function setupActions() {
  const addListener = (id, evt, fn) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener(evt, fn);
  };

  const themeBtn = document.getElementById('themeToggleBtn');
  if (themeBtn) {
    updateThemeIcon(document.documentElement.getAttribute('data-theme') || 'light');
    themeBtn.addEventListener('click', () => {
      const html = document.documentElement;
      const current = html.getAttribute('data-theme') || 'light';
      const next = current === 'light' ? 'dark' : 'light';
      html.setAttribute('data-theme', next);
      localStorage.setItem('uw-theme', next);
      updateThemeIcon(next);
    });
  }

  const drawer = document.getElementById('nodeInspectorDrawer');
  const closeDrawer = document.getElementById('closeDrawerBtn');
  if (closeDrawer && drawer) {
    closeDrawer.addEventListener('click', () => drawer.classList.remove('visible'));
  }

  addListener('refreshBtn', 'click', async () => {
    if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.reload && currentTabId) {
      try {
        await chrome.tabs.reload(currentTabId);
      } catch {}
      setTimeout(loadSessionData, 900);
    } else {
      await loadSessionData();
    }
  });

  // Graph Algorithm buttons
  addListener('btnRunDijkstra', 'click', () => {
    if (!activeGraph) return;
    const trackerNode = activeGraph.nodes.get(Array.from(activeGraph.nodes.keys()).find(k => k.startsWith('TRACKER:')));
    const rootDomain = currentSession.primaryDomain;
    if (trackerNode && rootDomain) {
      const pathResult = ShortestPath.findPath(activeGraph, trackerNode.id, rootDomain);
      if (pathResult.found) {
        graphRenderer.highlightRoute(pathResult.path);
        alert(`Shortest Path Found (${pathResult.distance} hops):\n${pathResult.path.join(' -> ')}`);
      } else {
        alert('No direct path found to tracker.');
      }
    } else {
      alert('No active tracker node in current architecture graph.');
    }
  });

  addListener('btnRunCentrality', 'click', () => {
    if (!activeGraph) return;
    const betweenness = Centrality.betweennessCentrality(activeGraph);
    const sorted = Array.from(betweenness.entries()).sort((a, b) => b[1] - a[1]);
    const top5 = sorted.slice(0, 5).map(([id, val]) => `${id}: score ${val}`).join('\n');
    alert(`Top 5 Centrality Bridges (Betweenness Score):\n\n${top5}`);
  });

  addListener('btnResetGraph', 'click', () => {
    if (graphRenderer) {
      graphRenderer.highlightRoute([]);
      graphRenderer.transform = { x: 450, y: 260, scale: 1.0 };
      graphRenderer.alpha = 0.8;
    }
  });

  addListener('btnFitGraph', 'click', () => {
    if (graphRenderer) graphRenderer.fitToScreen();
  });

  addListener('btnExportMermaid', 'click', () => {
    if (!activeGraph) return;
    const mermaidCode = GraphExporter.toMermaid(activeGraph, { direction: 'TD' });
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(mermaidCode).then(() => {
        const btn = document.getElementById('btnExportMermaid');
        if (btn) {
          const orig = btn.textContent;
          btn.textContent = 'Copied!';
          setTimeout(() => { btn.textContent = orig; }, 1800);
        }
      }).catch(() => {});
    }
    downloadBlob(mermaidCode, `underweb-architecture-${currentSession?.primaryDomain || 'graph'}.mmd`, 'text/vnd.mermaid');
  });

  addListener('btnExportSvg', 'click', () => {
    if (!activeGraph) return;
    const svgCode = GraphExporter.toSvg(activeGraph);
    downloadBlob(svgCode, `underweb-architecture-${currentSession?.primaryDomain || 'graph'}.svg`, 'image/svg+xml');
  });

  addListener('btnZoomIn', 'click', () => {
    if (graphRenderer) graphRenderer.zoomIn();
  });

  addListener('btnZoomOut', 'click', () => {
    if (graphRenderer) graphRenderer.zoomOut();
  });

  // Panel 04 Interactive Hardening Pack Simulator Toggle
  let hardeningSimActive = false;
  addListener('btnSimulateHardening', 'click', () => {
    const overlay = document.getElementById('graphHardeningOverlay');
    const btn = document.getElementById('btnSimulateHardening');
    if (!overlay || !currentSecurityReport) return;
    hardeningSimActive = !hardeningSimActive;
    if (btn) btn.textContent = hardeningSimActive ? 'Exit Simulation' : 'Simulate Hardening';

    if (!hardeningSimActive) {
      overlay.style.display = 'none';
      return;
    }

    const sec = currentSecurityReport;
    const pack = sec.hardeningPack || { missingControls: [] };
    const blast = sec.blastRadius || { counts: {} };
    const attackCount = (sec.attackPaths || []).length;
    const mitigatedControls = pack.missingControls && pack.missingControls.length ? pack.missingControls.join(', ') : 'Baseline Controls Active';
    overlay.style.display = 'block';
    overlay.innerHTML = `
      <div class="card-header" style="display:flex; justify-content:space-between; align-items:center;">
        <span class="card-title" style="color:#10b981;">Hardening Pack Simulation Active (${escapeHtml(pack.platform || 'Nginx')})</span>
        <span class="badge badge-emerald">Score Projected: 90+ / Grade A</span>
      </div>
      <div style="padding:10px 14px; font-size:12px; line-height:1.5;">
        <div><strong>Mitigated Controls:</strong> <code>${escapeHtml(mitigatedControls)}</code></div>
        <div><strong>Attack Paths Mitigated:</strong> ${attackCount} topology edge risks mitigated via strict CSP, COOP/COEP, HSTS, and X-Frame-Options.</div>
        <div><strong>Blast-Radius Projection:</strong> ${blast.counts?.exposedCookies || 0} unprotected cookie exposure(s) &rarr; isolated when HttpOnly + Strict CSP enforced.</div>
      </div>
    `;
  });

  // Drawer close
  addListener('closeDrawerBtn', 'click', () => {
    const drawer = document.getElementById('nodeInspectorDrawer');
    if (drawer) drawer.classList.remove('visible');
    if (graphRenderer) graphRenderer.selectedNode = null;
  });

  // Modal close
  addListener('closeModalBtn', 'click', () => {
    const modal = document.getElementById('evidenceModal');
    if (modal) modal.classList.remove('active');
  });

  const modalEl = document.getElementById('evidenceModal');
  if (modalEl) {
    modalEl.addEventListener('click', (e) => {
      if (e.target === modalEl) modalEl.classList.remove('active');
    });
  }

  // Bug Bounty Modal Listeners
  addListener('closeBountyModalBtn', 'click', () => {
    const modal = document.getElementById('bountyModal');
    if (modal) modal.classList.remove('active');
  });

  const bountyModalEl = document.getElementById('bountyModal');
  if (bountyModalEl) {
    bountyModalEl.addEventListener('click', (e) => {
      if (e.target === bountyModalEl) bountyModalEl.classList.remove('active');
    });
  }

  addListener('btnCopyBountyMarkdown', 'click', () => {
    if (navigator.clipboard && navigator.clipboard.writeText && currentBountyMarkdown) {
      navigator.clipboard.writeText(currentBountyMarkdown).then(() => {
        const btn = document.getElementById('btnCopyBountyMarkdown');
        if (btn) {
          const orig = btn.textContent;
          btn.textContent = 'Copied!';
          setTimeout(() => { btn.textContent = orig; }, 1800);
        }
      }).catch(() => {});
    }
  });

  addListener('btnDownloadBountyMarkdown', 'click', () => {
    if (!currentBountyMarkdown) return;
    const filename = `underweb-bounty-${currentSession?.primaryDomain || 'report'}.md`;
    downloadBlob(currentBountyMarkdown, filename, 'text/markdown');
  });

  addListener('btnDownloadBountySarif', 'click', () => {
    if (!currentBountySarifObj) return;
    const sarifJson = JSON.stringify(currentBountySarifObj, null, 2);
    const filename = `underweb-bounty-${currentSession?.primaryDomain || 'report'}.sarif`;
    downloadBlob(sarifJson, filename, 'application/json');
  });

  // Platform Switcher in Bug Bounty Modal
  addListener('btnPlatformH1', 'click', () => {
    currentBountyPlatform = 'hackerone';
    updateBountyModalContent();
  });

  addListener('btnPlatformBC', 'click', () => {
    currentBountyPlatform = 'bugcrowd';
    updateBountyModalContent();
  });

  addListener('btnPlatformIntigriti', 'click', () => {
    currentBountyPlatform = 'intigriti';
    updateBountyModalContent();
  });

  // Bug Bounty Dossier Export Controls
  addListener('btnGenerateAllHackerOne', 'click', () => {
    currentActiveBountyFinding = null;
    openBountyModalForFinding(null, 'hackerone');
  });

  addListener('btnGenerateAllBugcrowd', 'click', () => {
    currentActiveBountyFinding = null;
    openBountyModalForFinding(null, 'bugcrowd');
  });

  addListener('btnGenerateAllIntigriti', 'click', () => {
    currentActiveBountyFinding = null;
    openBountyModalForFinding(null, 'intigriti');
  });

  // Bug Bounty Reconnaissance Report Dossier
  addListener('btnExportReconReport', 'click', () => {
    if (!currentSecurityReport) return;
    const targetUrl = currentSession?.url || (currentSession?.primaryDomain ? `https://${currentSession.primaryDomain}` : 'https://underweb.local');
    currentBountyMarkdown = BountyReportBuilder.generateReconReport(currentSecurityReport, { targetUrl });
    currentBountySarifObj = BountyReportBuilder.toSarif(currentSecurityReport.findings || [], { targetUrl });
    const modal = document.getElementById('bountyModal');
    const title = document.getElementById('bountyModalTitle');
    const content = document.getElementById('bountyModalContent');
    if (title) title.textContent = `Bug Bounty Reconnaissance Dossier (${currentSecurityReport.mainUrl || targetUrl})`;
    if (content) content.textContent = currentBountyMarkdown;
    if (modal) modal.classList.add('active');
  });

  // Source Map Tree Controls
  addListener('btnCopyAsciiTree', 'click', () => {
    if (currentSourceTree && currentSourceTree.asciiTree && navigator.clipboard) {
      navigator.clipboard.writeText(currentSourceTree.asciiTree).then(() => {
        const btn = document.getElementById('btnCopyAsciiTree');
        if (btn) {
          const orig = btn.textContent;
          btn.textContent = 'Copied!';
          setTimeout(() => { btn.textContent = orig; }, 1800);
        }
      }).catch(() => {});
    }
  });

  addListener('btnImportSourceMap', 'click', () => {
    const smModal = document.getElementById('sourceMapModal');
    if (smModal) smModal.classList.add('active');
  });

  addListener('closeSourceMapModalBtn', 'click', () => {
    const smModal = document.getElementById('sourceMapModal');
    if (smModal) smModal.classList.remove('active');
  });

  addListener('btnCancelSourceMap', 'click', () => {
    const smModal = document.getElementById('sourceMapModal');
    if (smModal) smModal.classList.remove('active');
  });

  const sourceMapModalEl = document.getElementById('sourceMapModal');
  if (sourceMapModalEl) {
    sourceMapModalEl.addEventListener('click', (e) => {
      if (e.target === sourceMapModalEl) sourceMapModalEl.classList.remove('active');
    });
  }

  addListener('btnParseSourceMap', 'click', () => {
    const inputEl = document.getElementById('sourceMapInput');
    if (inputEl && inputEl.value.trim()) {
      try {
        currentSourceTree = SourceTreeReconstructor.reconstructFromSourceMap(inputEl.value.trim());
        renderSourceTree();
        const smModal = document.getElementById('sourceMapModal');
        if (smModal) smModal.classList.remove('active');
        inputEl.value = '';
      } catch (err) {
        alert('Failed to reconstruct source tree: ' + err.message);
      }
    }
  });

  // Route Filters
  const routesSearch = document.getElementById('routesSearchInput');
  if (routesSearch) {
    routesSearch.addEventListener('input', () => filterAndRenderRoutes());
  }
  const routesFilter = document.getElementById('routesCategoryFilter');
  if (routesFilter) {
    routesFilter.addEventListener('change', () => filterAndRenderRoutes());
  }

  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      const modal = document.getElementById('evidenceModal');
      if (modal) modal.classList.remove('active');
      const bModal = document.getElementById('bountyModal');
      if (bModal) bModal.classList.remove('active');
      const smModal = document.getElementById('sourceMapModal');
      if (smModal) smModal.classList.remove('active');
    }
  });

  // Investigator Controls
  const toggleBtn = document.getElementById('toggleInvestigatorBtn');
  if (toggleBtn) {
    toggleBtn.addEventListener('click', async () => {
      isRecordingClick = !isRecordingClick;
      toggleBtn.textContent = isRecordingClick ? 'Stop Recording' : 'Start Recording';
      toggleBtn.className = isRecordingClick ? 'btn btn-outline btn-sm' : 'btn btn-primary btn-sm';

      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
        try {
          await chrome.runtime.sendMessage({
            action: 'TOGGLE_CLICK_RECORDER',
            tabId: currentTabId,
            enabled: isRecordingClick,
            clearPrevious: false
          });
        } catch {}
      }
    });
  }

  addListener('clearInvestigatorBtn', 'click', () => {
    if (currentSession) currentSession.interactionLogs = [];
    const container = document.getElementById('clickTimelineContainer');
    if (container) TimelineRenderer.renderClickSequence(container, []);
  });

  // Search & Filter
  addListener('learnSearchInput', 'input', (e) => {
    renderLearnTab(e.target.value.toLowerCase().trim());
  });

  addListener('networkSearchInput', 'input', filterNetworkTable);
  addListener('networkCategoryFilter', 'change', filterNetworkTable);

  // Export Buttons
  addListener('exportJsonBtn', 'click', exportJson);
  addListener('exportMdBtn', 'click', exportMarkdown);
  addListener('exportCsvBtn', 'click', exportCsv);
  addListener('exportDropdownBtn', 'click', exportMarkdown);
  const handleDossierExport = () => {
    const rep = currentSecurityReport || SecurityAnalyzer.analyze(currentSession || createEmptySession(0), []);
    const htmlDoc = ComplianceMatrix.exportHtmlDossier(rep, detectedTechs);
    triggerDownload(htmlDoc, `underweb-security-dossier-${currentSession?.primaryDomain || 'report'}.html`, 'text/html');
  };
  addListener('btnExportHtmlDossier', 'click', handleDossierExport);
  addListener('btnExportComplianceDossier', 'click', handleDossierExport);

  const plainBtn = document.getElementById('btnTogglePlainMode');
  if (plainBtn) {
    plainBtn.textContent = plainEnglishMode ? 'Explain: Simple' : 'Explain: Technical';
    plainBtn.addEventListener('click', () => {
      plainEnglishMode = !plainEnglishMode;
      localStorage.setItem('uw-plain-mode', String(plainEnglishMode));
      plainBtn.textContent = plainEnglishMode ? 'Explain: Simple' : 'Explain: Technical';
      if (currentSession) renderCurrentSession();
    });
  }
}

let lastSyncedSignature = '';
let liveSyncStarted = false;

function computeSessionSignature(s) {
  if (!s) return '';
  const reqLen = (s.stats && s.stats.totalRequests) || (s.requests ? s.requests.length : 0);
  const apiLen = (s.runtime && s.runtime.apis ? s.runtime.apis.length : 0);
  const hdrLen = s.security && s.security.headers ? Object.keys(s.security.headers).length : 0;
  const fetchedLen = (s.runtime && s.runtime.fetchedScripts ? s.runtime.fetchedScripts.length : 0);
  return `${s.url || ''}|${reqLen}|${apiLen}|${hdrLen}|${fetchedLen}|${s.lastActiveTime || 0}`;
}

function startLiveSessionSync() {
  if (liveSyncStarted || typeof chrome === 'undefined' || !chrome.runtime || !currentTabId) return;
  liveSyncStarted = true;

  const isWebPlayground = !chrome.tabs || (new URLSearchParams(window.location.search)).has('demo');
  if (isWebPlayground) return;

  setInterval(async () => {
    if (!currentTabId || !chrome.runtime?.sendMessage) return;
    try {
      const res = await chrome.runtime.sendMessage({ action: 'GET_TAB_SESSION', tabId: currentTabId });
      if (res && res.success && res.data) {
        const nextSig = computeSessionSignature(res.data);
        if (nextSig !== lastSyncedSignature) {
          lastSyncedSignature = nextSig;
          currentSession = res.data;
          renderCurrentSession();
        }
      }
    } catch {}
  }, 3000);
}

async function loadSessionData() {
  try {
    let sessionData = null;

    // 1. Query Background Service Worker first for full unclipped in-memory session
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage && currentTabId) {
      try {
        const res = await chrome.runtime.sendMessage({
          action: 'GET_TAB_SESSION',
          tabId: currentTabId
        });
        if (res && res.success && res.data) {
          sessionData = res.data;
        }
      } catch (err) {
        console.warn('Background service query:', err);
      }
    }

    // 2. Fallback read from compact chrome.storage.session
    if (!sessionData && typeof chrome !== 'undefined' && chrome.storage && chrome.storage.session && currentTabId) {
      try {
        const stored = await chrome.storage.session.get([`session_${currentTabId}`]);
        if (stored && stored[`session_${currentTabId}`]) {
          sessionData = stored[`session_${currentTabId}`];
        }
      } catch {}
    }

    // 2b. Trigger passive DOM + MAIN-world analyzer rescan if scripts/domMetrics missing
    if (
      typeof chrome !== 'undefined' &&
      chrome.runtime &&
      chrome.runtime.sendMessage &&
      currentTabId &&
      sessionData?.url?.startsWith('http') &&
      (!sessionData.runtime || !sessionData.runtime.domMetrics || !Array.isArray(sessionData.runtime.domMetrics.scripts))
    ) {
      try {
        const rescan = await chrome.runtime.sendMessage({ action: 'RESCAN_ACTIVE_TAB', tabId: currentTabId });
        if (rescan && res.success && res.data) {
          sessionData = rescan.data;
        }
      } catch {}
    }

    // 3. If no session recorded yet, query Chrome tab for real URL and title
    if (!sessionData && typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.get && currentTabId) {
      try {
        const tabInfo = await chrome.tabs.get(currentTabId);
        if (tabInfo && tabInfo.url) {
          sessionData = createEmptySession(currentTabId, tabInfo.url, tabInfo.title);
        }
      } catch {}
    }

    // 4. Check for Web Playground / GitHub Pages mode
    const isWebPlayground = typeof chrome === 'undefined' || !chrome.tabs || (new URLSearchParams(window.location.search)).has('demo');
    const demoPicker = document.getElementById('demoPickerWrap');
    const demoSelect = document.getElementById('demoSnapshotSelect');

    if (isWebPlayground && demoPicker && demoSelect) {
      demoPicker.style.display = 'flex';
      const urlParams = new URLSearchParams(window.location.search);
      const chosen = urlParams.get('sample') || demoSelect.value || 'shopify';
      demoSelect.value = chosen;
      if (DEMO_SNAPSHOTS[chosen]) {
        sessionData = DEMO_SNAPSHOTS[chosen];
      }

      if (!demoSelect.hasAttribute('data-wired')) {
        demoSelect.setAttribute('data-wired', 'true');
        demoSelect.addEventListener('change', (e) => {
          const val = e.target.value;
          if (DEMO_SNAPSHOTS[val]) {
            currentSession = DEMO_SNAPSHOTS[val];
            renderCurrentSession();
          }
        });
      }
    }

    // 5. Default to clean empty readiness session (NO MOCK DATA)
    if (!sessionData) {
      sessionData = createEmptySession(currentTabId);
    }

    currentSession = sessionData;
    lastSyncedSignature = computeSessionSignature(sessionData);
    renderCurrentSession();
  } catch (err) {
    console.error('Error loading session data:', err);
  }
}

function renderCurrentSession() {
  if (!currentSession) return;
  try {

  // Header info
  if (currentSession.url) {
    try {
      const u = new URL(currentSession.url);
      document.getElementById('targetProtocol').textContent = u.protocol + '//';
      document.getElementById('targetHostname').textContent = u.hostname + (u.pathname !== '/' ? u.pathname : '');
    } catch {
      document.getElementById('targetHostname').textContent = currentSession.url;
    }
  }

  // 1. Run Technology Fingerprinting
  detectedTechs = FingerprintEngine.detect(currentSession);

  // 2. Catalogs APIs & Trackers
  catalogedApis = ApiDetector.catalogApis(
    currentSession.requests || [],
    currentSession.runtime ? currentSession.runtime.apis : []
  );
  detectedTrackers = TrackerDetector.detect(currentSession.requests || []);

  // 3. Infrastructure
  const headers = currentSession.security.headers || {};
  const cdnInfo = CdnDetector.detect(headers);
  const hostInfo = HostingDetector.detect(headers);

  // 4. Inferred Architecture
  const inferredArch = ArchitectureInferenceEngine.infer(currentSession, detectedTechs, catalogedApis);
  renderInferredArchitecture(inferredArch);

  // 5. Render Overview & DNA Chart
  renderOverview();

  // 6. Render Tech Stack
  renderStackTab();

  // 7. Render Network Waterfall
  renderNetworkTab();

  // 8. Build & Render Architecture Graph
  activeGraph = GraphBuilder.build(
    currentSession,
    detectedTechs,
    catalogedApis,
    detectedTrackers,
    cdnInfo,
    hostInfo
  );
  if (graphRenderer && activeGraph) {
    graphRenderer.setData(activeGraph.toJSON());
  }

  // 9. Render Infrastructure
  renderInfrastructureTab(cdnInfo, hostInfo);

  // 10. Render Privacy & Security
  const handleCookies = (cookies) => {
    if (cookies && cookies.length > 0) {
      detectedTechs = FingerprintEngine.detect(currentSession, cookies);
      renderStackTab();
    }
    renderPrivacyTab(cookies || []);
    renderSecurityTab(cookies || []);
  };

  const runtimeCookies = (currentSession.runtime && currentSession.runtime.storage && currentSession.runtime.storage.cookies) || [];

  if (typeof chrome !== 'undefined' && chrome.cookies && chrome.cookies.getAll && currentSession.url && currentSession.url.startsWith('http')) {
    chrome.cookies.getAll({ url: currentSession.url }, (urlCookies = []) => {
      const cookieMap = new Map();
      (urlCookies || []).forEach(c => cookieMap.set(`${c.domain}|${c.name}|${c.path}`, c));

      // Query Apex domain cookies if available
      if (currentSession.primaryApex) {
        chrome.cookies.getAll({ domain: currentSession.primaryApex }, (apexCookies = []) => {
          (apexCookies || []).forEach(c => cookieMap.set(`${c.domain}|${c.name}|${c.path}`, c));

          // Query up to 4 major connected third-party domains
          const extraDomains = (currentSession.thirdPartyDomains || []).slice(0, 4);
          let pending = extraDomains.length;
          if (pending === 0) {
            handleCookies(Array.from(cookieMap.values()));
          } else {
            extraDomains.forEach(domain => {
              chrome.cookies.getAll({ domain }, (thirdPartyCookies = []) => {
                (thirdPartyCookies || []).forEach(c => cookieMap.set(`${c.domain}|${c.name}|${c.path}`, c));
                pending--;
                if (pending === 0) {
                  handleCookies(Array.from(cookieMap.values()));
                }
              });
            });
          }
        });
      } else {
        handleCookies(Array.from(cookieMap.values()));
      }
    });
  } else {
    handleCookies(runtimeCookies);
  }

  // 11. Render APIs
  renderApisTab();

  // 12. Render Click Investigator
  TimelineRenderer.renderClickSequence(
    document.getElementById('clickTimelineContainer'),
    currentSession.interactionLogs || []
  );

  // 13. Render Learn
  renderLearnTab();

  // 14. Save snapshot in local IndexedDB (Panels 05-17 render inside handleCookies -> renderSecurityTab once cookie-enriched SecurityAnalyzer completes)
  StorageManager.saveSession(currentSession);
  renderHistoryTab();

  } catch (err) {
    console.error('Failed to render session:', err);
  }
}

function renderOverview() {
  const setTxt = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  };
  setTxt('ovTotalReqs', currentSession.stats.totalRequests || 0);
  setTxt('ovDomains', currentSession.domainsCount || 0);
  setTxt('ovThirdParty', currentSession.stats.thirdPartyCount || 0);
  setTxt('ovTechs', detectedTechs.length);

  // Render Website DNA Radar
  const canvas = document.getElementById('dnaCanvas');
  if (canvas) {
    const metrics = {
      frontend: Math.min(100, detectedTechs.length * 16),
      network: Math.min(100, (currentSession.stats.totalRequests / 120) * 100),
      thirdParty: Math.min(100, (currentSession.stats.thirdPartyCount / 20) * 100),
      api: Math.min(100, catalogedApis.length * 20),
      infra: currentSession.security.headers && currentSession.security.headers['cf-ray'] ? 85 : 45,
      privacy: Math.min(100, detectedTrackers.length * 25)
    };
    WebsiteDnaChart.render(canvas, metrics);
  }
}

function renderInferredArchitecture(arch) {
  const setTxt = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  };
  setTxt('inferredArchName', arch.archetype);
  setTxt('inferredArchExpl', arch.explanation);
  const list = document.getElementById('archSignalsList');
  if (list) {
    list.innerHTML = '';
    arch.signals.forEach(sig => {
      const li = document.createElement('li');
      li.textContent = sig;
      list.appendChild(li);
    });
  }
}

function escapeHtml(str) {
  if (typeof str !== 'string') return String(str ?? '');
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function renderStackTab() {
  const container = document.getElementById('techStackGrid');
  container.innerHTML = '';

  if (detectedTechs.length === 0) {
    container.innerHTML = '<div class="empty-state">No known technology signatures detected yet.</div>';
    return;
  }

  detectedTechs.forEach(tech => {
    const card = document.createElement('div');
    card.className = 'tech-card';
    const confClass = tech.confidence === 'HIGH' ? 'badge-green' : (tech.confidence === 'MEDIUM' ? 'badge-amber' : 'badge-neutral');
    const statusClass = tech.status === 'OBSERVED' ? 'badge-green' : 'badge-cyan';
    const roleBadge = tech.role ? `<span class="badge badge-neutral" style="font-size:10px;">${escapeHtml(tech.role)}</span>` : '';

    card.innerHTML = `
      <div class="tech-card-header">
        <div style="display: flex; align-items: center; gap: 8px;">
          <span class="tech-card-name">${escapeHtml(tech.name)}</span>
          ${roleBadge}
        </div>
        <div style="display: flex; gap: 4px;">
          <span class="badge ${statusClass}">${escapeHtml(tech.status)}</span>
          <span class="badge ${confClass}">${escapeHtml(tech.confidence)} (${tech.score}%)</span>
        </div>
      </div>
      <div class="tech-card-desc">${escapeHtml(tech.explanation)}</div>
      <div class="tech-card-footer">
        <span class="badge badge-neutral">${escapeHtml(tech.category)}</span>
        <span class="confidence">${tech.signals.length} signal${tech.signals.length > 1 ? 's' : ''} &bull; View evidence &rarr;</span>
      </div>
    `;

    card.addEventListener('click', () => showEvidenceModal(tech));
    container.appendChild(card);
  });
}

function showEvidenceModal(tech) {
  document.getElementById('modalTechTitle').textContent = `${tech.name} — Evidence & Signals`;
  const body = document.getElementById('modalBody');
  const confClass = tech.confidence === 'HIGH' ? 'badge-green' : (tech.confidence === 'MEDIUM' ? 'badge-amber' : 'badge-neutral');
  const statusClass = tech.status === 'OBSERVED' ? 'badge-green' : 'badge-cyan';

  body.innerHTML = `
    <div style="display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; align-items: center;">
      <span class="badge ${statusClass}">${escapeHtml(tech.status)}</span>
      <span class="badge ${confClass}">${escapeHtml(tech.confidence)} Confidence</span>
      <span class="badge badge-neutral">Score: ${tech.score}%</span>
      <span class="badge badge-neutral">${escapeHtml(tech.category)}</span>
      ${tech.role ? `<span class="badge badge-neutral">Role: ${escapeHtml(tech.role)}</span>` : ''}
    </div>
    ${tech.description ? `<p style="font-size: 13px; color: var(--color-text-secondary); margin-bottom: 10px;">${escapeHtml(tech.description)}</p>` : ''}
    ${tech.website ? `<div style="margin-bottom: 12px; font-size: 12px;"><a href="${escapeHtml(tech.website)}" target="_blank" rel="noopener" style="color: var(--color-primary); text-decoration: underline;">Official Documentation &rarr;</a></div>` : ''}
    <div style="margin-top: 14px; font-weight: 600; font-size: 13px;">Observed Evidence (${tech.signals.length} signal${tech.signals.length > 1 ? 's' : ''}):</div>
    <div style="margin-top: 8px; display: flex; flex-direction: column; gap: 8px;">
      ${tech.signals.map(s => `
        <div style="padding: 8px 12px; background: var(--color-bg-secondary); border-radius: 6px; font-size: 12px; border: 1px solid var(--color-border);">
          <div style="display: flex; justify-content: space-between; margin-bottom: 4px;">
            <code>[${escapeHtml(s.type)}]</code>
            <span class="badge ${s.strength === 'HIGH' ? 'badge-green' : (s.strength === 'MEDIUM' ? 'badge-amber' : 'badge-neutral')}" style="font-size: 10px;">${escapeHtml(s.strength || 'SIGNAL')}</span>
          </div>
          <div style="color: var(--color-text-primary); font-weight: 500;">${escapeHtml(s.description)}</div>
          <div style="font-size: 11px; color: var(--color-text-muted); margin-top: 2px;">Source: ${escapeHtml(s.source || 'browser telemetry')} &bull; Key: <code>${escapeHtml(s.key)}</code></div>
        </div>
      `).join('')}
    </div>
  `;
  document.getElementById('evidenceModal').classList.add('active');
}

function renderNetworkTab() {
  const timelineData = RequestTimeline.generateTimeline(currentSession.requests);

  // Render First Contact Sequence
  const fcContainer = document.getElementById('firstContactList');
  fcContainer.innerHTML = '';
  timelineData.firstContact.forEach(item => {
    const step = document.createElement('div');
    step.className = 'first-contact-step';
    step.innerHTML = `
      <span class="step-num">#${item.step} +${item.timeMs}ms</span>
      <span class="step-host" title="${item.url}">${item.host}</span>
      <span class="badge badge-slate">${item.category}</span>
    `;
    fcContainer.appendChild(step);
  });

  // Render Waterfall
  const wfContainer = document.getElementById('waterfallContainer');
  TimelineRenderer.renderWaterfall(wfContainer, timelineData.timeline);
}

function filterNetworkTable() {
  const query = document.getElementById('networkSearchInput').value.toLowerCase().trim();
  const category = document.getElementById('networkCategoryFilter').value;

  const filtered = currentSession.requests.filter(r => {
    const matchesQuery = !query || r.url.toLowerCase().includes(query) || (r.host && r.host.toLowerCase().includes(query));
    const matchesCategory = category === 'ALL' || r.category === category;
    return matchesQuery && matchesCategory;
  });

  const timelineData = RequestTimeline.generateTimeline(filtered);
  TimelineRenderer.renderWaterfall(document.getElementById('waterfallContainer'), timelineData.timeline);
}

function renderInfrastructureTab(cdnInfo, hostInfo) {
  const container = document.getElementById('infraPipelineContainer');
  if (!container) return;
  container.innerHTML = '';

  const primaryIp = currentSession.ipAddresses && currentSession.ipAddresses.length > 0 ? currentSession.ipAddresses[0] : '';
  const detectedFramework = detectedTechs.length > 0 ? detectedTechs[0].name : 'Web App';
  const steps = InfrastructureGraph.buildTopology(currentSession.primaryDomain, primaryIp, currentSession.security.headers || {}, detectedFramework);

  steps.forEach(step => {
    const card = document.createElement('div');
    card.className = 'infra-step-card';
    card.innerHTML = `
      <div class="step-layer-num">0${step.layer}</div>
      <div class="step-info-col">
        <span class="step-layer-title">${step.title}</span>
        <span class="step-layer-detail">${step.detail}</span>
      </div>
      <span class="badge badge-cyan">${step.badge}</span>
    `;
    container.appendChild(card);
  });
}

function renderPrivacyTab(cookies) {
  const privacy = PrivacyAnalyzer.analyze(currentSession, cookies);

  const badge = document.getElementById('cookieSummaryBadge');
  if (badge) badge.textContent = `${privacy.cookies.total} Total`;

  const cookieContainer = document.getElementById('cookieIssuesContainer');
  if (cookieContainer) {
    cookieContainer.innerHTML = '';
    if (privacy.cookies.issues.length === 0) {
      cookieContainer.innerHTML = '<div class="privacy-item">No cookie hygiene flags found. All cookies use Secure / SameSite flags.</div>';
    } else {
      privacy.cookies.issues.slice(0, 5).forEach(iss => {
        cookieContainer.innerHTML += `
          <div class="privacy-item">
            <span><strong>${iss.cookie}:</strong> ${iss.issue}</span>
            <span class="badge ${iss.severity === 'HIGH' ? 'badge-rose' : 'badge-amber'}">${iss.severity}</span>
          </div>
        `;
      });
    }
  }

  // Storage
  const storageContainer = document.getElementById('storageSummaryContainer');
  if (storageContainer) {
    storageContainer.innerHTML = `
      <div class="privacy-item"><span>LocalStorage Items</span><span class="badge badge-slate">${privacy.storage.localStorage.itemCount}</span></div>
      <div class="privacy-item"><span>SessionStorage Items</span><span class="badge badge-slate">${privacy.storage.sessionStorage.itemCount}</span></div>
      <div class="privacy-item"><span>IndexedDB Databases</span><span class="badge badge-slate">${privacy.storage.indexedDB.databaseCount}</span></div>
    `;
  }

  // Hardware Permissions
  const permContainer = document.getElementById('permissionsContainer');
  if (permContainer) {
    permContainer.innerHTML = '';
    privacy.browserApis.capabilities.forEach(cap => {
      permContainer.innerHTML += `
        <div class="privacy-item">
          <span>${cap.name}</span>
          <span class="badge ${cap.status === 'granted' ? 'badge-rose' : 'badge-slate'}">${cap.status}</span>
        </div>
      `;
    });
  }

  // Trackers
  const trContainer = document.getElementById('trackersContainer');
  if (trContainer) {
    trContainer.innerHTML = '';
    if (privacy.trackers.length === 0) {
      trContainer.innerHTML = '<div class="privacy-item">No third-party trackers detected.</div>';
    } else {
      privacy.trackers.forEach(tr => {
        trContainer.innerHTML += `
          <div class="privacy-item">
            <span>${tr.name} <span class="text-muted">(${tr.category})</span></span>
            <span class="badge badge-amber">${tr.requestCount} requests</span>
          </div>
        `;
      });
    }
  }
}

function renderSecurityTab(cookies) {
  lastObservedCookies = Array.isArray(cookies) ? cookies : [];
  const sec = SecurityAnalyzer.analyze(currentSession, lastObservedCookies, getCustomRuleOptions());

  // 1. Grade circle
  const circle = document.getElementById('securityScoreCircle');
  if (circle) {
    circle.textContent = sec.grade;
    let borderClass = 'border-emerald';
    if (sec.grade === 'B') borderClass = 'border-cyan';
    else if (sec.grade === 'C' || sec.grade === 'D') borderClass = 'border-amber';
    else if (sec.grade === 'F') borderClass = 'border-rose';
    circle.className = `score-circle ${borderClass}`;
  }

  // 2. Score text & badge
  const scoreText = document.getElementById('securityScoreText');
  if (scoreText) scoreText.textContent = `Security Posture: Grade ${sec.grade}`;

  const scoreBadge = document.getElementById('securityScoreBadge');
  if (scoreBadge) {
    if (sec.score === null || sec.assessmentState === 'INSUFFICIENT_EVIDENCE') {
      scoreBadge.textContent = 'Not enough data';
      scoreBadge.className = 'badge badge-neutral';
    } else {
      scoreBadge.textContent = `${sec.score} / 100`;
      let badgeClass = 'badge-emerald';
      if (sec.score < 50) badgeClass = 'badge-rose';
      else if (sec.score < 70) badgeClass = 'badge-amber';
      else if (sec.score < 85) badgeClass = 'badge-cyan';
      scoreBadge.className = `badge ${badgeClass}`;
    }
  }

  // 3. Subtext
  const subtext = document.getElementById('securityScoreSubtext');
  if (subtext) {
    if (sec.assessmentState === 'INSUFFICIENT_EVIDENCE') {
      subtext.textContent = 'Insufficient telemetry: Main document headers have not been observed yet. Refresh the target tab to capture response headers.';
    } else if (sec.assessmentState === 'PARTIALLY_ASSESSED') {
      subtext.textContent = 'Partially assessed: Main document response headers were not observed in this session (e.g. tab opened before extension loaded). Evaluated observable transport and subresources without unobserved header deductions.';
    } else if (sec.score >= 85) {
      subtext.textContent = 'Verified transport encryption and active origin defense policies.';
    } else if (sec.score >= 70) {
      subtext.textContent = 'Core transport security verified with minor policy recommendations.';
    } else {
      subtext.textContent = 'Attention needed: Security policies or transport protections require remediation.';
    }
  }

  // 4. Category score breakdown pills
  const pillsContainer = document.getElementById('securityCategoryPills');
  if (pillsContainer && sec.summary) {
    const s = sec.summary;
    const categories = [
      { name: 'Transport', score: s.transportScore, max: 25 },
      { name: 'Headers', score: s.headerScore, max: 30 },
      { name: 'Mixed Content', score: s.mixedContentScore, max: 15 },
      { name: 'Cookies', score: s.cookieScore, max: 15 },
      { name: 'Isolation', score: s.isolationScore, max: 15 }
    ];
    pillsContainer.innerHTML = categories.map(cat => {
      const pct = cat.score / cat.max;
      const bColor = pct >= 0.85 ? 'badge-emerald' : pct >= 0.6 ? 'badge-cyan' : pct >= 0.4 ? 'badge-amber' : 'badge-rose';
      return `<span class="badge ${bColor}" style="font-size: 11px; padding: 3px 8px;">${cat.name}: <strong>${cat.score}/${cat.max}</strong></span>`;
    }).join('');
  }

  // 5. Overview Tab Grade, Audit Flow & Fraud Shield
  const ovGrade = document.getElementById('ovSecurityGrade');
  if (ovGrade) ovGrade.textContent = sec.grade;

  const ovWeak = document.getElementById('ovWeakStages');
  if (ovWeak && sec.auditFlow && sec.auditFlow.stats) {
    ovWeak.textContent = `${sec.auditFlow.stats.weakStagesCount || 0} / 7 Weak`;
  }

  const ovFraud = document.getElementById('ovFraudRisk');
  if (ovFraud) {
    const level = (sec.fraudShield && sec.fraudShield.riskLevel) || 'SAFE';
    ovFraud.textContent = level;
    ovFraud.style.color = (level === 'CRITICAL' || level === 'HIGH') ? '#ef4444' : '';
  }

  // 5b. Overview Partial Header Banner & Top Live Risks Triage Card
  const partialBanner = document.getElementById('ovPartialBanner');
  const btnOvReload = document.getElementById('btnOvReloadTab');
  if (partialBanner) {
    const showPartial = !!(currentSession && currentSession.url && currentSession.url.startsWith('http') && sec.assessmentState !== 'ASSESSED' && typeof chrome !== 'undefined' && chrome.tabs);
    partialBanner.style.display = showPartial ? 'block' : 'none';
  }
  if (btnOvReload) {
    btnOvReload.onclick = async () => {
      if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.reload && currentTabId) {
        btnOvReload.disabled = true;
        btnOvReload.textContent = 'Reloading...';
        try { await chrome.tabs.reload(currentTabId); } catch {}
        setTimeout(() => {
          btnOvReload.disabled = false;
          btnOvReload.textContent = 'Reload Target Tab & Capture Headers';
          loadSessionData();
        }, 1200);
      }
    };
  }

  const ovChainsBadge = document.getElementById('ovChainsBadge');
  const ovChainsList = document.getElementById('ovChainsList');
  const chains = Array.isArray(sec.veteranChains) ? sec.veteranChains : [];
  if (ovChainsBadge) {
    ovChainsBadge.textContent = `${chains.length} Chain${chains.length === 1 ? '' : 's'}`;
    ovChainsBadge.className = `badge ${chains.some(c => c.severity === 'CRITICAL' || c.severity === 'HIGH') ? 'badge-rose' : (chains.length > 0 ? 'badge-amber' : 'badge-emerald')}`;
  }
  if (ovChainsList) {
    if (chains.length === 0) {
      ovChainsList.textContent = 'No correlated multi-step attack chains identified yet on this page.';
    } else {
      ovChainsList.innerHTML = chains.map(ch => {
        const cls = ch.severity === 'CRITICAL' || ch.severity === 'HIGH' ? 'badge-rose' : 'badge-amber';
        const storyText = plainEnglishMode ? ch.simpleStory : ch.howHackerExploits;
        const fixText = (ch.howToFix || []).join(' | ');
        return `
          <div style="border:1px solid var(--border); border-left:3px solid ${ch.severity === 'CRITICAL' ? '#e11d48' : '#f59e0b'}; border-radius:6px; padding:10px 12px; background:var(--bg-muted);">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
              <strong style="color:var(--text-primary);">${escapeHtml(ch.title)}</strong>
              <span class="badge ${cls}">${escapeHtml(ch.severity)}</span>
            </div>
            <div style="margin-top:5px; color:var(--text-primary); font-size:12px;"><strong>${plainEnglishMode ? 'Plain Summary' : 'How Attackers Chain It'}:</strong> ${escapeHtml(storyText)}</div>
            <div style="margin-top:4px; color:#10b981; font-size:11.5px;"><strong>How to Fix:</strong> ${escapeHtml(fixText)}</div>
          </div>`;
      }).join('');
    }
  }

  const ovTopBadge = document.getElementById('ovTopRisksBadge');
  const ovTopList = document.getElementById('ovTopRisksList');
  const sevRankOv = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  const actionableTop = [...(sec.findings || [])]
    .filter(f => f.severity !== 'INFO')
    .sort((a, b) => (sevRankOv[a.severity] ?? 9) - (sevRankOv[b.severity] ?? 9))
    .slice(0, 6);

  if (ovTopBadge) {
    ovTopBadge.textContent = `${actionableTop.length} Priority Issue${actionableTop.length === 1 ? '' : 's'}`;
    ovTopBadge.className = `badge ${actionableTop.some(f => f.severity === 'CRITICAL' || f.severity === 'HIGH') ? 'badge-rose' : (actionableTop.length > 0 ? 'badge-amber' : 'badge-emerald')}`;
  }
  if (ovTopList) {
    if (actionableTop.length === 0) {
      ovTopList.textContent = sec.assessmentState === 'ASSESSED'
        ? 'No critical, high, or medium findings detected on this page.'
        : 'Awaiting target telemetry — reload the target tab or browse its routes to evaluate live findings.';
    } else {
      ovTopList.innerHTML = '';
      actionableTop.forEach(f => {
        const card = document.createElement('div');
        card.style.cssText = 'display:flex; justify-content:space-between; align-items:center; gap:10px; padding:8px 10px; border:1px solid var(--border); border-radius:6px; background:var(--bg-muted); cursor:pointer;';
        const cls = (f.severity === 'CRITICAL' || f.severity === 'HIGH') ? 'badge-rose' : (f.severity === 'MEDIUM' ? 'badge-amber' : 'badge-cyan');
        const hint = plainEnglishMode
          ? ((f.plainEnglish && f.plainEnglish.whatIsOpen) || f.explanation || '')
          : ((f.blueprint && f.blueprint.weakSection) || f.parameter || f.affectedUrl || '');
        card.innerHTML = `
          <div style="min-width:0; flex:1;">
            <div style="font-weight:600; color:var(--text-primary);">${escapeHtml(f.title)}</div>
            <div style="font-size:11px; color:var(--text-secondary); margin-top:2px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(hint)}</div>
          </div>
          <div style="display:flex; gap:6px; align-items:center; flex-shrink:0;">
            ${f.cwe ? `<span class="badge badge-slate" style="font-size:10px;">${escapeHtml(f.cwe)}</span>` : ''}
            <span class="badge ${cls}">${escapeHtml(f.severity)}</span>
          </div>
        `;
        card.addEventListener('click', () => showFindingModal(f));
        ovTopList.appendChild(card);
      });
    }
  }

  // 6. Telemetry State Badge
  const stateBadge = document.getElementById('securityTelemetryStateBadge');
  if (stateBadge) {
    stateBadge.textContent = sec.assessmentState;
    stateBadge.className = `badge ${sec.assessmentState === 'ASSESSED' ? 'badge-emerald' : sec.assessmentState === 'PARTIALLY_ASSESSED' ? 'badge-amber' : 'badge-neutral'}`;
  }

  // 7. Main Document Baseline Grid
  const baselineGrid = document.getElementById('securityBaselineGrid');
  if (baselineGrid && sec.baseline) {
    const b = sec.baseline;
    const isPartial = sec.assessmentState === 'PARTIALLY_ASSESSED';
    baselineGrid.innerHTML = `
      <div class="baseline-card ${b.isHttps ? 'pass' : 'fail'}">
        <span class="baseline-card-title">Transport Scheme</span>
        <span class="baseline-card-value">${b.isHttps ? 'HTTPS (Encrypted)' : 'HTTP (Plaintext)'}</span>
      </div>
      <div class="baseline-card ${b.cspActive ? 'pass' : (isPartial ? 'warning' : 'fail')}">
        <span class="baseline-card-title">Content Security Policy</span>
        <span class="baseline-card-value">${b.cspActive ? 'Enforced' : (isPartial ? 'Unobserved' : 'Not Configured')}</span>
      </div>
      <div class="baseline-card ${b.hstsActive ? 'pass' : (isPartial ? 'warning' : (b.isHttps ? 'fail' : 'warning'))}">
        <span class="baseline-card-title">HSTS (Transport Strictness)</span>
        <span class="baseline-card-value">${b.hstsActive ? 'Active' : (isPartial ? 'Unobserved' : (b.isHttps ? 'Missing' : 'N/A'))}</span>
      </div>
      <div class="baseline-card ${b.clickjackingProtected ? 'pass' : (isPartial ? 'warning' : 'fail')}">
        <span class="baseline-card-title">Clickjacking Defense</span>
        <span class="baseline-card-value">${b.clickjackingProtected ? 'Protected (CSP/XFO)' : (isPartial ? 'Unobserved' : 'Missing')}</span>
      </div>
      <div class="baseline-card ${b.nosniffActive ? 'pass' : (isPartial ? 'warning' : 'fail')}">
        <span class="baseline-card-title">MIME Sniffing (XCTO)</span>
        <span class="baseline-card-value">${b.nosniffActive ? 'nosniff Active' : (isPartial ? 'Unobserved' : 'Missing')}</span>
      </div>
      <div class="baseline-card ${b.referrerPolicyActive ? 'pass' : 'warning'}">
        <span class="baseline-card-title">Referrer Policy</span>
        <span class="baseline-card-value">${b.referrerPolicyActive || (isPartial ? 'Unobserved' : 'Browser Default')}</span>
      </div>
    `;
  }

  // 8. Findings Count Badge
  const findingsBadge = document.getElementById('securityFindingsCountBadge');
  if (findingsBadge) {
    findingsBadge.textContent = `${sec.findings.length} Finding${sec.findings.length === 1 ? '' : 's'}`;
    findingsBadge.className = `badge ${sec.findings.length === 0 ? 'badge-emerald' : 'badge-neutral'}`;
  }

  // 8b. Render 7-Stage Audit Flow & Cloud/Causal Summary
  const flowStages = (sec.auditFlow && sec.auditFlow.stages) || [];
  const flowContainer = document.getElementById('auditFlowContainer');
  const flowBadge = document.getElementById('auditFlowSummaryBadge');
  if (flowBadge && sec.auditFlow && sec.auditFlow.stats) {
    const w = sec.auditFlow.stats.weakStagesCount || 0;
    flowBadge.textContent = `${w} / 7 Stages Weak`;
    flowBadge.className = `badge ${w > 0 ? 'badge-amber' : 'badge-emerald'}`;
  }
  if (flowContainer) {
    flowContainer.innerHTML = '';
    flowStages.forEach(st => {
      const card = document.createElement('div');
      card.style.cssText = 'border:1px solid var(--border); border-radius:6px; padding:10px; background:var(--bg-muted); cursor:pointer;';
      const stCls = st.status === 'CRITICAL_RISK' ? 'badge-rose' : (st.status === 'WEAKNESS_FOUND' ? 'badge-amber' : 'badge-emerald');
      card.innerHTML = `
        <div style="display:flex; justify-content:space-between; align-items:center; gap:6px;">
          <strong style="font-size:11.5px;">Stage ${st.stage}: ${escapeHtml(st.name)}</strong>
          <span class="badge ${stCls}" style="font-size:9.5px;">${escapeHtml(st.status)}</span>
        </div>
        <div style="font-size:11px; color:var(--text-secondary); margin-top:4px;">${escapeHtml(st.summary)}</div>
      `;
      card.addEventListener('click', () => {
        const navBtn = document.querySelector(`.nav-item[data-tab="${st.tabTarget}"]`);
        if (navBtn) navBtn.click();
      });
      flowContainer.appendChild(card);
    });
  }

  const cloudAssets = sec.cloudAssets || { cloudBuckets: [], subdomains: [] };
  const causal = sec.clickCausalChains || { chains: [] };
  const cloudCausalBadge = document.getElementById('cloudCausalBadge');
  const cloudListEl = document.getElementById('cloudAssetsList');
  const causalListEl = document.getElementById('clickCausalList');
  if (cloudCausalBadge) {
    cloudCausalBadge.textContent = `${(cloudAssets.cloudBuckets?.length || 0) + (cloudAssets.subdomains?.length || 0)} Assets / ${causal.chains?.length || 0} Chains`;
  }
  if (cloudListEl) {
    const items = [
      ...(cloudAssets.cloudBuckets || []).map(b => `<div><span class="badge badge-cyan" style="font-size:9.5px;">${escapeHtml(b.provider)}</span> <code>${escapeHtml(b.url)}</code></div>`),
      ...(cloudAssets.subdomains || []).slice(0, 20).map(s => `<div><span class="badge badge-slate" style="font-size:9.5px;">SUBDOMAIN</span> <code>${escapeHtml(s)}</code></div>`)
    ];
    cloudListEl.innerHTML = items.length ? items.join('') : 'No cloud buckets or subdomains harvested yet.';
  }
  if (causalListEl) {
    const ch = causal.chains || [];
    causalListEl.innerHTML = ch.length
      ? ch.map(c => `<div style="margin-bottom:6px;"><strong>${escapeHtml(c.actionLabel)}</strong> <span class="badge badge-amber" style="font-size:9.5px;">${escapeHtml(c.riskTag)}</span><br/>${c.apis.map(a => `<code>${escapeHtml(a.method)} ${escapeHtml(a.url)}</code>`).join('<br/>')}</div>`).join('')
      : 'No UI-to-API causal chains recorded yet.';
  }

  // 9. Weakest Links & Exact Fix Blueprints
  const blueprintsContainer = document.getElementById('fixBlueprintsContainer');
  const blueprintsBadge = document.getElementById('fixBlueprintsBadge');
  const sevOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  const prioritized = [...(sec.findings || [])]
    .filter(f => f.blueprint)
    .sort((a, b) => (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9))
    .slice(0, 8);

  if (blueprintsBadge) {
    blueprintsBadge.textContent = `${prioritized.length} Blueprint${prioritized.length === 1 ? '' : 's'}`;
    blueprintsBadge.className = `badge ${prioritized.length === 0 ? 'badge-emerald' : 'badge-amber'}`;
  }

  if (blueprintsContainer) {
    if (prioritized.length === 0) {
      blueprintsContainer.innerHTML = '<div class="empty-state" style="padding: 16px;">No actionable weakness blueprints required for this session.</div>';
    } else {
      blueprintsContainer.innerHTML = '';
      prioritized.forEach(f => {
        const bp = f.blueprint;
        const box = document.createElement('div');
        box.style.cssText = 'border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px; background: var(--bg-muted);';
        const sevCls = (f.severity === 'CRITICAL' || f.severity === 'HIGH') ? 'badge-rose' : (f.severity === 'MEDIUM' ? 'badge-amber' : 'badge-cyan');
        box.innerHTML = `
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
            <strong style="font-size:12.5px; color:var(--text-primary);">${escapeHtml(f.title)}</strong>
            <span class="badge ${sevCls}">${escapeHtml(f.severity)}</span>
          </div>
          <div style="font-size:11.5px; margin-top:6px;"><strong>Weak Section:</strong> <code style="color:#f59e0b;">${escapeHtml(bp.weakSection)}</code></div>
          <div style="font-size:11.5px; margin-top:4px; color:var(--text-secondary);"><strong>How Attackers Abuse It:</strong> ${escapeHtml(bp.howHackersAbuse)}</div>
          <div style="margin-top:6px;">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
              <strong style="font-size:11px; color:#10b981;">Exact Fix (${escapeHtml(bp.fixLanguage || 'patch')}):</strong>
              <button class="btn btn-outline btn-xs btn-copy-fix" style="font-size:10px; padding:2px 6px;">Copy Fix</button>
            </div>
            <pre style="margin:0; padding:8px; border-radius:4px; background:var(--bg-card, #111827); font-size:11px; font-family:monospace; overflow-x:auto; white-space:pre-wrap;">${escapeHtml(bp.exactFix)}</pre>
          </div>
        `;
        const copyBtn = box.querySelector('.btn-copy-fix');
        if (copyBtn) {
          copyBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            navigator.clipboard.writeText(bp.exactFix).then(() => {
              copyBtn.textContent = 'Copied!';
              setTimeout(() => { copyBtn.textContent = 'Copy Fix'; }, 1400);
            });
          });
        }
        blueprintsContainer.appendChild(box);
      });
    }
  }

  // 9b. One-Click Hardening Pack Generator
  const packPre = document.getElementById('hardeningPackPreview');
  const packSelect = document.getElementById('hardeningPlatformSelect');
  const btnCopyPack = document.getElementById('btnCopyHardeningPack');
  const btnDlPack = document.getElementById('btnDownloadHardeningPack');
  let activePack = sec.hardeningPack || HardeningPackGenerator.generate(sec, detectedTechs, 'auto');

  const updatePackPreview = () => {
    const plat = packSelect ? packSelect.value : 'auto';
    activePack = HardeningPackGenerator.generate(sec, detectedTechs, plat);
    if (packPre) packPre.textContent = activePack.content || '';
  };
  if (packPre) packPre.textContent = activePack.content || '';
  if (packSelect) {
    packSelect.onchange = updatePackPreview;
  }
  if (btnCopyPack) {
    btnCopyPack.onclick = () => {
      navigator.clipboard.writeText(activePack.content || '').then(() => {
        btnCopyPack.textContent = 'Copied!';
        setTimeout(() => { btnCopyPack.textContent = 'Copy Config'; }, 1400);
      });
    };
  }
  if (btnDlPack) {
    btnDlPack.onclick = () => {
      triggerDownload(activePack.content || '', activePack.filename || 'security-headers.conf', 'text/plain');
    };
  }

  // 9c. Covert Browser Fingerprinting Audit
  const fp = sec.fingerprinting || { riskLevel: 'NONE', vectorsDetected: [] };
  const fpBadge = document.getElementById('fpRiskBadge');
  const fpList = document.getElementById('fpVectorsList');
  if (fpBadge) {
    fpBadge.textContent = fp.riskLevel || 'NONE';
    fpBadge.className = `badge ${fp.riskLevel === 'HIGH' ? 'badge-rose' : (fp.riskLevel === 'MEDIUM' ? 'badge-amber' : 'badge-emerald')}`;
  }
  if (fpList) {
    if (!fp.vectorsDetected || fp.vectorsDetected.length === 0) {
      fpList.innerHTML = '<span style="color:var(--text-secondary);">No covert Canvas, WebGL GPU, AudioContext, or device enumeration probes detected.</span>';
    } else {
      fpList.innerHTML = fp.vectorsDetected.map(v => `<div style="margin-bottom:4px;"><span class="badge badge-amber">${escapeHtml(v.count)}x</span> <strong>${escapeHtml(v.label)}</strong></div>`).join('');
    }
  }

  // 9d. Defensive Creator Media-Delivery Hygiene (Redacted)
  const mh = sec.mediaHygiene || { hygieneIssues: [] };
  const mhBadge = document.getElementById('mediaHygieneBadge');
  const mhList = document.getElementById('mediaHygieneList');
  const mhIssues = mh.hygieneIssues || [];
  if (mhBadge) {
    mhBadge.textContent = mhIssues.length > 0 ? `${mhIssues.length} Issue${mhIssues.length > 1 ? 's' : ''}` : 'Clean';
    mhBadge.className = `badge ${mhIssues.length > 0 ? 'badge-rose' : 'badge-emerald'}`;
  }
  if (mhList) {
    if (mhIssues.length === 0) {
      mhList.innerHTML = '<span style="color:var(--text-secondary);">No media-delivery caching, hotlink CORS, signed TTL, or client entitlement flaws observed.</span>';
    } else {
      mhList.innerHTML = mhIssues.map(iss => `<div style="margin-bottom:6px;"><span class="badge badge-amber" style="font-size:10px;">${escapeHtml(iss.issue)}</span> <code>${escapeHtml(iss.pattern)}</code><div style="font-size:11px; color:var(--text-secondary);">${escapeHtml(iss.detail)}</div></div>`).join('');
    }
  }

  // 9e. XSS & Compromise Blast-Radius Calculator
  const blast = sec.blastRadius || { blastScore: 0, riskTier: 'CONTAINED', impactBullets: [] };
  const blastBadge = document.getElementById('blastRiskTierBadge');
  const blastScoreEl = document.getElementById('blastScoreValue');
  const blastList = document.getElementById('blastImpactsList');
  if (blastBadge) {
    blastBadge.textContent = blast.riskTier || 'CONTAINED';
    blastBadge.className = `badge ${blast.riskTier === 'SEVERE' ? 'badge-rose' : (blast.riskTier === 'ELEVATED' ? 'badge-amber' : (blast.riskTier === 'MODERATE' ? 'badge-cyan' : 'badge-emerald'))}`;
  }
  if (blastScoreEl) blastScoreEl.textContent = `${blast.blastScore || 0} / 100`;
  if (blastList) {
    blastList.innerHTML = (blast.impactBullets && blast.impactBullets.length > 0)
      ? `<ul style="margin:0; padding-left:16px;">${blast.impactBullets.map(b => `<li>${escapeHtml(b)}</li>`).join('')}</ul>`
      : 'Client-side compromise blast radius is contained.';
  }

  // 9f. Opt-In DNS Spoof (SPF/DMARC/CAA) & CT Log Button
  const btnDns = document.getElementById('btnRunDnsAudit');
  if (btnDns) {
    btnDns.onclick = async () => {
      const box = document.getElementById('dnsCtResultsBox');
      const badge = document.getElementById('dnsSpoofStatusBadge');
      const targetDomain = (currentSession && (currentSession.primaryApex || currentSession.primaryDomain)) || '';
      if (!targetDomain || targetDomain.includes('local')) {
        if (box) box.textContent = 'Opt-in public DNS/CT check skipped (local or empty domain).';
        return;
      }
      btnDns.disabled = true;
      btnDns.textContent = 'Querying...';
      try {
        const res = await DnsSpoofAuditor.fetchOptInDnsAndCt(targetDomain);
        if (badge) {
          badge.textContent = `Spoof Risk: ${res.emailSpoofRisk}`;
          badge.className = `badge ${res.emailSpoofRisk === 'HIGH' ? 'badge-rose' : (res.emailSpoofRisk === 'MEDIUM' ? 'badge-amber' : 'badge-emerald')}`;
        }
        if (box) {
          box.innerHTML = `
            <div><strong>SPF:</strong> <span class="badge badge-slate">${escapeHtml(res.spf.status)}</span> | <strong>DMARC:</strong> <span class="badge badge-slate">${escapeHtml(res.dmarc.policy)}</span> | <strong>CAA:</strong> <span class="badge badge-slate">${res.caa.present ? 'PRESENT' : 'MISSING'}</span></div>
            <div style="margin-top:6px;"><strong>Certificate Transparency Subdomains Found:</strong> ${res.ctDomains.length}</div>
            ${res.ctDomains.length ? `<div style="margin-top:4px; font-family:monospace; font-size:10.5px;">${escapeHtml(res.ctDomains.slice(0, 10).join(', '))}${res.ctDomains.length > 10 ? ' ...' : ''}</div>` : ''}
          `;
        }
      } finally {
        btnDns.disabled = false;
        btnDns.textContent = 'Run DNS & CT Check';
      }
    };
  }

  // 9g. Live Browser CSP Violations Observer
  const cspViolList = document.getElementById('cspViolationsList');
  const cspViolBadge = document.getElementById('cspViolationsBadge');
  const violations = Array.isArray(sec.cspViolations) ? sec.cspViolations : [];
  if (cspViolBadge) {
    cspViolBadge.textContent = `${violations.length} Blocked`;
    cspViolBadge.className = `badge ${violations.length > 0 ? 'badge-amber' : 'badge-emerald'}`;
  }
  if (cspViolList) {
    if (violations.length === 0) {
      cspViolList.textContent = 'No runtime Content-Security-Policy violations observed on this page.';
    } else {
      cspViolList.innerHTML = violations.map(v => `
        <div style="margin-bottom:6px; padding:6px 8px; background:var(--bg-muted); border-radius:4px;">
          <span class="badge badge-amber">${escapeHtml(v.violatedDirective)}</span>
          <span class="badge badge-slate">${escapeHtml(v.disposition || 'enforce')}</span>
          <code style="margin-left:6px;">${escapeHtml(v.blockedURI || 'inline')}</code>
        </div>
      `).join('');
    }
  }

  // 9h. Live Runtime Bugs, JS Crashes, Broken Assets & HTTP Failures
  const runtimeBugsList = document.getElementById('runtimeBugsList');
  const runtimeBugsBadge = document.getElementById('runtimeBugsBadge');
  const rb = sec.runtimeBugs || { jsErrors: [], unhandledRejections: [], resourceErrors: [], consoleErrors: [], httpErrors: [], stats: {} };
  const rbStats = rb.stats || {};
  const rbTotal = rbStats.totalBugs || 0;
  if (runtimeBugsBadge) {
    const label = `${rbTotal} Bug${rbTotal === 1 ? '' : 's'}${(rbStats.http404Count || 0) > 0 ? ` · ${rbStats.http404Count} 404` : ''}`;
    runtimeBugsBadge.textContent = label;
    runtimeBugsBadge.className = `badge ${rbTotal > 0 ? ((rbStats.http5xxCount || 0) > 0 || (rbStats.danglingThirdPartyScriptCount || 0) > 0 ? 'badge-rose' : 'badge-amber') : 'badge-emerald'}`;
  }
  if (runtimeBugsList) {
    const rows = [];
    (rb.httpErrors || []).slice(0, 6).forEach(e => {
      rows.push(`<div style="margin-bottom:6px; padding:6px 8px; background:var(--bg-muted); border-radius:4px;"><span class="badge ${e.status >= 500 ? 'badge-rose' : 'badge-amber'}">HTTP ${escapeHtml(e.status)}</span> <strong style="font-size:11px;">${escapeHtml(e.method)}</strong> <code>${escapeHtml(e.url)}</code>${e.snippet ? `<div style="margin-top:3px; color:var(--text-muted); font-size:10.5px;">${escapeHtml(e.snippet.slice(0, 120))}</div>` : ''}</div>`);
    });
    (rb.jsErrors || []).slice(0, 6).forEach(e => {
      rows.push(`<div style="margin-bottom:6px; padding:6px 8px; background:var(--bg-muted); border-radius:4px;"><span class="badge badge-rose">JS CRASH</span> <strong>${escapeHtml(e.name || 'Error')}:</strong> ${escapeHtml(e.message || '')} <code style="margin-left:4px; color:var(--text-muted);">${escapeHtml(e.filename || 'inline')}:${escapeHtml(e.lineno || 0)}:${escapeHtml(e.colno || 0)}</code></div>`);
    });
    (rb.unhandledRejections || []).slice(0, 4).forEach(e => {
      rows.push(`<div style="margin-bottom:6px; padding:6px 8px; background:var(--bg-muted); border-radius:4px;"><span class="badge badge-amber">PROMISE</span> ${escapeHtml(e.message || 'Unhandled rejection')}</div>`);
    });
    (rb.resourceErrors || []).slice(0, 5).forEach(e => {
      rows.push(`<div style="margin-bottom:6px; padding:6px 8px; background:var(--bg-muted); border-radius:4px;"><span class="badge ${e.tag === 'script' && e.isThirdParty ? 'badge-rose' : 'badge-slate'}">${e.isThirdParty ? '3P ' : ''}&lt;${escapeHtml(e.tag || 'asset')}&gt; FAIL</span> <code>${escapeHtml(e.url || '')}</code></div>`);
    });
    (rb.consoleErrors || []).slice(0, 4).forEach(e => {
      rows.push(`<div style="margin-bottom:6px; padding:6px 8px; background:var(--bg-muted); border-radius:4px;"><span class="badge badge-slate">CONSOLE</span> ${escapeHtml(String(e.message || '').slice(0, 160))}</div>`);
    });
    runtimeBugsList.innerHTML = rows.length > 0
      ? rows.join('')
      : 'No uncaught JS crashes, unhandled rejections, broken scripts, or server 5xx errors observed on this page.';
  }

  // 10. Findings List & Click-to-Inspect
  const findingsList = document.getElementById('securityFindingsList');
  if (findingsList) {
    findingsList.innerHTML = '';
    if (sec.findings.length === 0) {
      findingsList.innerHTML = '<div class="empty-state" style="padding: 24px;">No security vulnerabilities or mixed-content risks detected for this session.</div>';
    } else {
      sec.findings.forEach(f => {
        const item = document.createElement('div');
        item.className = 'finding-item';

        let sevBadge = 'badge-amber';
        if (f.severity === 'CRITICAL' || f.severity === 'HIGH') sevBadge = 'badge-rose';
        else if (f.severity === 'LOW') sevBadge = 'badge-cyan';
        else if (f.severity === 'INFO') sevBadge = 'badge-neutral';

        item.innerHTML = `
          <div class="finding-header">
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
              <span class="finding-title">${escapeHtml(f.title)}</span>
              <span class="badge ${sevBadge}">${escapeHtml(f.severity)}</span>
              <span class="badge badge-slate" style="font-size: 10px;">${escapeHtml(f.category)}</span>
              ${f.scoreDeduction > 0 ? `<span class="badge badge-rose" style="font-size: 10px;">-${f.scoreDeduction} pts</span>` : ''}
            </div>
            <span style="font-size: 11px; color: var(--accent); font-family: var(--font-mono);">Inspect &rarr;</span>
          </div>
          <div class="finding-desc">${escapeHtml(f.description || f.explanation || '')}</div>
          <div style="display: flex; gap: 12px; font-size: 10.5px; color: var(--text-muted); font-family: var(--font-mono); margin-top: 4px;">
            <span>Scope: ${escapeHtml(f.resourceScope || 'MAIN_DOCUMENT')}</span>
            <span>Party: ${escapeHtml(f.partyScope || 'FIRST_PARTY')}</span>
            ${f.resourceType ? `<span>Type: ${escapeHtml(f.resourceType)}</span>` : ''}
          </div>
        `;
        item.addEventListener('click', () => showFindingModal(f));
        findingsList.appendChild(item);
      });
    }
  }

  // 10. Topbar Leak Badge
  const topbarLeakBadge = document.getElementById('topbarLeakBadge');
  const topbarLeakText = document.getElementById('topbarLeakText');
  if (topbarLeakBadge && topbarLeakText) {
    if (sec.leakStats && sec.leakStats.hasLeaks) {
      topbarLeakBadge.style.display = 'inline-flex';
      topbarLeakText.textContent = `${sec.leakStats.total} Leak${sec.leakStats.total === 1 ? '' : 's'}`;
      topbarLeakBadge.onclick = () => {
        const secNav = document.querySelector('.nav-item[data-tab="tab-security"]');
        if (secNav) secNav.click();
        const bountyCard = document.getElementById('bountyCard');
        if (bountyCard) bountyCard.scrollIntoView({ behavior: 'smooth' });
      };
    } else {
      topbarLeakBadge.style.display = 'none';
    }
  }

  // 11. Bug Bounty & Leaks Section
  const bountyBadge = document.getElementById('bountyStatusBadge');
  const exportBountyBtn = document.getElementById('btnExportBountyReport');
  const leaksContainer = document.getElementById('bountyLeaksContainer');

  if (bountyBadge) {
    if (sec.leakStats && sec.leakStats.hasLeaks) {
      bountyBadge.className = 'badge badge-rose';
      const crit = sec.leakStats.critical ?? sec.leakStats.criticalCount ?? 0;
      const hi = sec.leakStats.high ?? 0;
      bountyBadge.textContent = `${sec.leakStats.total} Leak${sec.leakStats.total > 1 ? 's' : ''} (${crit} Critical, ${hi} High)`;
    } else {
      bountyBadge.className = 'badge badge-emerald';
      bountyBadge.textContent = 'Clean — 0 Leaks';
    }
  }

  if (exportBountyBtn) {
    if (sec.leakStats && sec.leakStats.hasLeaks) {
      exportBountyBtn.style.display = 'inline-flex';
      exportBountyBtn.onclick = () => {
        showBountyModal(null, sec.leaks);
      };
    } else {
      exportBountyBtn.style.display = 'none';
    }
  }

  if (leaksContainer) {
    leaksContainer.innerHTML = '';
    if (!sec.leaks || sec.leaks.length === 0) {
      leaksContainer.innerHTML = `
        <div class="empty-state" style="padding: 16px; text-align: center; color: var(--text-muted); font-size: 12px;">
          Passive inspection clean: No database credentials, connection URIs, API keys, or verbose SQL stack traces observed in transit.
        </div>
      `;
    } else {
      sec.leaks.forEach((leak, idx) => {
        const card = document.createElement('div');
        card.className = 'finding-item';
        card.style.borderLeft = leak.severity === 'CRITICAL' ? '3px solid #f43f5e' : '3px solid #f59e0b';
        card.style.marginBottom = '10px';

        const sevBadge = leak.severity === 'CRITICAL' ? 'badge-rose' : (leak.severity === 'HIGH' ? 'badge-amber' : 'badge-cyan');
        const leakValId = `leak-val-${idx}`;

        card.innerHTML = `
          <div class="finding-header" style="display: flex; justify-content: space-between; align-items: flex-start; gap: 8px;">
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
              <span class="finding-title" style="font-weight: 700;">${escapeHtml(leak.title)}</span>
              <span class="badge ${sevBadge}">${leak.severity}</span>
              ${leak.cwe ? `<span class="badge badge-slate" style="font-size: 10px;">${escapeHtml(leak.cwe)}</span>` : ''}
              ${leak.cvss ? `<span class="badge badge-rose" style="font-size: 10px;">CVSS ${leak.cvss}</span>` : ''}
            </div>
            <div style="display: flex; gap: 6px;">
              <button class="btn btn-outline btn-xs btn-draft-bounty" style="font-size: 10.5px; padding: 2px 8px;">Draft Report &rarr;</button>
            </div>
          </div>
          <div class="finding-desc" style="margin-top: 6px; font-size: 12px; color: var(--text-secondary);">
            ${escapeHtml(leak.description || leak.explanation || '')}
          </div>
          <div style="margin-top: 8px; background: var(--bg-muted, #1e1e2e); padding: 8px 10px; border-radius: 4px; display: flex; justify-content: space-between; align-items: center; gap: 8px; font-family: var(--font-mono); font-size: 11px;">
            <span style="color: var(--text-muted); font-size: 10.5px;">EVIDENCE:</span>
            <code id="${leakValId}" style="flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #f43f5e;">${escapeHtml(leak.maskedValue || leak.observed || '')}</code>
            <button class="btn btn-outline btn-xs btn-toggle-secret" style="font-size: 10px; padding: 2px 6px;">Reveal</button>
          </div>
          <div style="display: flex; gap: 14px; font-size: 10.5px; color: var(--text-muted); font-family: var(--font-mono); margin-top: 6px;">
            <span>Source: ${escapeHtml(leak.evidenceSource || 'HTTP Network Response')}</span>
            <span>Origin: ${escapeHtml(leak.affectedUrl || currentSession.primaryDomain)}</span>
          </div>
        `;

        // Reveal / Mask toggle
        const toggleSecretBtn = card.querySelector('.btn-toggle-secret');
        const codeEl = card.querySelector(`#${leakValId}`);
        let isRevealed = false;
        if (toggleSecretBtn && codeEl) {
          toggleSecretBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            isRevealed = !isRevealed;
            if (isRevealed) {
              codeEl.textContent = leak.rawValue || leak.observed || leak.maskedValue;
              codeEl.style.color = '#ef4444';
              toggleSecretBtn.textContent = 'Mask';
            } else {
              codeEl.textContent = leak.maskedValue || leak.observed || '';
              codeEl.style.color = '#f43f5e';
              toggleSecretBtn.textContent = 'Reveal';
            }
          });
        }

        // Draft Report Button
        const draftBtn = card.querySelector('.btn-draft-bounty');
        if (draftBtn) {
          draftBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            showBountyModal(leak, [leak]);
          });
        }

        leaksContainer.appendChild(card);
      });
    }
  }

  // Bug Bounty Reconnaissance State
  currentSecurityReport = sec;
  currentRoutesList = sec.routes || [];
  if (sec.sourceTree && !currentSourceTree) {
    currentSourceTree = sec.sourceTree;
  }

  // 12. Render Attack Surface & Routes
  filterAndRenderRoutes();

  // 13. Render JWT Tokens
  renderTokensSection(sec.tokens || []);

  // 14. Render Source Map Project Tree
  renderSourceTree();

  // 15. Render Bug Bounty Hub
  renderBugBountyTab(sec);

  // 16. Render Reconnaissance Panels (07 to 17)
  renderOpenApiTab(sec);
  renderGraphqlTab(sec);
  renderSriTab(sec);
  renderWebSocketTab(sec);
  renderStorageTab(sec);
  renderIsolationTab(sec);
  renderIdorDiffTab(sec);
  renderFraudShieldTab(sec);
  renderJsAstTab(sec);
  renderOAuthTab(sec);
  renderSwCacheTab(sec);
  renderComplianceTab(sec);
  renderDefenseTab(sec);
}

function filterAndRenderRoutes() {
  const container = document.getElementById('routesContainer');
  const countBadge = document.getElementById('routesCountBadge');
  const adminBadge = document.getElementById('adminRoutesBadge');
  const debugBadge = document.getElementById('debugRoutesBadge');
  const searchInput = document.getElementById('routesSearchInput');
  const catFilter = document.getElementById('routesCategoryFilter');
  if (!container) return;

  const routes = currentRoutesList || [];
  const q = (searchInput?.value || '').trim().toLowerCase();
  const selectedCat = catFilter?.value || 'ALL';

  const adminCount = routes.filter(r => r.category === 'ADMIN').length;
  const debugCount = routes.filter(r => r.category === 'DEBUG').length;

  if (countBadge) {
    countBadge.textContent = `${routes.length} Route${routes.length === 1 ? '' : 's'}`;
    countBadge.className = `badge ${routes.length > 0 ? 'badge-cyan' : 'badge-neutral'}`;
  }
  if (adminBadge) {
    adminBadge.style.display = adminCount > 0 ? 'inline-flex' : 'none';
    adminBadge.textContent = `${adminCount} Admin`;
  }
  if (debugBadge) {
    debugBadge.style.display = debugCount > 0 ? 'inline-flex' : 'none';
    debugBadge.textContent = `${debugCount} Debug`;
  }

  const filtered = routes.filter(r => {
    if (q && !r.path.toLowerCase().includes(q) && !(r.source || '').toLowerCase().includes(q)) return false;
    if (selectedCat === 'PRIVILEGED') return r.isPrivileged;
    if (selectedCat !== 'ALL' && r.category !== selectedCat) return false;
    return true;
  });

  if (filtered.length === 0) {
    container.innerHTML = `
      <div class="empty-state" style="padding: 18px; text-align: center; color: var(--text-muted); font-size: 12px;">
        ${routes.length === 0 ? 'No internal client routes or API endpoints harvested in passive telemetry yet.' : 'No routes matching filter criteria.'}
      </div>
    `;
    return;
  }

  let html = `
    <table class="route-table">
      <thead>
        <tr>
          <th style="width: 90px;">Tier</th>
          <th>Endpoint / Path</th>
          <th style="width: 160px;">Classification</th>
          <th style="width: 150px;">Origin</th>
        </tr>
      </thead>
      <tbody>
  `;

  filtered.forEach(r => {
    let catBadge = 'badge-slate';
    if (r.category === 'ADMIN') catBadge = 'badge-rose';
    else if (r.category === 'DEBUG') catBadge = 'badge-amber';
    else if (r.category === 'AUTH') catBadge = 'badge-slate';
    else if (r.category === 'API') catBadge = 'badge-cyan';

    html += `
      <tr>
        <td><span class="badge ${catBadge}" style="font-size: 10px;">${escapeHtml(r.category)}</span></td>
        <td>
          <code style="font-size: 11.5px; color: ${r.isPrivileged ? '#f43f5e' : 'var(--text-primary)'}; font-weight: ${r.isPrivileged ? '700' : '500'};">
            ${escapeHtml(r.path)}
          </code>
        </td>
        <td style="font-size: 11px; color: var(--text-secondary);">${escapeHtml(r.reason || '')}</td>
        <td style="font-size: 10.5px; color: var(--text-muted); font-family: var(--font-mono);">${escapeHtml(r.source || 'Script')}</td>
      </tr>
    `;
  });

  html += `</tbody></table>`;
  container.innerHTML = html;
}

function renderTokensSection(tokens = []) {
  const container = document.getElementById('tokensContainer');
  const countBadge = document.getElementById('tokensCountBadge');
  const vulnBadge = document.getElementById('tokensVulnBadge');
  if (!container) return;

  const hasInsecureNone = tokens.some(t => t.isNoneAlg);

  if (countBadge) {
    countBadge.textContent = `${tokens.length} Token${tokens.length === 1 ? '' : 's'}`;
    countBadge.className = `badge ${tokens.length > 0 ? 'badge-slate' : 'badge-neutral'}`;
  }
  if (vulnBadge) {
    vulnBadge.style.display = hasInsecureNone ? 'inline-flex' : 'none';
  }

  if (tokens.length === 0) {
    container.innerHTML = `
      <div class="empty-state" style="padding: 16px; text-align: center; color: var(--text-muted); font-size: 12px;">
        Zero client-stored JWT tokens observed in cookies, local storage, or in-flight authorization headers.
      </div>
    `;
    return;
  }

  container.innerHTML = '';
  tokens.forEach((t, idx) => {
    const card = document.createElement('div');
    card.className = `token-card ${t.isNoneAlg ? 'insecure-none' : ''}`;

    let algBadge = 'badge-slate';
    if (t.isNoneAlg) algBadge = 'badge-rose';
    else if (t.algorithm.startsWith('RS') || t.algorithm.startsWith('ES')) algBadge = 'badge-emerald';
    else if (t.algorithm.startsWith('HS')) algBadge = 'badge-amber';

    const expBadge = t.isExpired ? '<span class="badge badge-rose">Expired</span>' : '<span class="badge badge-emerald">Valid</span>';

    card.innerHTML = `
      <div class="token-card-header">
        <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
          <span style="font-weight: 700; font-size: 12px; color: var(--text-primary);">${escapeHtml(t.location)}</span>
          <span class="badge ${algBadge}" style="font-size: 10px;">alg: ${escapeHtml(t.algorithm)}</span>
          ${t.isNoneAlg ? '<span class="badge badge-rose" style="font-size: 10px; font-weight: 700;">CRITICAL: alg "none"</span>' : ''}
          ${expBadge}
          ${t.roles.includes('ADMIN') ? '<span class="badge badge-rose" style="font-size: 10px;">ADMIN ROLE CLAIM</span>' : ''}
        </div>
        <button class="btn btn-outline btn-xs btn-copy-token" style="font-size: 10px; padding: 2px 8px;">Copy Token</button>
      </div>

      <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 8px; font-size: 11px; margin-top: 8px;">
        <div><span style="color: var(--text-muted);">Subject / User ID:</span> <strong>${escapeHtml(t.userId || 'N/A')}</strong></div>
        <div><span style="color: var(--text-muted);">Roles / Permissions:</span> <strong>${escapeHtml(t.roles.length > 0 ? t.roles.join(', ') : 'None')}</strong></div>
        <div><span style="color: var(--text-muted);">Issuer:</span> <strong>${escapeHtml(t.issuer || 'N/A')}</strong></div>
        <div><span style="color: var(--text-muted);">Audience:</span> <strong>${escapeHtml(t.audience || 'N/A')}</strong></div>
      </div>

      <div style="margin-top: 8px; display: flex; gap: 8px; flex-wrap: wrap;">
        <details style="flex: 1; min-width: 200px; background: var(--bg-base); padding: 6px 8px; border-radius: 4px; font-size: 11px;">
          <summary style="cursor: pointer; color: var(--accent); font-family: var(--font-mono); font-size: 10.5px;">Decoded Header</summary>
          <pre style="margin-top: 4px; font-family: var(--font-mono); font-size: 10px; overflow-x: auto; color: var(--text-secondary);">${escapeHtml(JSON.stringify(t.header, null, 2))}</pre>
        </details>
        <details style="flex: 2; min-width: 240px; background: var(--bg-base); padding: 6px 8px; border-radius: 4px; font-size: 11px;">
          <summary style="cursor: pointer; color: var(--accent); font-family: var(--font-mono); font-size: 10.5px;">Decoded Payload Claims</summary>
          <pre style="margin-top: 4px; font-family: var(--font-mono); font-size: 10px; overflow-x: auto; color: var(--text-secondary);">${escapeHtml(JSON.stringify(t.payload, null, 2))}</pre>
        </details>
      </div>

      <div style="margin-top: 8px; font-family: var(--font-mono); font-size: 10.5px; color: var(--text-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
        Masked: <code>${escapeHtml(t.maskedToken)}</code>
      </div>
    `;

    const copyBtn = card.querySelector('.btn-copy-token');
    if (copyBtn) {
      copyBtn.addEventListener('click', () => {
        if (navigator.clipboard) {
          navigator.clipboard.writeText(t.token).then(() => {
            copyBtn.textContent = 'Copied!';
            setTimeout(() => { copyBtn.textContent = 'Copy Token'; }, 1500);
          });
        }
      });
    }

    container.appendChild(card);
  });
}

function renderSourceTree() {
  const container = document.getElementById('projectTreeContainer');
  const statsBadge = document.getElementById('treeStatsBadge');
  const sensitiveBadge = document.getElementById('treeSensitiveBadge');
  const copyBtn = document.getElementById('btnCopyAsciiTree');
  if (!container) return;

  const tree = currentSourceTree;
  if (!tree || !tree.asciiTree) {
    if (statsBadge) {
      statsBadge.textContent = 'No Source Map';
      statsBadge.className = 'badge badge-neutral';
    }
    if (sensitiveBadge) sensitiveBadge.style.display = 'none';
    if (copyBtn) copyBtn.style.display = 'none';

    container.innerHTML = `
      <div class="empty-state" style="padding: 20px; text-align: center; color: var(--text-muted); font-size: 12px;">
        No production source map detected yet. Click <strong>"Paste / Upload .map"</strong> above to reconstruct the complete original codebase directory tree and discover sensitive internal files.
      </div>
    `;
    return;
  }

  if (statsBadge) {
    statsBadge.textContent = `${tree.totalFiles} Files, ${tree.totalDirectories} Dirs`;
    statsBadge.className = 'badge badge-emerald';
  }
  if (sensitiveBadge) {
    const count = tree.sensitiveFiles ? tree.sensitiveFiles.length : 0;
    if (count > 0) {
      sensitiveBadge.style.display = 'inline-flex';
      sensitiveBadge.textContent = `${count} Sensitive Target${count > 1 ? 's' : ''}`;
    } else {
      sensitiveBadge.style.display = 'none';
    }
  }
  if (copyBtn) {
    copyBtn.style.display = 'inline-flex';
  }

  // Format ascii tree with color spans
  const lines = tree.asciiTree.split('\n');
  const formattedLines = lines.map(line => {
    const escaped = escapeHtml(line);
    if (line.includes('[!]')) {
      return `<span class="tree-sensitive">${escaped}</span>`;
    } else if (line.endsWith('/')) {
      return `<span class="tree-dir">${escaped}</span>`;
    }
    return escaped;
  });

  container.innerHTML = `
    <pre class="tree-view-code">${formattedLines.join('\n')}</pre>
  `;
}

function openBountyModalForFinding(finding, preferredPlatform = 'hackerone') {
  currentActiveBountyFinding = finding;
  currentBountyPlatform = preferredPlatform;
  updateBountyModalContent();
  const modal = document.getElementById('bountyModal');
  if (modal) modal.classList.add('active');
}

function updateBountyModalContent() {
  const modal = document.getElementById('bountyModal');
  const title = document.getElementById('bountyModalTitle');
  const content = document.getElementById('bountyModalContent');
  if (!modal || !content) return;

  const targetUrl = currentSession?.url || (currentSession?.primaryDomain ? `https://${currentSession.primaryDomain}` : 'https://underweb.local');

  // Update platform buttons state
  const h1Btn = document.getElementById('btnPlatformH1');
  const bcBtn = document.getElementById('btnPlatformBC');
  const intBtn = document.getElementById('btnPlatformIntigriti');
  if (h1Btn) h1Btn.className = `btn btn-sm ${currentBountyPlatform === 'hackerone' ? 'btn-primary' : 'btn-outline'}`;
  if (bcBtn) bcBtn.className = `btn btn-sm ${currentBountyPlatform === 'bugcrowd' ? 'btn-primary' : 'btn-outline'}`;
  if (intBtn) intBtn.className = `btn btn-sm ${currentBountyPlatform === 'intigriti' ? 'btn-primary' : 'btn-outline'}`;

  if (currentActiveBountyFinding) {
    if (title) title.textContent = `Bug Bounty Report: ${currentActiveBountyFinding.title}`;
    currentBountyMarkdown = BountyReportGenerator.generateReport(currentActiveBountyFinding, {
      platform: currentBountyPlatform,
      targetUrl
    });
    currentBountySarifObj = BountyReportBuilder.toSarif([currentActiveBountyFinding], { targetUrl });
  } else if (currentSecurityReport) {
    if (title) title.textContent = `Bug Bounty Reconnaissance Dossier (${currentSecurityReport.mainUrl || targetUrl})`;
    const findings = currentSecurityReport.findings || [];
    currentBountyMarkdown = findings.map(f => BountyReportGenerator.generateReport(f, {
      platform: currentBountyPlatform,
      targetUrl
    })).join('\n\n---\n\n') || BountyReportBuilder.generateReconReport(currentSecurityReport, { targetUrl });
    currentBountySarifObj = BountyReportBuilder.toSarif(findings, { targetUrl });
  }

  content.textContent = currentBountyMarkdown;
}

function showBountyModal(singleLeak, allLeaks) {
  if (singleLeak) {
    openBountyModalForFinding(singleLeak, currentBountyPlatform || 'hackerone');
  } else {
    currentActiveBountyFinding = null;
    openBountyModalForFinding(null, currentBountyPlatform || 'hackerone');
  }
}

function renderBugBountyTab(sec) {
  if (!sec) return;

  const targetUrl = currentSession?.url || (currentSession?.primaryDomain ? `https://${currentSession.primaryDomain}` : 'https://underweb.local');

  // Scope rules & HAR 1.2 controls
  const scopeInput = document.getElementById('bountyScopeRulesInput');
  const btnScope = document.getElementById('btnApplyScopeRules');
  const scopeBadge = document.getElementById('bountyScopeBadge');
  const btnHar = document.getElementById('btnExportHarArchive');

  if (scopeInput && !scopeInput._initialized) {
    scopeInput._initialized = true;
    scopeInput.value = localStorage.getItem('uw-scope-rules') || '';
  }
  if (scopeBadge && sec.scopeAudit) {
    const sAudit = sec.scopeAudit;
    scopeBadge.textContent = `${sAudit.inScopeCount} In Scope / ${sAudit.outOfScopeCount} OOS`;
    scopeBadge.className = `badge ${sAudit.inScopeCount > 0 ? 'badge-emerald' : 'badge-neutral'}`;
  }
  if (btnScope && !btnScope._bound) {
    btnScope._bound = true;
    btnScope.addEventListener('click', () => {
      localStorage.setItem('uw-scope-rules', scopeInput ? scopeInput.value.trim() : '');
      renderSecurityTab(lastObservedCookies);
    });
  }
  if (btnHar && !btnHar._bound) {
    btnHar._bound = true;
    btnHar.addEventListener('click', () => {
      const harJson = HarExporter.serialize(currentSession || {}, {
        rawScopeRules: localStorage.getItem('uw-scope-rules') || '',
        redactAuthHeaders: true
      });
      const host = currentSession?.primaryDomain || 'capture';
      triggerDownload(harJson, `underweb-${host}.har`, 'application/json');
    });
  }

  // 1. Findings Triage with CVSS ratings & Signal-First Filter
  const triageModeSelect = document.getElementById('bountyTriageModeSelect');
  const savedMode = localStorage.getItem('uw-triage-mode') || 'SIGNAL_FIRST';
  if (triageModeSelect && !triageModeSelect._initialized) {
    triageModeSelect._initialized = true;
    triageModeSelect.value = savedMode;
  }
  if (triageModeSelect && !triageModeSelect._bound) {
    triageModeSelect._bound = true;
    triageModeSelect.addEventListener('change', () => {
      localStorage.setItem('uw-triage-mode', triageModeSelect.value);
      renderBugBountyTab(currentSecurityReport);
    });
  }

  const activeTriageMode = triageModeSelect ? triageModeSelect.value : savedMode;
  const scopedFindings = (sec.findings || []).filter(f => f.inScope !== false);
  const { filtered: triageFindings, stats: tStats } = BountyTriageFilter.filter(scopedFindings, activeTriageMode);

  const triageList = document.getElementById('bountyTriageList');
  const findingCountBadge = document.getElementById('bountyFindingCountBadge');

  if (findingCountBadge) {
    findingCountBadge.textContent = `${triageFindings.length} Shown (${tStats.tier1Count} High-Signal • ${tStats.tier3Count} Hidden Noise)`;
    findingCountBadge.className = `badge ${tStats.tier1Count > 0 ? 'badge-rose' : (triageFindings.length > 0 ? 'badge-amber' : 'badge-emerald')}`;
  }

  if (triageList) {
    triageList.innerHTML = '';
    if (triageFindings.length === 0) {
      triageList.innerHTML = '<div class="empty-state" style="padding: 16px; font-size: 12px; text-align: center; color: var(--text-secondary);">No high-signal findings match current triage/scope filters. Switch mode above to inspect informational items.</div>';
    } else {
      triageFindings.forEach(f => {
        const cvss = BountyReportGenerator.deriveCvssFromFinding(f);
        const card = document.createElement('div');
        card.className = 'finding-item';
        card.style.borderLeft = f.severity === 'CRITICAL' ? '3px solid #f43f5e' : f.severity === 'HIGH' ? '3px solid #fb7185' : '3px solid #f59e0b';
        card.style.marginBottom = '8px';
        const tierLabel = f.bountyTriage?.tier === 'TIER_1_SUBMITTABLE_LEAD'
          ? '<span class="badge badge-rose" style="font-size:10px;">HIGH-SIGNAL LEAD</span>'
          : (f.bountyTriage?.tier === 'TIER_2_MANUAL_VERIFY'
            ? '<span class="badge badge-amber" style="font-size:10px;">VERIFY AUTH/IMPACT</span>'
            : '<span class="badge badge-neutral" style="font-size:10px;">HARDENING / OOS</span>');

        card.innerHTML = `
          <div class="finding-header" style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px;">
            <div>
              <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                <span class="finding-title" style="font-weight:700;">${escapeHtml(f.title)}</span>
                <span class="badge ${f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'badge-rose' : 'badge-amber'}">${f.severity}</span>
                ${tierLabel}
                <span class="badge badge-slate" style="font-family:monospace; font-size:10.5px;">CVSS: ${cvss.score} (${cvss.severity})</span>
                ${f.cwe ? `<span class="badge badge-cyan" style="font-size:10px;">${f.cwe}</span>` : ''}
              </div>
              <div class="finding-desc" style="margin-top:4px;">${escapeHtml(f.explanation || f.description || '')}</div>
            </div>
            <div style="display:flex; gap:6px; flex-shrink:0;">
              <button class="btn btn-outline btn-sm btn-copy-poc" style="font-size:11px; padding:3px 8px;">Copy cURL</button>
              <button class="btn btn-primary btn-sm btn-gen-report" style="font-size:11px; padding:3px 8px;">Report</button>
            </div>
          </div>
          <div style="font-size:10.5px; font-family:var(--font-mono); color:var(--text-secondary); margin-top:6px; display:flex; gap:12px; flex-wrap:wrap;">
            <span>Vector: <code>${cvss.vector}</code></span>
            <span>Target: <code>${escapeHtml(f.affectedUrl || targetUrl)}</code></span>
          </div>
        `;

        card.querySelector('.btn-copy-poc')?.addEventListener('click', (e) => {
          e.stopPropagation();
          const curl = BountyReportGenerator.generateCurlCommand(f, { targetUrl });
          if (navigator.clipboard) {
            navigator.clipboard.writeText(curl).then(() => {
              const btn = card.querySelector('.btn-copy-poc');
              if (btn) {
                const orig = btn.textContent;
                btn.textContent = 'Copied!';
                setTimeout(() => { btn.textContent = orig; }, 1500);
              }
            });
          }
        });

        card.querySelector('.btn-gen-report')?.addEventListener('click', (e) => {
          e.stopPropagation();
          openBountyModalForFinding(f);
        });

        triageList.appendChild(card);
      });
    }
  }

  // 2. Presigned Cloud Storage URLs & Exposed Documents
  const exposedTbody = document.getElementById('bountyExposedAssetsTbody');
  const exposedBadge = document.getElementById('bountyExposedAssetsCountBadge');
  const exposedDocs = sec.exposedDocuments || [];
  const presigned = sec.presignedUrls || [];
  const totalAssets = exposedDocs.length + presigned.length;

  if (exposedBadge) {
    exposedBadge.textContent = `${totalAssets} Asset${totalAssets === 1 ? '' : 's'}`;
    exposedBadge.className = `badge ${totalAssets > 0 ? 'badge-amber' : 'badge-neutral'}`;
  }

  if (exposedTbody) {
    if (totalAssets === 0) {
      exposedTbody.innerHTML = '<tr><td colspan="5" style="padding: 12px; text-align: center; color: var(--text-secondary);">No presigned cloud URLs or sensitive documents observed in transit.</td></tr>';
    } else {
      exposedTbody.innerHTML = '';

      presigned.forEach(p => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const expText = p.expiresAt ? p.expiresAt.toISOString().replace('T', ' ').slice(0, 19) : (p.durationSeconds ? `${p.durationSeconds}s` : 'Unknown');
        const statusBadge = p.isExpired ? '<span class="badge badge-neutral">Expired</span>' : (p.isLongLived ? '<span class="badge badge-rose">Long-Lived (>7d)</span>' : '<span class="badge badge-emerald">Active</span>');

        tr.innerHTML = `
          <td style="padding: 8px 12px;"><span class="badge badge-cyan">${escapeHtml(p.providerName || p.provider)}</span></td>
          <td style="padding: 8px 12px; font-family: monospace; word-break: break-all; max-width: 320px;">${escapeHtml(p.path || p.url)}</td>
          <td style="padding: 8px 12px; font-family: monospace;">${expText}</td>
          <td style="padding: 8px 12px; font-family: monospace;">${escapeHtml(p.cacheControl || 'None')}</td>
          <td style="padding: 8px 12px;">${statusBadge}</td>
        `;
        exposedTbody.appendChild(tr);
      });

      exposedDocs.forEach(d => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        tr.innerHTML = `
          <td style="padding: 8px 12px;"><span class="badge badge-rose">${escapeHtml(d.extension)} File</span></td>
          <td style="padding: 8px 12px; font-family: monospace; word-break: break-all; max-width: 320px;">${escapeHtml(d.url)}</td>
          <td style="padding: 8px 12px; color: var(--text-secondary);">Permanent (Static Web)</td>
          <td style="padding: 8px 12px; color: var(--text-secondary);">-</td>
          <td style="padding: 8px 12px;"><span class="badge badge-rose">Exposed</span></td>
        `;
        exposedTbody.appendChild(tr);
      });
    }
  }

  // 3. Parameter Attack Surface Matrix
  const paramTbody = document.getElementById('bountyParamTbody');
  const paramBadge = document.getElementById('bountyParamCountBadge');
  const params = sec.parameters || [];
  const domSinks = sec.domSinks || [];
  const totalParams = params.length + domSinks.length;

  if (paramBadge) {
    paramBadge.textContent = `${totalParams} Parameter${totalParams === 1 ? '' : 's'}`;
    paramBadge.className = `badge ${totalParams > 0 ? 'badge-cyan' : 'badge-neutral'}`;
  }

  if (paramTbody) {
    if (totalParams === 0) {
      paramTbody.innerHTML = '<tr><td colspan="6" style="padding: 12px; text-align: center; color: var(--text-secondary);">No candidate attack surface parameters discovered in requests or forms.</td></tr>';
    } else {
      paramTbody.innerHTML = '';

      params.forEach(p => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const catBadgeClass = p.category === 'IDOR_SINK' ? 'badge-rose' : p.category === 'SSRF_REDIRECT' ? 'badge-amber' : p.category === 'AUTH_TOKEN' ? 'badge-rose' : 'badge-cyan';

        tr.innerHTML = `
          <td style="padding: 8px 12px;"><span class="badge ${catBadgeClass}">${p.category}</span></td>
          <td style="padding: 8px 12px; font-weight: 700; font-family: monospace;">${escapeHtml(p.name)}</td>
          <td style="padding: 8px 12px; font-family: monospace; max-width: 200px; word-break: break-all;">${escapeHtml(p.endpoint)}</td>
          <td style="padding: 8px 12px; font-family: monospace; color: var(--text-secondary);">${escapeHtml(p.value || '-')}</td>
          <td style="padding: 8px 12px; font-size: 11px;">${escapeHtml(p.source || 'Query String')}</td>
          <td style="padding: 8px 12px;"><span class="badge badge-slate" style="font-size: 10px;">${p.cwe || 'CWE-200'}</span></td>
        `;
        paramTbody.appendChild(tr);
      });

      domSinks.forEach(s => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        tr.innerHTML = `
          <td style="padding: 8px 12px;"><span class="badge badge-rose">${s.category}</span></td>
          <td style="padding: 8px 12px; font-weight: 700; font-family: monospace;">${escapeHtml(s.name)}</td>
          <td style="padding: 8px 12px; font-family: monospace; max-width: 200px; word-break: break-all;">${escapeHtml(s.endpoint)}</td>
          <td style="padding: 8px 12px; font-family: monospace; color: var(--text-secondary);">${escapeHtml(s.sinkDetail || '-')}</td>
          <td style="padding: 8px 12px; font-size: 11px;">${escapeHtml(s.source)}</td>
          <td style="padding: 8px 12px;"><span class="badge badge-slate" style="font-size: 10px;">${s.cwe}</span></td>
        `;
        paramTbody.appendChild(tr);
      });
    }
  }

  // 4. PostMessage & Cross-Window Security Matrix
  const pmData = sec.postMessage || {};
  const listeners = pmData.listeners || [];
  const dispatches = pmData.dispatches || [];
  const pmIframes = pmData.iframes || [];

  const pmRiskBadge = document.getElementById('postMessageRiskBadge');
  const pmWildcardBadge = document.getElementById('postMessageWildcardBadge');
  const pmListenersTbody = document.getElementById('postMessageListenersTbody');
  const pmDispatchesTbody = document.getElementById('postMessageDispatchesTbody');
  const pmIframesTbody = document.getElementById('postMessageIframesTbody');

  if (pmRiskBadge) {
    pmRiskBadge.textContent = `${listeners.length} Listener${listeners.length === 1 ? '' : 's'}`;
    pmRiskBadge.className = `badge ${listeners.length > 0 ? 'badge-cyan' : 'badge-neutral'}`;
  }

  const hasWildcard = dispatches.some(d => d.isWildcard);
  if (pmWildcardBadge) {
    pmWildcardBadge.style.display = hasWildcard ? 'inline-block' : 'none';
  }

  if (pmListenersTbody) {
    if (listeners.length === 0) {
      pmListenersTbody.innerHTML = '<tr><td colspan="6" style="padding: 10px; text-align: center; color: var(--text-secondary);">No window message listeners observed.</td></tr>';
    } else {
      pmListenersTbody.innerHTML = '';
      listeners.forEach(l => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const originCheckBadge = l.hasOriginCheck ? '<span class="badge badge-emerald">Verified</span>' : '<span class="badge badge-rose">Missing Origin Check</span>';
        const riskBadge = l.risk === 'CRITICAL' || l.risk === 'HIGH' ? '<span class="badge badge-rose">' + l.risk + '</span>' : (l.risk === 'MEDIUM' ? '<span class="badge badge-amber">MEDIUM</span>' : '<span class="badge badge-emerald">SAFE</span>');
        const sinksText = l.taintedSinks && l.taintedSinks.length > 0 ? l.taintedSinks.map(s => '<span class="badge badge-rose" style="font-size:10px;">' + escapeHtml(s) + '</span>').join(' ') : '<span style="color:var(--text-secondary); font-size:11px;">None</span>';

        tr.innerHTML = `
          <td style="padding: 6px 10px; font-weight: 700; font-family: monospace;">${escapeHtml(l.id)}</td>
          <td style="padding: 6px 10px;">${originCheckBadge}</td>
          <td style="padding: 6px 10px; font-family: monospace; font-size: 11px;">${escapeHtml(l.originCheckType || 'NONE')}</td>
          <td style="padding: 6px 10px; font-family: monospace; font-size: 11px; max-width: 280px; word-break: break-all; color: var(--text-secondary);">${escapeHtml(l.snippet || '-')}</td>
          <td style="padding: 6px 10px;">${sinksText}</td>
          <td style="padding: 6px 10px;">${riskBadge}</td>
        `;
        pmListenersTbody.appendChild(tr);
      });
    }
  }

  if (pmDispatchesTbody) {
    if (dispatches.length === 0) {
      pmDispatchesTbody.innerHTML = '<tr><td colspan="3" style="padding: 8px; text-align: center; color: var(--text-secondary);">No outbound postMessage calls recorded.</td></tr>';
    } else {
      pmDispatchesTbody.innerHTML = '';
      dispatches.forEach(d => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const originDisplay = d.isWildcard ? '<span class="badge badge-rose">* (Wildcard)</span>' : `<span class="badge badge-cyan">${escapeHtml(d.targetOrigin)}</span>`;
        tr.innerHTML = `
          <td style="padding: 6px 8px;">${originDisplay}</td>
          <td style="padding: 6px 8px;">${d.isWildcard ? '<span class="badge badge-rose">YES</span>' : '<span class="badge badge-emerald">NO</span>'}</td>
          <td style="padding: 6px 8px; font-family: monospace; font-size: 10.5px; max-width: 180px; word-break: break-all;">${escapeHtml(d.preview || '-')}</td>
        `;
        pmDispatchesTbody.appendChild(tr);
      });
    }
  }

  if (pmIframesTbody) {
    if (pmIframes.length === 0) {
      pmIframesTbody.innerHTML = '<tr><td colspan="3" style="padding: 8px; text-align: center; color: var(--text-secondary);">No iframes detected in DOM.</td></tr>';
    } else {
      pmIframesTbody.innerHTML = '';
      pmIframes.forEach(f => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const postureBadge = f.isRisky ? `<span class="badge badge-rose">${escapeHtml(f.reason)}</span>` : '<span class="badge badge-emerald">Isolated</span>';
        tr.innerHTML = `
          <td style="padding: 6px 8px; font-family: monospace; font-size: 11px; max-width: 160px; word-break: break-all;">${escapeHtml(f.src)}</td>
          <td style="padding: 6px 8px; font-family: monospace; font-size: 11px;">${escapeHtml(f.sandboxFlags || 'None')}</td>
          <td style="padding: 6px 8px;">${postureBadge}</td>
        `;
        pmIframesTbody.appendChild(tr);
      });
    }
  }

  // 5. Declarative Passive Rule Engine (Nuclei-Style)
  const tplAudit = sec.templateAudit || { matches: [], stats: {} };
  const tplBadge = document.getElementById('templateEngineBadge');
  const tplList = document.getElementById('templateEngineMatchesList');
  if (tplBadge) {
    const mCount = (tplAudit.matches || []).length;
    const totalEval = tplAudit.stats?.templatesEvaluated || 0;
    tplBadge.textContent = `${mCount} Hit${mCount === 1 ? '' : 's'} / ${totalEval} Rules`;
    tplBadge.className = `badge ${mCount > 0 ? 'badge-rose' : 'badge-emerald'}`;
  }
  if (tplList) {
    const matches = tplAudit.matches || [];
    if (matches.length === 0) {
      tplList.innerHTML = '<span style="color:var(--text-secondary);">No declarative passive templates matched observed telemetry.</span>';
    } else {
      tplList.innerHTML = matches.map(m => {
        const cls = (m.severity === 'CRITICAL' || m.severity === 'HIGH') ? 'badge-rose' : (m.severity === 'MEDIUM' ? 'badge-amber' : 'badge-cyan');
        return `<div style="margin-bottom:6px; padding:6px 8px; background:var(--bg-muted); border-radius:4px; border:1px solid var(--border);"><span class="badge ${cls}" style="font-size:10px;">${escapeHtml(m.severity)}</span> <code>${escapeHtml(m.templateId)}</code> — <strong>${escapeHtml(m.name)}</strong><div style="font-size:11px; color:var(--text-secondary); margin-top:2px;">${escapeHtml(m.evidence)}</div></div>`;
      }).join('');
    }
  }

  const tplTextarea = document.getElementById('customTemplatesInput');
  const secListInput = document.getElementById('customSecListInput');
  const rulesStatus = document.getElementById('customRulesStatus');
  if (tplTextarea && !tplTextarea._initialized) {
    tplTextarea._initialized = true;
    tplTextarea.value = localStorage.getItem('uw-custom-templates') || '';
  }
  if (secListInput && !secListInput._initialized) {
    secListInput._initialized = true;
    secListInput.value = localStorage.getItem('uw-custom-seclist') || '';
  }

  const btnSaveRules = document.getElementById('btnSaveCustomRules');
  if (btnSaveRules && !btnSaveRules._bound) {
    btnSaveRules._bound = true;
    btnSaveRules.addEventListener('click', () => {
      const rawTpl = tplTextarea ? tplTextarea.value.trim() : '';
      const rawWords = secListInput ? secListInput.value.trim() : '';
      const parsed = rawTpl ? TemplateEngine.parseCustomTemplates(rawTpl) : { templates: [], errors: [] };
      localStorage.setItem('uw-custom-templates', rawTpl);
      localStorage.setItem('uw-custom-seclist', rawWords);
      if (rulesStatus) {
        rulesStatus.textContent = parsed.errors.length > 0
          ? `Saved with warning: ${parsed.errors[0]}`
          : `Active: ${parsed.templates.length} custom rule(s)`;
      }
      renderSecurityTab(lastObservedCookies);
    });
  }

  const btnResetRules = document.getElementById('btnResetCustomRules');
  if (btnResetRules && !btnResetRules._bound) {
    btnResetRules._bound = true;
    btnResetRules.addEventListener('click', () => {
      localStorage.removeItem('uw-custom-templates');
      localStorage.removeItem('uw-custom-seclist');
      if (tplTextarea) tplTextarea.value = '';
      if (secListInput) secListInput.value = '';
      if (rulesStatus) rulesStatus.textContent = 'Custom rules cleared.';
      renderSecurityTab(lastObservedCookies);
    });
  }

  // 6. SecLists Passive Route & Parameter Intelligence
  const secList = sec.secListIntel || { hits: [], stats: {} };
  const secBadge = document.getElementById('secListHitsBadge');
  const secListEl = document.getElementById('secListHitsList');
  if (secBadge) {
    const cnt = (secList.hits || []).length;
    secBadge.textContent = `${cnt} Hit${cnt === 1 ? '' : 's'}`;
    secBadge.className = `badge ${cnt > 0 ? 'badge-amber' : 'badge-neutral'}`;
  }
  if (secListEl) {
    const hits = secList.hits || [];
    if (hits.length === 0) {
      secListEl.innerHTML = '<span style="color:var(--text-secondary);">No sensitive SecList pattern hits observed in passive telemetry.</span>';
    } else {
      secListEl.innerHTML = hits.slice(0, 30).map(h => {
        const cls = h.severity === 'HIGH' ? 'badge-rose' : (h.severity === 'MEDIUM' ? 'badge-amber' : 'badge-cyan');
        return `<div style="margin-bottom:6px;"><span class="badge ${cls}" style="font-size:10px;">${escapeHtml(h.bucket)}</span> <code>${escapeHtml(h.artifact)}</code><div style="font-size:11px; color:var(--text-secondary);">${escapeHtml(h.reason)}</div></div>`;
      }).join('');
    }
  }

  // 7. Sink-to-Defense Verification Matrix & CLI Handoff
  const sdm = sec.sinkDefenseMatrix || [];
  const sdmBadge = document.getElementById('sinkDefenseBadge');
  const sdmList = document.getElementById('sinkDefenseMatrixList');
  const cliPre = document.getElementById('cliHandoffPreview');
  const cli = sec.cliHandoff || { urlsTxt: '', nucleiCmd: '', semgrepCmd: '', curlAuditCmd: '' };
  if (sdmBadge) {
    sdmBadge.textContent = `${sdm.length} Surface${sdm.length === 1 ? '' : 's'}`;
    sdmBadge.className = `badge ${sdm.length > 0 ? 'badge-amber' : 'badge-emerald'}`;
  }
  if (sdmList) {
    if (sdm.length === 0) {
      sdmList.innerHTML = '<span style="color:var(--text-secondary);">No active sink-to-defense matrices triggered for this target.</span>';
    } else {
      sdmList.innerHTML = sdm.map(m => `
        <div style="margin-bottom:8px; padding:8px 10px; background:var(--bg-muted); border:1px solid var(--border); border-radius:4px;">
          <strong>${escapeHtml(m.sinkCategory)}</strong> (${m.observedCount})
          <div style="font-size:11px; color:var(--text-secondary); margin-top:2px;"><strong>Vectors Blocked by Controls:</strong> ${escapeHtml(m.vectorClasses.join(' • '))}</div>
          <div style="font-size:11px; color:#10b981; margin-top:2px;"><strong>Defense Control:</strong> ${escapeHtml(m.defenseControl)}</div>
          <div style="font-size:10.5px; font-family:monospace; color:var(--text-muted); margin-top:2px;">Canary (localhost lab): ${escapeHtml(m.localhostCanary)}</div>
        </div>
      `).join('');
    }
  }
  if (cliPre) {
    cliPre.textContent = [cli.curlAuditCmd, '', cli.nucleiCmd, '', cli.semgrepCmd].filter(Boolean).join('\n');
  }

  const bindCopyCli = (btnId, getText) => {
    const btn = document.getElementById(btnId);
    if (btn && !btn._bound) {
      btn._bound = true;
      btn.addEventListener('click', () => {
        const txt = getText();
        if (navigator.clipboard && txt) {
          navigator.clipboard.writeText(txt).then(() => {
            const orig = btn.textContent;
            btn.textContent = 'Copied!';
            setTimeout(() => { btn.textContent = orig; }, 1400);
          }).catch(() => {});
        }
      });
    }
  };
  bindCopyCli('btnCopyCliUrls', () => (currentSecurityReport?.cliHandoff?.urlsTxt) || '');
  bindCopyCli('btnCopyCliNuclei', () => (currentSecurityReport?.cliHandoff?.nucleiCmd) || '');
  bindCopyCli('btnCopyCliSemgrep', () => (currentSecurityReport?.cliHandoff?.semgrepCmd) || '');
}

function showFindingModal(f) {
  const modal = document.getElementById('evidenceModal');
  const title = document.getElementById('modalTechTitle');
  const body = document.getElementById('modalBody');
  if (!modal || !title || !body) return;

  title.textContent = `Security Finding: ${f.title}`;

  let sevBadge = 'badge-amber';
  if (f.severity === 'CRITICAL' || f.severity === 'HIGH') sevBadge = 'badge-rose';
  else if (f.severity === 'LOW') sevBadge = 'badge-cyan';
  else if (f.severity === 'INFO') sevBadge = 'badge-neutral';

  body.innerHTML = `
    <div style="display: flex; flex-direction: column; gap: 14px;">
      <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
        <span class="badge ${sevBadge}" style="font-size: 12px; font-weight: 700; padding: 4px 10px;">${escapeHtml(f.severity)}</span>
        <span class="badge badge-slate" style="font-size: 12px; padding: 4px 10px;">Category: ${escapeHtml(f.category)}</span>
        <span class="badge badge-cyan" style="font-size: 12px; padding: 4px 10px;">Scope: ${escapeHtml(f.resourceScope || 'MAIN_DOCUMENT')}</span>
        <span class="badge badge-neutral" style="font-size: 12px; padding: 4px 10px;">Party: ${escapeHtml(f.partyScope || 'FIRST_PARTY')}</span>
        <span class="badge ${f.confidence === 'HIGH' ? 'badge-emerald' : 'badge-amber'}" style="font-size: 12px; padding: 4px 10px;">Confidence: ${escapeHtml(f.confidence || 'HIGH')}</span>
        <span class="badge ${f.isConfirmedExploit ? 'badge-rose' : (f.isControlMissing ? 'badge-amber' : 'badge-neutral')}" style="font-size: 12px; padding: 4px 10px;">Type: ${f.isConfirmedExploit ? 'Confirmed Exploit Path' : (f.isControlMissing ? 'Missing Defense Control' : 'Potential Misconfiguration')}</span>
        ${f.scoreDeduction > 0 ? `<span class="badge badge-rose" style="font-size: 12px; padding: 4px 10px;">Score Impact: -${escapeHtml(f.scoreDeduction)} pts</span>` : '<span class="badge badge-emerald" style="font-size: 12px; padding: 4px 10px;">No score penalty</span>'}
      </div>

      <div>
        <div class="finding-field-label">Affected URL / Resource</div>
        <div class="finding-field-value">${escapeHtml(f.affectedUrl || 'Main Document URL')}</div>
      </div>

      ${f.resourceType ? `
        <div>
          <div class="finding-field-label">Resource Type</div>
          <div class="finding-field-value">${escapeHtml(f.resourceType)}</div>
        </div>
      ` : ''}

      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px;">
        <div>
          <div class="finding-field-label">Observed Evidence</div>
          <div class="finding-field-value" style="color: #f43f5e;">${escapeHtml(f.evidence || f.observed || 'None')}</div>
        </div>
        <div>
          <div class="finding-field-label">Expected Security Baseline</div>
          <div class="finding-field-value" style="color: #10b981;">${escapeHtml(f.expected || 'Active')}</div>
        </div>
      </div>

      <div>
        <div class="finding-field-label">Technical Details & Risk Assessment</div>
        <div style="font-size: 12.5px; color: var(--text-primary); line-height: 1.5; background: var(--bg-muted); padding: 10px; border-radius: 4px;">
          ${escapeHtml(f.explanation || f.description || '')}
        </div>
      </div>

      ${f.plainEnglish ? `
        <div style="background: rgba(59, 130, 246, 0.08); border: 1px solid rgba(59, 130, 246, 0.3); padding: 10px; border-radius: 6px; font-size: 12px; line-height: 1.5;">
          <strong style="color: var(--accent);">Plain-English Summary:</strong> ${escapeHtml(f.plainEnglish.whatIsOpen)}<br/>
          <strong>How It Can Be Abused:</strong> ${escapeHtml(f.plainEnglish.hackerAngle)}<br/>
          <strong>Simple Fix:</strong> ${escapeHtml(f.plainEnglish.simpleFix)}
        </div>
      ` : ''}

      ${f.blueprint ? `
        <div>
          <div class="finding-field-label" style="display:flex; justify-content:space-between; align-items:center;">
            <span>How Attackers Abuse This Weakness</span>
            ${f.blueprint.priorityOrder ? `<span class="badge ${f.severity === 'CRITICAL' ? 'badge-rose' : (f.severity === 'HIGH' ? 'badge-amber' : 'badge-slate')}" style="font-size:10px;">${escapeHtml(f.blueprint.priorityOrder)}</span>` : ''}
          </div>
          <div style="font-size: 12px; color: var(--text-secondary); line-height: 1.45; background: rgba(245, 158, 11, 0.08); border: 1px solid rgba(245, 158, 11, 0.25); padding: 10px; border-radius: 4px;">
            ${escapeHtml(f.blueprint.howHackersAbuse)}
          </div>
        </div>
        <div>
          <div class="finding-field-label" style="display:flex; justify-content:space-between; align-items:center;">
            <span>Exact Solution / Copy-Paste Fix${f.blueprint.stackHint && f.blueprint.stackHint !== 'generic' ? ` (${escapeHtml(f.blueprint.stackHint)})` : ''}</span>
            <button type="button" class="btn btn-outline btn-sm btn-copy-finding-fix" style="font-size:10px; padding:2px 8px;">Copy Fix</button>
          </div>
          <pre class="finding-fix-code" style="margin: 0; font-size: 11px; font-family: monospace; background: var(--bg-muted); padding: 10px; border-radius: 4px; overflow-x: auto; white-space: pre-wrap;">${escapeHtml(f.blueprint.exactFix)}</pre>
        </div>
        ${f.blueprint.verifyFix ? `
          <div style="font-size: 11.5px; color: var(--text-secondary); line-height: 1.45; background: rgba(16, 185, 129, 0.07); border: 1px solid rgba(16, 185, 129, 0.25); padding: 8px 10px; border-radius: 4px;">
            <strong style="color: #10b981;">Verify Fix:</strong> ${escapeHtml(f.blueprint.verifyFix)}
          </div>
        ` : ''}
      ` : ''}

      ${f.fieldGuide ? `
        <div style="background: rgba(99, 102, 241, 0.08); border: 1px solid rgba(99, 102, 241, 0.3); padding: 10px; border-radius: 6px; font-size: 12px; line-height: 1.5;">
          <strong style="color: #6366f1;">Security Field Guide — ${escapeHtml(f.fieldGuide.topic)}</strong>
          ${f.line > 1 ? ` <span class="badge badge-slate" style="font-size:10px;">Line ${escapeHtml(f.line)}:${escapeHtml(f.column || 1)}</span>` : ''}
          <div style="margin-top:4px;"><strong>Mechanism:</strong> ${escapeHtml(f.fieldGuide.mechanism)}</div>
          <div style="margin-top:4px;"><strong>Authorized Check:</strong> <code>${escapeHtml(f.fieldGuide.authorizedVerification)}</code></div>
          <div style="margin-top:4px; font-size:11px; color:var(--text-secondary);"><strong>DevTools / Ref:</strong> ${escapeHtml(f.fieldGuide.devToolsCheck)} (${escapeHtml(f.fieldGuide.reference)})</div>
        </div>
      ` : ''}

      ${f.remediation ? `
        <div>
          <div class="finding-field-label">Recommended Remediation</div>
          <div style="font-size: 12px; color: var(--text-secondary); line-height: 1.5; background: rgba(16, 185, 129, 0.08); border-left: 3px solid #10b981; padding: 10px; border-radius: 4px;">
            ${escapeHtml(f.remediation)}
          </div>
        </div>
      ` : ''}

      ${f.limitations ? `
        <div>
          <div class="finding-field-label">Limitations of Passive Observation</div>
          <div style="font-size: 11.5px; color: var(--text-muted); line-height: 1.4; background: rgba(148, 163, 184, 0.1); border-left: 3px solid #64748b; padding: 8px 10px; border-radius: 4px; font-style: italic;">
            ${escapeHtml(f.limitations)}
          </div>
        </div>
      ` : ''}
    </div>
  `;

  const copyFixBtn = body.querySelector('.btn-copy-finding-fix');
  if (copyFixBtn) {
    copyFixBtn.addEventListener('click', () => {
      const code = body.querySelector('.finding-fix-code')?.textContent || '';
      if (!code) return;
      navigator.clipboard?.writeText(code).then(() => {
        copyFixBtn.textContent = 'Copied!';
        setTimeout(() => { copyFixBtn.textContent = 'Copy Fix'; }, 1400);
      }).catch(() => {});
    });
  }

  modal.classList.add('active');
}

function renderApisTab() {
  const badge = document.getElementById('apiCountBadge');
  if (badge) badge.textContent = `${catalogedApis.length} Endpoints`;
  const container = document.getElementById('apiListContainer');
  if (!container) return;
  container.innerHTML = '';

  if (catalogedApis.length === 0) {
    container.innerHTML = '<div class="empty-state">No REST or GraphQL API transactions observed yet.</div>';
    return;
  }

  catalogedApis.forEach(api => {
    container.innerHTML += `
      <div class="api-item">
        <div>
          <span class="method-tag method-${api.method.toLowerCase()}">${api.method}</span>
          <span style="margin-left: 8px;">${api.path}</span>
        </div>
        <div>
          <span class="badge badge-slate">${api.apiType}</span>
          <span class="badge badge-cyan">${api.callCount} calls</span>
        </div>
      </div>
    `;
  });
}

function renderLearnTab(filterQuery = '') {
  const container = document.getElementById('learnGrid');
  container.innerHTML = '';

  for (const [id, entry] of Object.entries(KNOWLEDGE_BASE)) {
    if (filterQuery && !entry.name.toLowerCase().includes(filterQuery) && !entry.what.toLowerCase().includes(filterQuery)) {
      continue;
    }

    const card = document.createElement('div');
    card.className = 'learn-card';
    card.innerHTML = `
      <div class="learn-card-title">${entry.name}</div>
      <div class="learn-section">
        <span class="learn-section-label">WHAT</span>
        <span class="learn-section-text">${entry.what}</span>
      </div>
      <div class="learn-section">
        <span class="learn-section-label">WHY</span>
        <span class="learn-section-text">${entry.why}</span>
      </div>
      <div class="learn-section">
        <span class="learn-section-label">HOW</span>
        <span class="learn-section-text">${entry.how}</span>
      </div>
      <div class="learn-section">
        <span class="learn-section-label">EVIDENCE</span>
        <span class="learn-section-text">${entry.evidence}</span>
      </div>
      <div class="learn-section">
        <span class="learn-section-label">REAL-WORLD USE</span>
        <span class="learn-section-text">${entry.realWorldUse}</span>
      </div>
    `;
    container.appendChild(card);
  }
}

async function renderHistoryTab() {
  const rawSessions = await StorageManager.getAllSessions();
  const sessions = rawSessions.map(r => StorageManager.unwrapSnapshot(r));
  const container = document.getElementById('historyTableContainer');
  if (container) {
    container.innerHTML = '';
    if (sessions.length === 0) {
      container.innerHTML = '<div class="empty-state">No historical snapshots saved yet.</div>';
    } else {
      sessions.forEach(s => {
        container.innerHTML += `
          <div class="privacy-item" style="margin-bottom: 6px;">
            <span><strong>${escapeHtml(s.primaryDomain)}</strong> (${escapeHtml(new Date(s.startTime).toLocaleString())})</span>
            <span class="badge badge-cyan">${escapeHtml(s.stats?.totalRequests || 0)} reqs</span>
          </div>
        `;
      });
    }
  }

  const selectB = document.getElementById('compareSelectB');
  const diffResultEl = document.getElementById('sessionDiffResult');
  const diffStatusBadge = document.getElementById('historyDiffStatusBadge');
  if (selectB) {
    selectB.innerHTML = '<option value="">Select a previously inspected site...</option>';
    sessions.forEach(s => {
      selectB.innerHTML += `<option value="${escapeHtml(s.id)}">${escapeHtml(s.primaryDomain)} (${escapeHtml(new Date(s.startTime).toLocaleTimeString())})</option>`;
    });

    selectB.onchange = () => {
      const selected = sessions.find(s => String(s.id) === String(selectB.value));
      const bMetrics = document.getElementById('siteBMetrics');
      if (selected && bMetrics) {
        bMetrics.innerHTML = `
          <div><strong>Domain:</strong> ${escapeHtml(selected.primaryDomain)}</div>
          <div><strong>Requests:</strong> ${escapeHtml(selected.stats?.totalRequests || 0)}</div>
          <div><strong>3rd Parties:</strong> ${escapeHtml(selected.stats?.thirdPartyCount || 0)}</div>
        `;
        if (currentSession && diffResultEl) {
          const diff = SessionDiffEngine.compare(currentSession, selected, currentSecurityReport);
          if (diffStatusBadge) {
            diffStatusBadge.textContent = diff.status;
            diffStatusBadge.className = `badge ${diff.status === 'REGRESSION_DETECTED' ? 'badge-rose' : (diff.status === 'IMPROVED' ? 'badge-emerald' : 'badge-neutral')}`;
          }
          const deltaPrefix = diff.scoreDelta > 0 ? '+' : '';
          const driftHtml = (diff.scriptVersionDrifts && diff.scriptVersionDrifts.length)
            ? `<div style="margin-top:8px; font-size:11px; color:var(--text-secondary);">
                 <strong>Script Version Drifts:</strong>
                 ${diff.scriptVersionDrifts.map(d => `<span class="badge badge-amber" style="margin-left:4px;">${escapeHtml(d.label)}: ${escapeHtml(d.fromVersion)} &rarr; ${escapeHtml(d.toVersion)}</span>`).join('')}
               </div>`
            : '';
          const newScriptsHtml = (diff.newThirdPartyScripts && diff.newThirdPartyScripts.length)
            ? `<div style="margin-top:6px; font-size:11px; color:var(--text-secondary);"><strong>New 3rd-Party Scripts (${diff.newThirdPartyScripts.length}):</strong> <code>${escapeHtml(diff.newThirdPartyScripts.slice(0, 4).join(', '))}</code></div>`
            : '';
          diffResultEl.innerHTML = `
            <div style="padding:12px; border-radius:6px; background:var(--bg-muted); border:1px solid var(--border); font-size:12px;">
              <strong>Posture Comparison:</strong> Grade ${escapeHtml(diff.gradeB)} (${diff.scoreB}) &rarr; Grade ${escapeHtml(diff.gradeA)} (${diff.scoreA})
              <span class="badge ${diff.scoreDelta < 0 ? 'badge-rose' : 'badge-emerald'}" style="margin-left:6px;">${deltaPrefix}${diff.scoreDelta} pts</span>
              <span style="margin-left:10px;">New Findings: <strong>${diff.newFindingsCount}</strong> | Resolved: <strong>${diff.resolvedFindingsCount}</strong> | New 3rd-Party Domains: <strong>${diff.newThirdPartyDomains.length}</strong> | New 3rd-Party Scripts: <strong>${(diff.newThirdPartyScripts || []).length}</strong></span>
              ${driftHtml}
              ${newScriptsHtml}
            </div>
          `;
        }
      }
    };
  }

  const aMetrics = document.getElementById('siteAMetrics');
  if (aMetrics && currentSession) {
    aMetrics.innerHTML = `
      <div><strong>Domain:</strong> ${escapeHtml(currentSession.primaryDomain)}</div>
      <div><strong>Requests:</strong> ${escapeHtml(currentSession.stats?.totalRequests || 0)}</div>
      <div><strong>3rd Parties:</strong> ${escapeHtml(currentSession.stats?.thirdPartyCount || 0)}</div>
    `;
  }
}

function handleNodeSelect(node) {
  const drawer = document.getElementById('nodeInspectorDrawer');
  const title = document.getElementById('drawerNodeTitle');
  const body = document.getElementById('drawerBody');

  if (!drawer) return;

  if (!node) {
    drawer.classList.remove('visible');
    return;
  }

  drawer.classList.add('visible');
  if (title) title.textContent = node.label || node.id;
  const inDeg = activeGraph ? activeGraph.getInDegree(node.id) : 0;
  const outDeg = activeGraph ? activeGraph.getOutDegree(node.id) : 0;

  if (body) {
    body.innerHTML = `
      <div style="margin-bottom: 8px;"><strong>Node Type:</strong> <span class="badge badge-rose" style="margin-left: 4px;">${escapeHtml(node.type)}</span></div>
      <div style="margin-bottom: 4px;"><strong>In-Degree:</strong> ${inDeg} (Incoming dependencies)</div>
      <div style="margin-bottom: 12px;"><strong>Out-Degree:</strong> ${outDeg} (Outgoing dependencies)</div>
      <div><strong>Metadata:</strong></div>
      <pre style="background: var(--bg-well); color: var(--text-primary); border: 1px solid var(--border); padding: 8px; border-radius: var(--radius-xs); font-size: 11px; overflow-x: auto; font-family: var(--font-mono); margin-top: 6px;">${JSON.stringify(node.metadata || {}, null, 2)}</pre>
    `;
  }
}

// Multi-Format Export Functions
function exportJson() {
  const data = JSON.stringify({
    session: currentSession,
    detectedTechs,
    catalogedApis,
    detectedTrackers
  }, null, 2);
  downloadBlob(data, `underweb-${currentSession.primaryDomain || 'report'}.json`, 'application/json');
}

function exportMarkdown() {
  const rep = currentSecurityReport || SecurityAnalyzer.analyze(currentSession || createEmptySession(0), []);
  const chains = Array.isArray(rep.veteranChains) ? rep.veteranChains : [];
  const findings = Array.isArray(rep.findings) ? rep.findings : [];
  const baas = (rep.baasSurface && rep.baasSurface.backends) || [];
  const uniqueThirdPartyDomains = Array.isArray(currentSession.thirdPartyDomains) ? currentSession.thirdPartyDomains.length : (currentSession.thirdPartyDomainsCount || 0);

  const md = `# Underweb Executive Security & Architecture Report: ${currentSession.primaryDomain || 'Website'}
Generated: ${new Date().toISOString()}
Target URL: ${currentSession.url}
Security Posture: **Grade ${rep.grade || 'N/A'} (${rep.score !== null ? `${rep.score}/100` : rep.assessmentState})** | Compliance: **${rep.compliance?.compliancePercent ?? 0}%** | Blast Radius: **${rep.blastRadius?.riskTier || 'N/A'}** | Live Bugs: **${rep.runtimeBugs?.stats?.totalBugs || 0}**

## 1. Veteran Attacker Risk Chains (How Weaknesses Connect & How to Fix)
${chains.length ? chains.map(c => `### [${c.severity}] ${c.title}
- **In Plain English:** ${c.simpleStory}
- **How Attackers Chain It:** ${c.howHackerExploits}
- **How to Fix:** ${(c.howToFix || []).join('; ')}`).join('\n\n') : '- No multi-layer exploit chains correlated on this session.'}

## 2. Cloud BaaS & Exposed Backends
${baas.length ? baas.map(b => `- **${b.provider}**: \`${b.endpoint}\` (Lock Check: ${b.lockCheck})`).join('\n') : '- No Cloud BaaS endpoints (Supabase, Firebase, Convex, Clerk, Auth0) observed.'}

## 3. Prioritized Security Findings & Runtime Bugs (${findings.length})
${findings.length ? findings.slice(0, 35).map(f => {
  const pe = f.plainEnglish || {};
  const bp = f.blueprint || {};
  const loc = f.line > 1 ? ` (Line ${f.line}:${f.column || 1})` : '';
  return `### [${f.severity}] ${f.title} ${f.cwe ? `(${f.cwe})` : ''}
- **Weak Spot:** \`${bp.weakSection || f.affectedUrl || '-'}\`${loc}
- **Priority:** ${bp.priorityOrder || f.severity}
- **Simple Explanation:** ${pe.whatIsOpen || f.explanation || ''}
- **How Hackers Use It:** ${bp.howHackersAbuse || pe.hackerAngle || ''}
- **Exact Fix:**
\`\`\`${bp.fixLanguage || ''}
${bp.exactFix || f.remediation || ''}
\`\`\`
- **Verify Fix:** ${bp.verifyFix || 'Reload and re-scan in Underweb to confirm the finding is resolved.'}`;
}).join('\n\n') : '- No security findings detected yet (reload target tab if HTTP headers were not captured).'}

## 4. Network Footprint
- Total Requests: ${currentSession.stats?.totalRequests || 0}
- Connected Unique Domains: ${currentSession.domainsCount || 0}
- Third-Party Domains: ${uniqueThirdPartyDomains}
- Third-Party Requests: ${currentSession.stats?.thirdPartyCount || 0}

## 5. Detected Technology Stack
${detectedTechs.map(t => `- **${t.name}** (${t.category}, ${t.confidence} confidence): ${t.explanation}`).join('\n')}

## 6. API Endpoints
${catalogedApis.map(a => `- \`${a.method} ${a.path}\` (${a.apiType})`).join('\n')}
`;
  downloadBlob(md, `underweb-${currentSession.primaryDomain || 'report'}.md`, 'text/markdown');
}

function exportCsv() {
  const headers = ['URL', 'Method', 'Status', 'Category', 'Size (Bytes)', 'Duration (ms)'];
  const rows = currentSession.requests.map(r => [
    `"${r.url}"`,
    r.method,
    r.status || '',
    r.category,
    r.size || 0,
    r.duration || 0
  ]);
  const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
  downloadBlob(csv, `underweb-network-${currentSession.primaryDomain || 'export'}.csv`, 'text/csv');
}

function downloadBlob(content, filename, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// ============================================================
// EXTENDED RECONNAISSANCE SUITE (PANELS 07 TO 12)
// ============================================================

let currentOpenApiSpec = null;

function renderOpenApiTab(sec) {
  const openApiData = (sec && sec.openApi) || {};
  currentOpenApiSpec = openApiData;
  const stats = openApiData.stats || { endpointCount: 0, operationCount: 0, host: '-' };

  const endpointsEl = document.getElementById('openapiEndpointsCount');
  const opsEl = document.getElementById('openapiOperationsCount');
  const hostEl = document.getElementById('openapiHostName');
  const previewEl = document.getElementById('openapiYamlPreview');

  if (endpointsEl) endpointsEl.textContent = stats.endpointCount || 0;
  if (opsEl) opsEl.textContent = stats.operationCount || 0;
  if (hostEl) hostEl.textContent = stats.host || '-';
  if (previewEl && openApiData.yaml) previewEl.textContent = openApiData.yaml;

  const btnYaml = document.getElementById('btnDownloadOpenApiYaml');
  if (btnYaml && !btnYaml._bound) {
    btnYaml._bound = true;
    btnYaml.addEventListener('click', () => {
      if (currentOpenApiSpec && currentOpenApiSpec.yaml) {
        downloadBlob(currentOpenApiSpec.yaml, `openapi-${currentSession.primaryDomain || 'spec'}.yaml`, 'text/yaml');
      }
    });
  }

  const btnJson = document.getElementById('btnDownloadOpenApiJson');
  if (btnJson && !btnJson._bound) {
    btnJson._bound = true;
    btnJson.addEventListener('click', () => {
      if (currentOpenApiSpec && currentOpenApiSpec.json) {
        downloadBlob(currentOpenApiSpec.json, `openapi-${currentSession.primaryDomain || 'spec'}.json`, 'application/json');
      }
    });
  }
}

function renderGraphqlTab(sec) {
  const gql = (sec && sec.graphql) || { operations: [] };
  const badge = document.getElementById('graphqlTotalCountBadge');
  const tbody = document.getElementById('graphqlOperationsTbody');

  const ops = gql.operations || [];
  if (badge) {
    badge.textContent = `${ops.length} Operation${ops.length === 1 ? '' : 's'}`;
    badge.className = `badge ${ops.length > 0 ? 'badge-cyan' : 'badge-neutral'}`;
  }

  if (tbody) {
    if (ops.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" style="padding:12px; text-align:center; color:var(--text-secondary);">No GraphQL operations observed yet.</td></tr>';
    } else {
      tbody.innerHTML = '';
      ops.forEach(op => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const typeBadge = op.type === 'MUTATION' ? 'badge-rose' : (op.type === 'SUBSCRIPTION' ? 'badge-amber' : 'badge-cyan');
        tr.innerHTML = `
          <td style="padding:8px 12px;"><span class="badge ${typeBadge}">${escapeHtml(op.type)}</span></td>
          <td style="padding:8px 12px; font-weight:700; font-family:monospace;">${escapeHtml(op.name)}</td>
          <td style="padding:8px 12px; font-family:monospace; max-width:200px; word-break:break-all;">${escapeHtml(op.endpoint)}</td>
          <td style="padding:8px 12px; font-family:monospace; color:var(--text-secondary);">${escapeHtml(op.fields.join(', ') || '-')}</td>
          <td style="padding:8px 12px; font-family:monospace; font-size:11px;">${escapeHtml(op.variables.join(', ') || 'None')}</td>
        `;
        tbody.appendChild(tr);
      });
    }
  }

  const sdlInfo = gql.sdl || { sdl: '# No GraphQL operations captured in this session yet.', typeCount: 0, fieldCount: 0 };
  const sdlPreviewEl = document.getElementById('graphqlSdlPreview');
  const sdlStatsEl = document.getElementById('graphqlSdlStatsBadge');
  const btnCopySdl = document.getElementById('btnCopyGraphqlSdl');
  const btnDownloadSdl = document.getElementById('btnDownloadGraphqlSdl');

  const sdlText = sdlInfo.sdl || '# No GraphQL operations captured in this session yet.';
  if (sdlPreviewEl) {
    sdlPreviewEl.textContent = sdlText;
  }
  if (sdlStatsEl) {
    const tCount = sdlInfo.typeCount || 0;
    const fCount = sdlInfo.fieldCount || 0;
    sdlStatsEl.textContent = `${tCount} Type${tCount === 1 ? '' : 's'} · ${fCount} Field${fCount === 1 ? '' : 's'}`;
    sdlStatsEl.className = `badge ${tCount > 0 ? 'badge-emerald' : 'badge-neutral'}`;
  }

  if (btnCopySdl && !btnCopySdl._bound) {
    btnCopySdl._bound = true;
    btnCopySdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      if (!text) return;
      navigator.clipboard?.writeText(text).then(() => {
        btnCopySdl.textContent = 'Copied!';
        setTimeout(() => { btnCopySdl.textContent = 'Copy SDL'; }, 1400);
      }).catch(() => {});
    });
  }

  if (btnDownloadSdl && !btnDownloadSdl._bound) {
    btnDownloadSdl._bound = true;
    btnDownloadSdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      const domain = String(currentSession?.primaryDomain || 'underweb').replace(/[^a-zA-Z0-9.-]/g, '_');
      downloadBlob(text, `${domain}-schema.graphql`, 'text/plain;charset=utf-8');
    });
  }
}

function renderSriTab(sec) {
  const sri = (sec && sec.sri) || { resources: [], stats: {} };
  const badge = document.getElementById('sriCoverageBadge');
  const tbody = document.getElementById('sriResourcesTbody');

  const resources = sri.resources || [];
  const stats = sri.stats || { coverageRate: 100 };

  if (badge) {
    badge.textContent = `${stats.coverageRate}% Covered`;
    badge.className = `badge ${stats.coverageRate < 80 ? 'badge-amber' : 'badge-emerald'}`;
  }

  if (tbody) {
    if (resources.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" style="padding:12px; text-align:center; color:var(--text-secondary);">No external scripts or stylesheets observed.</td></tr>';
    } else {
      tbody.innerHTML = '';
      resources.forEach(r => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const riskBadge = r.risk === 'HIGH_SUPPLY_CHAIN_RISK' ? '<span class="badge badge-rose">Missing SRI (Risk)</span>' : '<span class="badge badge-emerald">Verified / 1st Party</span>';
        const sriVal = r.integrityAlgorithm ? `<span class="badge badge-cyan">${r.integrityAlgorithm.toUpperCase()}</span>` : '<span style="color:var(--text-secondary); font-size:11px;">None</span>';
        tr.innerHTML = `
          <td style="padding:8px 12px;"><span class="badge badge-slate">${escapeHtml(r.type)}</span></td>
          <td style="padding:8px 12px; font-weight:700;">${escapeHtml(r.domain)}</td>
          <td style="padding:8px 12px; font-family:monospace; font-size:11px; max-width:280px; word-break:break-all;">${escapeHtml(r.url)}</td>
          <td style="padding:8px 12px;">${sriVal}</td>
          <td style="padding:8px 12px;">${riskBadge}</td>
        `;
        tbody.appendChild(tr);
      });
    }
  }

  const sdlInfo = gql.sdl || { sdl: '# No GraphQL operations captured in this session yet.', typeCount: 0, fieldCount: 0 };
  const sdlPreviewEl = document.getElementById('graphqlSdlPreview');
  const sdlStatsEl = document.getElementById('graphqlSdlStatsBadge');
  const btnCopySdl = document.getElementById('btnCopyGraphqlSdl');
  const btnDownloadSdl = document.getElementById('btnDownloadGraphqlSdl');

  const sdlText = sdlInfo.sdl || '# No GraphQL operations captured in this session yet.';
  if (sdlPreviewEl) {
    sdlPreviewEl.textContent = sdlText;
  }
  if (sdlStatsEl) {
    const tCount = sdlInfo.typeCount || 0;
    const fCount = sdlInfo.fieldCount || 0;
    sdlStatsEl.textContent = `${tCount} Type${tCount === 1 ? '' : 's'} · ${fCount} Field${fCount === 1 ? '' : 's'}`;
    sdlStatsEl.className = `badge ${tCount > 0 ? 'badge-emerald' : 'badge-neutral'}`;
  }

  if (btnCopySdl && !btnCopySdl._bound) {
    btnCopySdl._bound = true;
    btnCopySdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      if (!text) return;
      navigator.clipboard?.writeText(text).then(() => {
        btnCopySdl.textContent = 'Copied!';
        setTimeout(() => { btnCopySdl.textContent = 'Copy SDL'; }, 1400);
      }).catch(() => {});
    });
  }

  if (btnDownloadSdl && !btnDownloadSdl._bound) {
    btnDownloadSdl._bound = true;
    btnDownloadSdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      const domain = String(currentSession?.primaryDomain || 'underweb').replace(/[^a-zA-Z0-9.-]/g, '_');
      downloadBlob(text, `${domain}-schema.graphql`, 'text/plain;charset=utf-8');
    });
  }
}

function renderWebSocketTab(sec) {
  const ws = (sec && sec.websocketInspector) || { sockets: [] };
  const badge = document.getElementById('websocketCountBadge');
  const tbody = document.getElementById('websocketTbody');

  const sockets = ws.sockets || [];
  if (badge) {
    badge.textContent = `${sockets.length} Socket${sockets.length === 1 ? '' : 's'}`;
    badge.className = `badge ${sockets.length > 0 ? 'badge-cyan' : 'badge-neutral'}`;
  }

  if (tbody) {
    if (sockets.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" style="padding:12px; text-align:center; color:var(--text-secondary);">No active WebSocket connections established.</td></tr>';
    } else {
      tbody.innerHTML = '';
      sockets.forEach(s => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const encBadge = s.isEncrypted ? '<span class="badge badge-emerald">Encrypted (TLS)</span>' : '<span class="badge badge-rose">Plaintext (Insecure)</span>';
        const protoBadge = s.protocol === 'SECURE_WSS' ? 'badge-emerald' : 'badge-rose';
        tr.innerHTML = `
          <td style="padding:8px 12px;"><span class="badge ${protoBadge}">${escapeHtml(s.protocol)}</span></td>
          <td style="padding:8px 12px; font-weight:700;">${escapeHtml(s.subprotocol)}</td>
          <td style="padding:8px 12px; font-family:monospace; font-size:11px; max-width:240px; word-break:break-all;">${escapeHtml(s.url)}</td>
          <td style="padding:8px 12px;">${encBadge}</td>
          <td style="padding:8px 12px;">${s.hasOriginCheck ? '<span class="badge badge-emerald">Origin Sent</span>' : '<span class="badge badge-slate">Standard</span>'}</td>
        `;
        tbody.appendChild(tr);
      });
    }
  }

  const sdlInfo = gql.sdl || { sdl: '# No GraphQL operations captured in this session yet.', typeCount: 0, fieldCount: 0 };
  const sdlPreviewEl = document.getElementById('graphqlSdlPreview');
  const sdlStatsEl = document.getElementById('graphqlSdlStatsBadge');
  const btnCopySdl = document.getElementById('btnCopyGraphqlSdl');
  const btnDownloadSdl = document.getElementById('btnDownloadGraphqlSdl');

  const sdlText = sdlInfo.sdl || '# No GraphQL operations captured in this session yet.';
  if (sdlPreviewEl) {
    sdlPreviewEl.textContent = sdlText;
  }
  if (sdlStatsEl) {
    const tCount = sdlInfo.typeCount || 0;
    const fCount = sdlInfo.fieldCount || 0;
    sdlStatsEl.textContent = `${tCount} Type${tCount === 1 ? '' : 's'} · ${fCount} Field${fCount === 1 ? '' : 's'}`;
    sdlStatsEl.className = `badge ${tCount > 0 ? 'badge-emerald' : 'badge-neutral'}`;
  }

  if (btnCopySdl && !btnCopySdl._bound) {
    btnCopySdl._bound = true;
    btnCopySdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      if (!text) return;
      navigator.clipboard?.writeText(text).then(() => {
        btnCopySdl.textContent = 'Copied!';
        setTimeout(() => { btnCopySdl.textContent = 'Copy SDL'; }, 1400);
      }).catch(() => {});
    });
  }

  if (btnDownloadSdl && !btnDownloadSdl._bound) {
    btnDownloadSdl._bound = true;
    btnDownloadSdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      const domain = String(currentSession?.primaryDomain || 'underweb').replace(/[^a-zA-Z0-9.-]/g, '_');
      downloadBlob(text, `${domain}-schema.graphql`, 'text/plain;charset=utf-8');
    });
  }
}

function renderStorageTab(sec) {
  const store = (sec && sec.storageAudit) || { tokens: [], storageKeys: [] };
  const badge = document.getElementById('storageRiskBadge');
  const jwtTbody = document.getElementById('storageJwtTbody');
  const keysTbody = document.getElementById('storageKeysTbody');

  const tokens = store.tokens || [];
  const keys = store.storageKeys || [];
  const sensitiveKeys = keys.filter(k => k.isSensitive);

  if (badge) {
    if (sensitiveKeys.length > 0) {
      badge.textContent = `${sensitiveKeys.length} Sensitive Key${sensitiveKeys.length === 1 ? '' : 's'}`;
      badge.className = 'badge badge-rose';
    } else {
      badge.textContent = 'Clean Storage';
      badge.className = 'badge badge-emerald';
    }
  }

  if (jwtTbody) {
    if (tokens.length === 0) {
      jwtTbody.innerHTML = '<tr><td colspan="5" style="padding:10px; text-align:center; color:var(--text-secondary);">No JWTs detected in cookies or storage.</td></tr>';
    } else {
      jwtTbody.innerHTML = '';
      tokens.forEach(t => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const algBadge = t.isNoneAlg ? '<span class="badge badge-rose">alg: none</span>' : `<span class="badge badge-cyan">${escapeHtml(t.alg)}</span>`;
        const statusBadge = t.isExpired ? '<span class="badge badge-neutral">Expired</span>' : '<span class="badge badge-emerald">Valid</span>';
        tr.innerHTML = `
          <td style="padding:6px 10px; font-size:11px;">${escapeHtml(t.source)}</td>
          <td style="padding:6px 10px;">${algBadge}</td>
          <td style="padding:6px 10px; font-family:monospace; font-size:11px;">${escapeHtml(t.subject)}</td>
          <td style="padding:6px 10px; font-family:monospace; font-size:11px;">${escapeHtml(t.expiresAt.slice(0, 10))}</td>
          <td style="padding:6px 10px;">${statusBadge}</td>
        `;
        jwtTbody.appendChild(tr);
      });
    }
  }

  if (keysTbody) {
    if (keys.length === 0) {
      keysTbody.innerHTML = '<tr><td colspan="3" style="padding:10px; text-align:center; color:var(--text-secondary);">No storage keys present.</td></tr>';
    } else {
      keysTbody.innerHTML = '';
      keys.forEach(k => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const classBadge = k.isSensitive ? `<span class="badge badge-rose">${escapeHtml(k.sensitiveType)}</span>` : '<span class="badge badge-slate">Standard Key</span>';
        tr.innerHTML = `
          <td style="padding:6px 10px; font-weight:700; font-family:monospace; font-size:11.5px;">${escapeHtml(k.key)}</td>
          <td style="padding:6px 10px; font-size:11px; color:var(--text-secondary);">${escapeHtml(k.storageType)}</td>
          <td style="padding:6px 10px;">${classBadge}</td>
        `;
        keysTbody.appendChild(tr);
      });
    }
  }

  // SSR Hydration & Client-State Leaks
  const hydration = (sec && sec.hydrationAudit) || { leakedPaths: [] };
  const hydBadge = document.getElementById('hydrationLeakBadge');
  const hydTbody = document.getElementById('hydrationLeaksTbody');
  const leakedPaths = hydration.leakedPaths || [];

  if (hydBadge) {
    hydBadge.textContent = `${leakedPaths.length} Leak${leakedPaths.length === 1 ? '' : 's'}`;
    hydBadge.className = `badge ${leakedPaths.length > 0 ? 'badge-rose' : 'badge-emerald'}`;
  }
  if (hydTbody) {
    if (leakedPaths.length === 0) {
      hydTbody.innerHTML = '<tr><td colspan="3" style="padding:10px; text-align:center; color:var(--text-secondary);">No SSR hydration state leaks detected.</td></tr>';
    } else {
      hydTbody.innerHTML = '';
      leakedPaths.forEach(item => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const cls = item.type === 'SECRET_KEY' ? 'badge-rose' : (item.type === 'PRIVILEGE_FLAG' ? 'badge-amber' : 'badge-cyan');
        tr.innerHTML = `
          <td style="padding:6px 10px; font-family:monospace; font-size:11px; word-break:break-all;">${escapeHtml(item.path)}</td>
          <td style="padding:6px 10px;"><span class="badge ${cls}">${escapeHtml(item.type)}</span></td>
          <td style="padding:6px 10px; font-family:monospace; font-size:11px;">${escapeHtml(item.preview)}</td>
        `;
        hydTbody.appendChild(tr);
      });
    }
  }
}

function renderIsolationTab(sec) {
  const iso = (sec && sec.isolationMatrix) || { isolation: {}, corsPolicies: [] };
  const badge = document.getElementById('isolationStatusBadge');
  const coopVal = document.getElementById('isolationCoopVal');
  const coepVal = document.getElementById('isolationCoepVal');
  const corpVal = document.getElementById('isolationCorpVal');
  const tbody = document.getElementById('isolationCorsTbody');

  const isolation = iso.isolation || {};
  const cors = iso.corsPolicies || [];

  if (coopVal) coopVal.textContent = isolation.coop || 'Not Configured';
  if (coepVal) coepVal.textContent = isolation.coep || 'Not Configured';
  if (corpVal) corpVal.textContent = isolation.corp || 'Not Configured';

  if (badge) {
    if (isolation.isFullyIsolated) {
      badge.textContent = 'Cross-Origin Isolated';
      badge.className = 'badge badge-emerald';
    } else {
      badge.textContent = 'Standard Isolation';
      badge.className = 'badge badge-amber';
    }
  }

  if (tbody) {
    if (cors.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" style="padding:12px; text-align:center; color:var(--text-secondary);">No CORS response headers observed.</td></tr>';
    } else {
      tbody.innerHTML = '';
      cors.forEach(c => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const riskBadge = c.risk === 'CRITICAL' || c.risk === 'HIGH' ? `<span class="badge badge-rose">${escapeHtml(c.risk)}</span>` : '<span class="badge badge-emerald">SAFE</span>';
        tr.innerHTML = `
          <td style="padding:8px 12px; font-family:monospace; font-size:11px; max-width:240px; word-break:break-all;">${escapeHtml(c.url)}</td>
          <td style="padding:8px 12px; font-family:monospace; font-size:11.5px;">${escapeHtml(c.acao)}</td>
          <td style="padding:8px 12px; font-family:monospace; font-size:11.5px;">${escapeHtml(c.acac)}</td>
          <td style="padding:8px 12px;">${riskBadge}</td>
        `;
        tbody.appendChild(tr);
      });
    }
  }

  const sdlInfo = gql.sdl || { sdl: '# No GraphQL operations captured in this session yet.', typeCount: 0, fieldCount: 0 };
  const sdlPreviewEl = document.getElementById('graphqlSdlPreview');
  const sdlStatsEl = document.getElementById('graphqlSdlStatsBadge');
  const btnCopySdl = document.getElementById('btnCopyGraphqlSdl');
  const btnDownloadSdl = document.getElementById('btnDownloadGraphqlSdl');

  const sdlText = sdlInfo.sdl || '# No GraphQL operations captured in this session yet.';
  if (sdlPreviewEl) {
    sdlPreviewEl.textContent = sdlText;
  }
  if (sdlStatsEl) {
    const tCount = sdlInfo.typeCount || 0;
    const fCount = sdlInfo.fieldCount || 0;
    sdlStatsEl.textContent = `${tCount} Type${tCount === 1 ? '' : 's'} · ${fCount} Field${fCount === 1 ? '' : 's'}`;
    sdlStatsEl.className = `badge ${tCount > 0 ? 'badge-emerald' : 'badge-neutral'}`;
  }

  if (btnCopySdl && !btnCopySdl._bound) {
    btnCopySdl._bound = true;
    btnCopySdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      if (!text) return;
      navigator.clipboard?.writeText(text).then(() => {
        btnCopySdl.textContent = 'Copied!';
        setTimeout(() => { btnCopySdl.textContent = 'Copy SDL'; }, 1400);
      }).catch(() => {});
    });
  }

  if (btnDownloadSdl && !btnDownloadSdl._bound) {
    btnDownloadSdl._bound = true;
    btnDownloadSdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      const domain = String(currentSession?.primaryDomain || 'underweb').replace(/[^a-zA-Z0-9.-]/g, '_');
      downloadBlob(text, `${domain}-schema.graphql`, 'text/plain;charset=utf-8');
    });
  }
}

// ============================================================
// PANEL 13: AUTHORIZATION & IDOR STATE-DIFF STUDIO
// ============================================================

let currentIdorCandidates = [];
let currentIdorFilter = 'ALL';

function renderIdorDiffTab(sec) {
  const idor = (sec && sec.idorStudio) || {};
  const candidates = idor.candidateEndpoints || [];
  currentIdorCandidates = candidates;
  const stats = idor.stats || { totalCandidates: 0, mutatingCount: 0, sequentialIdCount: 0, highRiskCount: 0 };

  const totalEl = document.getElementById('idorStatTotal');
  const mutatingEl = document.getElementById('idorStatMutating');
  const sequentialEl = document.getElementById('idorStatSequential');
  const highRiskEl = document.getElementById('idorStatHighRisk');
  const totalBadge = document.getElementById('idorTotalBadge');
  const highRiskBadge = document.getElementById('idorHighRiskBadge');
  const curlPre = document.getElementById('idorCurlPre');

  if (totalEl) totalEl.textContent = stats.totalCandidates || 0;
  if (mutatingEl) mutatingEl.textContent = stats.mutatingCount || 0;
  if (sequentialEl) sequentialEl.textContent = stats.sequentialIdCount || 0;
  if (highRiskEl) highRiskEl.textContent = stats.highRiskCount || 0;

  if (totalBadge) totalBadge.textContent = `${candidates.length} Endpoints`;
  if (highRiskBadge) highRiskBadge.textContent = `${stats.highRiskCount || 0} High Susceptibility`;

  // Render initial curl preview if candidates exist
  if (curlPre && candidates.length > 0) {
    curlPre.textContent = IdorDiffStudio.generateCurlComparison(candidates[0]);
  }

  // Setup filter buttons
  const btnAll = document.getElementById('btnFilterIdorAll');
  const btnMutating = document.getElementById('btnFilterIdorMutating');
  const btnSequential = document.getElementById('btnFilterIdorSequential');

  if (btnAll && !btnAll._bound) {
    btnAll._bound = true;
    btnAll.addEventListener('click', () => {
      currentIdorFilter = 'ALL';
      updateFilterButtons(btnAll);
      renderIdorTable();
    });
  }

  if (btnMutating && !btnMutating._bound) {
    btnMutating._bound = true;
    btnMutating.addEventListener('click', () => {
      currentIdorFilter = 'MUTATING';
      updateFilterButtons(btnMutating);
      renderIdorTable();
    });
  }

  if (btnSequential && !btnSequential._bound) {
    btnSequential._bound = true;
    btnSequential.addEventListener('click', () => {
      currentIdorFilter = 'SEQUENTIAL';
      updateFilterButtons(btnSequential);
      renderIdorTable();
    });
  }

  function updateFilterButtons(activeBtn) {
    [btnAll, btnMutating, btnSequential].forEach(b => {
      if (b) {
        b.classList.remove('btn-primary');
        b.classList.add('btn-outline');
      }
    });
    if (activeBtn) {
      activeBtn.classList.remove('btn-outline');
      activeBtn.classList.add('btn-primary');
    }
  }

  // Copy curl button
  const btnCopyCurl = document.getElementById('btnCopyIdorCurl');
  if (btnCopyCurl && !btnCopyCurl._bound) {
    btnCopyCurl._bound = true;
    btnCopyCurl.addEventListener('click', () => {
      if (!curlPre) return;
      navigator.clipboard.writeText(curlPre.textContent).then(() => {
        const orig = btnCopyCurl.textContent;
        btnCopyCurl.textContent = 'Copied!';
        setTimeout(() => { btnCopyCurl.textContent = orig; }, 1500);
      });
    });
  }

  // Interactive Live Response Diff Tester
  const btnRunDiff = document.getElementById('btnRunLiveIdorDiff');
  if (btnRunDiff && !btnRunDiff._bound) {
    btnRunDiff._bound = true;
    btnRunDiff.addEventListener('click', () => {
      const statusA = parseInt(document.getElementById('idorDiffStatusA')?.value || '200', 10);
      const statusB = parseInt(document.getElementById('idorDiffStatusB')?.value || '200', 10);
      const bodyA = document.getElementById('idorDiffBodyA')?.value || '';
      const bodyB = document.getElementById('idorDiffBodyB')?.value || '';
      const isAnonymous = !!document.getElementById('idorDiffAnonCheck')?.checked;
      const resultEl = document.getElementById('idorLiveDiffResult');
      if (!resultEl) return;

      const diff = IdorDiffStudio.diffSessions(
        { status: statusA, body: bodyA },
        { status: statusB, body: bodyB, isAnonymous },
        { resourceUrl: candidates[0]?.sampleUrl || 'https://target.local/api/resource' }
      );
      const cls = diff.state === 'PROPERLY_ENFORCED' ? 'badge-emerald' : (diff.finding ? 'badge-rose' : 'badge-amber');
      resultEl.innerHTML = `
        <div style="padding:10px; border-radius:6px; background:var(--bg-muted); border:1px solid var(--border);">
          <span class="badge ${cls}">${escapeHtml(diff.state)}</span>
          <span style="margin-left:8px; font-family:monospace;">Status: ${diff.statusA} vs ${diff.statusB} | Byte Delta: ${diff.lengthDelta}B | Shared Keys: ${diff.sharedKeysCount}</span>
          ${diff.leakedSensitiveKeys.length ? `<div style="margin-top:6px; color:#ef4444;"><strong>Leaked Sensitive Keys:</strong> <code>${escapeHtml(diff.leakedSensitiveKeys.join(', '))}</code></div>` : ''}
        </div>
      `;
    });
  }

  // Passive Cross-Tab Recorded Snapshot Diff & Auto Role Correlation
  const snapSelect = document.getElementById('idorSnapshotCompareSelect');
  const btnSnapDiff = document.getElementById('btnRunSnapshotIdorDiff');
  const autoRoleEl = document.getElementById('idorAutoRoleSummary');
  if (snapSelect) {
    StorageManager.getAllSessions().then((savedList = []) => {
      const currentVal = snapSelect.value;
      snapSelect.innerHTML = '<option value="">Select saved session snapshot...</option>';
      savedList.forEach(raw => {
        const s = StorageManager.unwrapSnapshot(raw);
        snapSelect.innerHTML += `<option value="${escapeHtml(s.id)}">${escapeHtml(s.primaryDomain || 'Tab')} (${escapeHtml((s.runtime?.apis || []).length)} APIs &bull; ${escapeHtml(new Date(s.startTime).toLocaleTimeString())})</option>`;
      });
      if (currentVal) snapSelect.value = currentVal;

      if (autoRoleEl) {
        const autoCorr = IdorDiffStudio.autoCorrelateSameOriginTabs(currentSession || {}, savedList);
        if (autoCorr.peerCount === 0) {
          autoRoleEl.textContent = 'Tip: Save a second same-domain session (e.g., Guest or secondary user tab) to correlate shared API schema fields passively.';
        } else {
          autoRoleEl.innerHTML = `<span class="badge badge-cyan">AUTO ROLE CORRELATION</span> Detected <strong>${autoCorr.peerCount}</strong> saved same-apex peer session(s) sharing <strong>${autoCorr.totalSharedEndpoints}</strong> API path(s). Pick one above to inspect key diffs.`;
        }
      }

      if (btnSnapDiff && !btnSnapDiff._bound) {
        btnSnapDiff._bound = true;
        btnSnapDiff.addEventListener('click', async () => {
          const resultEl = document.getElementById('idorLiveDiffResult');
          const latestSaved = await StorageManager.getAllSessions();
          const rawPicked = latestSaved.find(s => String(s.id) === String(snapSelect.value));
          const picked = rawPicked ? StorageManager.unwrapSnapshot(rawPicked) : null;
          if (!resultEl) return;
          if (!picked) {
            resultEl.textContent = 'Select a saved session snapshot to compare captured API responses passively.';
            return;
          }
          const cross = IdorDiffStudio.compareRecordedTabSnapshots(currentSession || {}, picked);
          if (cross.comparedCount === 0) {
            resultEl.innerHTML = '<div style="padding:10px; border-radius:6px; background:var(--bg-muted); border:1px solid var(--border);">No overlapping API response paths captured between these two sessions yet.</div>';
          } else {
            resultEl.innerHTML = cross.results.map(r => `
              <div style="margin-bottom:6px; padding:8px 10px; border-radius:6px; background:var(--bg-muted); border:1px solid var(--border);">
                <span class="badge ${r.state === 'PROPERLY_ENFORCED' ? 'badge-emerald' : 'badge-amber'}">${escapeHtml(r.state)}</span>
                <code style="margin-left:6px;">${escapeHtml(r.endpoint)}</code> &mdash;
                Status ${r.statusA} vs ${r.statusB} | Shared Keys: ${r.sharedKeysCount}
                ${(r.keysOnlyInA && r.keysOnlyInA.length) ? `<div style="font-size:10.5px; color:var(--text-secondary); margin-top:3px;">Keys only in current tab: <code>${escapeHtml(r.keysOnlyInA.slice(0, 8).join(', '))}</code></div>` : ''}
                ${(r.keysOnlyInB && r.keysOnlyInB.length) ? `<div style="font-size:10.5px; color:var(--text-secondary);">Keys only in compared tab: <code>${escapeHtml(r.keysOnlyInB.slice(0, 8).join(', '))}</code></div>` : ''}
              </div>
            `).join('');
          }
        });
      }
    }).catch(() => {});
  }

  renderIdorTable();
}

function renderIdorTable() {
  const tbody = document.getElementById('idorEndpointsTbody');
  if (!tbody) return;

  let filtered = currentIdorCandidates;
  if (currentIdorFilter === 'MUTATING') {
    filtered = filtered.filter(c => c.isMutating);
  } else if (currentIdorFilter === 'SEQUENTIAL') {
    filtered = filtered.filter(c => c.identifierType === 'NUMERIC_SEQUENTIAL');
  }

  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" style="padding:12px; text-align:center; color:var(--text-secondary);">No candidate IDOR endpoints match filter.</td></tr>';
    return;
  }

  tbody.innerHTML = '';
  filtered.forEach(c => {
    const tr = document.createElement('tr');
    tr.style.borderBottom = '1px solid var(--border)';

    let methodBadge = '<span class="badge badge-emerald">GET</span>';
    if (c.method === 'POST') methodBadge = '<span class="badge badge-amber">POST</span>';
    else if (c.method === 'PUT' || c.method === 'PATCH') methodBadge = '<span class="badge badge-amber">' + escapeHtml(c.method) + '</span>';
    else if (c.method === 'DELETE') methodBadge = '<span class="badge badge-rose">DELETE</span>';

    const idTypeBadge = c.identifierType === 'NUMERIC_SEQUENTIAL'
      ? '<span class="badge badge-rose" style="font-size:10px;">Sequential ID</span>'
      : (c.identifierType === 'UUID' ? '<span class="badge badge-emerald" style="font-size:10px;">UUIDv4</span>' : '<span class="badge badge-slate" style="font-size:10px;">Key</span>');

    const sensBadge = c.sensitivity === 'CRITICAL'
      ? '<span class="badge badge-rose">Critical</span>'
      : (c.sensitivity === 'HIGH' ? '<span class="badge badge-amber">High</span>' : '<span class="badge badge-slate">Standard</span>');

    const scoreBadge = c.susceptibilityScore >= 70
      ? `<span class="badge badge-rose">${c.susceptibilityScore}%</span>`
      : (c.susceptibilityScore >= 40 ? `<span class="badge badge-amber">${c.susceptibilityScore}%</span>` : `<span class="badge badge-emerald">${c.susceptibilityScore}%</span>`);

    tr.innerHTML = `
      <td style="padding:8px 12px;">${methodBadge}</td>
      <td style="padding:8px 12px; font-family:monospace; font-size:11px; max-width:280px; word-break:break-all; color:var(--accent-primary);">${escapeHtml(c.pattern)}</td>
      <td style="padding:8px 12px; font-family:monospace; font-size:11.5px;">${escapeHtml(c.paramName)}</td>
      <td style="padding:8px 12px;">${idTypeBadge}</td>
      <td style="padding:8px 12px;">${sensBadge}</td>
      <td style="padding:8px 12px;">${scoreBadge}</td>
      <td style="padding:8px 12px; text-align:right;">
        <button class="btn btn-sm btn-outline btn-select-idor-row" style="font-size:10.5px; padding:2px 8px;">View Curl</button>
      </td>
    `;

    const rowBtn = tr.querySelector('.btn-select-idor-row');
    if (rowBtn) {
      rowBtn.addEventListener('click', () => {
        const curlPre = document.getElementById('idorCurlPre');
        if (curlPre) {
          curlPre.textContent = IdorDiffStudio.generateCurlComparison(c);
          curlPre.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }
      });
    }

    tbody.appendChild(tr);
  });
}

// ============================================================
// PANELS 14 TO 17: FRAUD SHIELD, JS AST, OAUTH, SW & CACHE
// ============================================================

function renderFraudShieldTab(sec) {
  const fraud = (sec && sec.fraudShield) || {};
  const alerts = fraud.alerts || [];
  const stats = fraud.stats || {};

  const badge = document.getElementById('fraudRiskLevelBadge');
  const scoreEl = document.getElementById('fraudStatScore');
  const alertsEl = document.getElementById('fraudStatAlerts');
  const formsEl = document.getElementById('fraudStatForms');
  const tbody = document.getElementById('fraudAlertsTbody');

  if (badge) {
    badge.textContent = fraud.riskLevel || 'SAFE';
    badge.className = (fraud.riskLevel === 'CRITICAL' || fraud.riskLevel === 'HIGH')
      ? 'badge badge-rose'
      : (fraud.riskLevel === 'MEDIUM' ? 'badge badge-amber' : 'badge badge-emerald');
  }
  if (scoreEl) scoreEl.textContent = `${fraud.riskScore || 0} / 100`;
  if (alertsEl) alertsEl.textContent = alerts.length;
  if (formsEl) formsEl.textContent = stats.formsInspected || 0;

  if (tbody) {
    if (alerts.length === 0) {
      tbody.innerHTML = '<tr><td colspan="3" style="padding:12px; text-align:center; color:var(--text-secondary);">No pre-attack fraud indicators detected.</td></tr>';
    } else {
      tbody.innerHTML = '';
      alerts.forEach(a => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const sevClass = a.level === 'CRITICAL' || a.level === 'HIGH' ? 'badge-rose' : 'badge-amber';
        tr.innerHTML = `
          <td style="padding:8px 12px;"><span class="badge ${sevClass}">${escapeHtml(a.level)}</span></td>
          <td style="padding:8px 12px; font-family:monospace; font-size:11.5px;">${escapeHtml(a.type)}</td>
          <td style="padding:8px 12px;">${escapeHtml(a.message)}</td>
        `;
        tbody.appendChild(tr);
      });
    }
  }

  const sdlInfo = gql.sdl || { sdl: '# No GraphQL operations captured in this session yet.', typeCount: 0, fieldCount: 0 };
  const sdlPreviewEl = document.getElementById('graphqlSdlPreview');
  const sdlStatsEl = document.getElementById('graphqlSdlStatsBadge');
  const btnCopySdl = document.getElementById('btnCopyGraphqlSdl');
  const btnDownloadSdl = document.getElementById('btnDownloadGraphqlSdl');

  const sdlText = sdlInfo.sdl || '# No GraphQL operations captured in this session yet.';
  if (sdlPreviewEl) {
    sdlPreviewEl.textContent = sdlText;
  }
  if (sdlStatsEl) {
    const tCount = sdlInfo.typeCount || 0;
    const fCount = sdlInfo.fieldCount || 0;
    sdlStatsEl.textContent = `${tCount} Type${tCount === 1 ? '' : 's'} · ${fCount} Field${fCount === 1 ? '' : 's'}`;
    sdlStatsEl.className = `badge ${tCount > 0 ? 'badge-emerald' : 'badge-neutral'}`;
  }

  if (btnCopySdl && !btnCopySdl._bound) {
    btnCopySdl._bound = true;
    btnCopySdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      if (!text) return;
      navigator.clipboard?.writeText(text).then(() => {
        btnCopySdl.textContent = 'Copied!';
        setTimeout(() => { btnCopySdl.textContent = 'Copy SDL'; }, 1400);
      }).catch(() => {});
    });
  }

  if (btnDownloadSdl && !btnDownloadSdl._bound) {
    btnDownloadSdl._bound = true;
    btnDownloadSdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      const domain = String(currentSession?.primaryDomain || 'underweb').replace(/[^a-zA-Z0-9.-]/g, '_');
      downloadBlob(text, `${domain}-schema.graphql`, 'text/plain;charset=utf-8');
    });
  }
}

function renderJsAstTab(sec) {
  const ast = (sec && sec.jsAstAudit) || {};
  const obf = ast.obfuscationHits || [];
  const routes = ast.hiddenRoutes || [];
  const lazyChunks = ast.lazyChunks || [];
  const flags = ast.featureFlags || [];
  const decoded = ast.decodedStrings || [];
  const taintFlows = ast.taintFlows || [];
  const astRuleHits = ast.astRuleHits || [];
  const crossChunkLinked = ast.crossChunkSummary?.linkedSymbols || [];

  const obfEl = document.getElementById('jsAstStatObfuscation');
  const routesEl = document.getElementById('jsAstStatRoutes');
  const flagsEl = document.getElementById('jsAstStatFlags');
  const taintEl = document.getElementById('jsAstStatTaintFlows');
  const crossEl = document.getElementById('jsAstStatCrossChunk');
  const badge = document.getElementById('jsAstCountBadge');
  const tbody = document.getElementById('jsAstTbody');

  if (obfEl) obfEl.textContent = obf.length;
  if (routesEl) routesEl.textContent = routes.length;
  if (flagsEl) flagsEl.textContent = flags.length;
  if (taintEl) taintEl.textContent = taintFlows.length;
  if (crossEl) crossEl.textContent = crossChunkLinked.length;
  if (badge) badge.textContent = `${routes.length} Routes / ${lazyChunks.length} Lazy Chunks / ${taintFlows.length} Flows`;

  if (tbody) {
    const rows = [
      ...taintFlows.map(tf => ({
        cat: tf.sanitized ? 'AST_FLOW_SAFE' : 'AST_TAINT_FLOW',
        val: `${(tf.trace || []).join(' -> ')} (L${tf.sinkLine}:${tf.sinkCol})${tf.sanitized ? ' [Sanitized/Guarded]' : ' [UNSANITIZED]'}`,
        src: tf.scriptUrl || 'AST Engine'
      })),
      ...crossChunkLinked.map(lk => ({
        cat: lk.role || 'CROSS_CHUNK',
        val: `${lk.symbol}${lk.sinkType ? ` (${lk.sinkType})` : ''}`,
        src: lk.source || 'CrossChunkLinker'
      })),
      ...astRuleHits.map(r => ({
        cat: 'AST_RULE',
        val: `[${r.ruleId}] ${r.title} (L${r.line}:${r.column})`,
        src: r.scriptUrl || 'AST Engine'
      })),
      ...obf.map(h => ({ cat: 'OBFUSCATION', val: `${h.technique}: ${h.snippet}`, src: h.source })),
      ...routes.map(r => ({ cat: 'HIDDEN_ROUTE', val: r, src: 'JS Bundle' })),
      ...lazyChunks.map(lc => ({ cat: 'LAZY_CHUNK', val: lc, src: 'Dynamic import()' })),
      ...flags.map(f => ({ cat: 'FEATURE_FLAG', val: `${f.flag} = ${f.value}`, src: f.source })),
      ...decoded.map(d => ({ cat: d.kind || 'DECODED', val: d.value, src: d.source || 'Lexer Deobfuscator' }))
    ];
    if (rows.length === 0) {
      tbody.innerHTML = '<tr><td colspan="3" style="padding:12px; text-align:center; color:var(--text-secondary);">No obfuscated scripts or hidden routes extracted yet.</td></tr>';
    } else {
      tbody.innerHTML = '';
      rows.slice(0, 80).forEach(r => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const cls = (r.cat === 'OBFUSCATION' || r.cat === 'AST_TAINT_FLOW' || r.cat === 'AST_RULE')
          ? 'badge-rose'
          : (r.cat === 'FEATURE_FLAG' ? 'badge-amber' : (r.cat === 'AST_FLOW_SAFE' ? 'badge-emerald' : 'badge-cyan'));
        tr.innerHTML = `
          <td style="padding:8px 12px;"><span class="badge ${cls}">${escapeHtml(r.cat)}</span></td>
          <td style="padding:8px 12px; font-family:monospace; font-size:11.5px; word-break:break-all;">${escapeHtml(r.val)}</td>
          <td style="padding:8px 12px; font-size:11px; color:var(--text-secondary);">${escapeHtml(r.src)}</td>
        `;
        tbody.appendChild(tr);
      });
    }
  }

  const sdlInfo = gql.sdl || { sdl: '# No GraphQL operations captured in this session yet.', typeCount: 0, fieldCount: 0 };
  const sdlPreviewEl = document.getElementById('graphqlSdlPreview');
  const sdlStatsEl = document.getElementById('graphqlSdlStatsBadge');
  const btnCopySdl = document.getElementById('btnCopyGraphqlSdl');
  const btnDownloadSdl = document.getElementById('btnDownloadGraphqlSdl');

  const sdlText = sdlInfo.sdl || '# No GraphQL operations captured in this session yet.';
  if (sdlPreviewEl) {
    sdlPreviewEl.textContent = sdlText;
  }
  if (sdlStatsEl) {
    const tCount = sdlInfo.typeCount || 0;
    const fCount = sdlInfo.fieldCount || 0;
    sdlStatsEl.textContent = `${tCount} Type${tCount === 1 ? '' : 's'} · ${fCount} Field${fCount === 1 ? '' : 's'}`;
    sdlStatsEl.className = `badge ${tCount > 0 ? 'badge-emerald' : 'badge-neutral'}`;
  }

  if (btnCopySdl && !btnCopySdl._bound) {
    btnCopySdl._bound = true;
    btnCopySdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      if (!text) return;
      navigator.clipboard?.writeText(text).then(() => {
        btnCopySdl.textContent = 'Copied!';
        setTimeout(() => { btnCopySdl.textContent = 'Copy SDL'; }, 1400);
      }).catch(() => {});
    });
  }

  if (btnDownloadSdl && !btnDownloadSdl._bound) {
    btnDownloadSdl._bound = true;
    btnDownloadSdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      const domain = String(currentSession?.primaryDomain || 'underweb').replace(/[^a-zA-Z0-9.-]/g, '_');
      downloadBlob(text, `${domain}-schema.graphql`, 'text/plain;charset=utf-8');
    });
  }
}

function renderOAuthTab(sec) {
  const oauth = (sec && sec.oauthAudit) || {};
  const flows = oauth.flows || [];
  const badge = document.getElementById('oauthFlowsBadge');
  const tbody = document.getElementById('oauthFlowsTbody');

  if (badge) badge.textContent = `${flows.length} Flows`;
  if (tbody) {
    if (flows.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" style="padding:12px; text-align:center; color:var(--text-secondary);">No OAuth 2.0 / OIDC handshakes observed in session.</td></tr>';
    } else {
      tbody.innerHTML = '';
      flows.forEach(f => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const pkceBadge = f.pkceMethod === 'S256' ? '<span class="badge badge-emerald">S256</span>' : `<span class="badge badge-rose">${escapeHtml(f.pkceMethod)}</span>`;
        const stateBadge = f.hasState ? '<span class="badge badge-emerald">YES</span>' : '<span class="badge badge-rose">NO</span>';
        tr.innerHTML = `
          <td style="padding:8px 12px; font-family:monospace; font-size:11px; word-break:break-all;">${escapeHtml(f.endpoint)}</td>
          <td style="padding:8px 12px; font-family:monospace; font-size:11.5px;">${escapeHtml(f.responseType)}</td>
          <td style="padding:8px 12px;">${pkceBadge}</td>
          <td style="padding:8px 12px;">${stateBadge}</td>
          <td style="padding:8px 12px; font-size:11px;">${f.issues.length ? escapeHtml(f.issues.join(', ')) : '<span class="badge badge-emerald">CLEAN</span>'}</td>
        `;
        tbody.appendChild(tr);
      });
    }
  }

  const sdlInfo = gql.sdl || { sdl: '# No GraphQL operations captured in this session yet.', typeCount: 0, fieldCount: 0 };
  const sdlPreviewEl = document.getElementById('graphqlSdlPreview');
  const sdlStatsEl = document.getElementById('graphqlSdlStatsBadge');
  const btnCopySdl = document.getElementById('btnCopyGraphqlSdl');
  const btnDownloadSdl = document.getElementById('btnDownloadGraphqlSdl');

  const sdlText = sdlInfo.sdl || '# No GraphQL operations captured in this session yet.';
  if (sdlPreviewEl) {
    sdlPreviewEl.textContent = sdlText;
  }
  if (sdlStatsEl) {
    const tCount = sdlInfo.typeCount || 0;
    const fCount = sdlInfo.fieldCount || 0;
    sdlStatsEl.textContent = `${tCount} Type${tCount === 1 ? '' : 's'} · ${fCount} Field${fCount === 1 ? '' : 's'}`;
    sdlStatsEl.className = `badge ${tCount > 0 ? 'badge-emerald' : 'badge-neutral'}`;
  }

  if (btnCopySdl && !btnCopySdl._bound) {
    btnCopySdl._bound = true;
    btnCopySdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      if (!text) return;
      navigator.clipboard?.writeText(text).then(() => {
        btnCopySdl.textContent = 'Copied!';
        setTimeout(() => { btnCopySdl.textContent = 'Copy SDL'; }, 1400);
      }).catch(() => {});
    });
  }

  if (btnDownloadSdl && !btnDownloadSdl._bound) {
    btnDownloadSdl._bound = true;
    btnDownloadSdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      const domain = String(currentSession?.primaryDomain || 'underweb').replace(/[^a-zA-Z0-9.-]/g, '_');
      downloadBlob(text, `${domain}-schema.graphql`, 'text/plain;charset=utf-8');
    });
  }
}

function renderSwCacheTab(sec) {
  const sw = (sec && sec.swCacheAudit) || {};
  const items = sw.cacheDiscrepancies || [];
  const badge = document.getElementById('swCacheBadge');
  const tbody = document.getElementById('swCacheTbody');

  if (badge) badge.textContent = `${items.length} Discrepancies`;
  if (tbody) {
    if (items.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" style="padding:12px; text-align:center; color:var(--text-secondary);">No cache discrepancies or cross-origin workers detected.</td></tr>';
    } else {
      tbody.innerHTML = '';
      items.forEach(item => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--border)';
        const sevCls = item.severity === 'HIGH' ? 'badge-rose' : 'badge-amber';
        tr.innerHTML = `
          <td style="padding:8px 12px; font-family:monospace; font-size:11px; word-break:break-all;">${escapeHtml(item.url)}</td>
          <td style="padding:8px 12px; font-family:monospace; font-size:11px;">${escapeHtml(item.issue)}</td>
          <td style="padding:8px 12px; font-family:monospace; font-size:11px;">${escapeHtml(item.cacheControl)}</td>
          <td style="padding:8px 12px;"><span class="badge ${sevCls}">${escapeHtml(item.severity)}</span></td>
        `;
        tbody.appendChild(tr);
      });
    }
  }

  const sdlInfo = gql.sdl || { sdl: '# No GraphQL operations captured in this session yet.', typeCount: 0, fieldCount: 0 };
  const sdlPreviewEl = document.getElementById('graphqlSdlPreview');
  const sdlStatsEl = document.getElementById('graphqlSdlStatsBadge');
  const btnCopySdl = document.getElementById('btnCopyGraphqlSdl');
  const btnDownloadSdl = document.getElementById('btnDownloadGraphqlSdl');

  const sdlText = sdlInfo.sdl || '# No GraphQL operations captured in this session yet.';
  if (sdlPreviewEl) {
    sdlPreviewEl.textContent = sdlText;
  }
  if (sdlStatsEl) {
    const tCount = sdlInfo.typeCount || 0;
    const fCount = sdlInfo.fieldCount || 0;
    sdlStatsEl.textContent = `${tCount} Type${tCount === 1 ? '' : 's'} · ${fCount} Field${fCount === 1 ? '' : 's'}`;
    sdlStatsEl.className = `badge ${tCount > 0 ? 'badge-emerald' : 'badge-neutral'}`;
  }

  if (btnCopySdl && !btnCopySdl._bound) {
    btnCopySdl._bound = true;
    btnCopySdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      if (!text) return;
      navigator.clipboard?.writeText(text).then(() => {
        btnCopySdl.textContent = 'Copied!';
        setTimeout(() => { btnCopySdl.textContent = 'Copy SDL'; }, 1400);
      }).catch(() => {});
    });
  }

  if (btnDownloadSdl && !btnDownloadSdl._bound) {
    btnDownloadSdl._bound = true;
    btnDownloadSdl.addEventListener('click', () => {
      const text = document.getElementById('graphqlSdlPreview')?.textContent || '';
      const domain = String(currentSession?.primaryDomain || 'underweb').replace(/[^a-zA-Z0-9.-]/g, '_');
      downloadBlob(text, `${domain}-schema.graphql`, 'text/plain;charset=utf-8');
    });
  }
}

function renderComplianceTab(sec) {
  const comp = (sec && sec.compliance) || { controls: [], compliancePercent: 0 };
  const proto = (sec && sec.prototypePollution) || { urlVectors: [], mergeSinks: [], pollutedKeys: [] };
  const schema = (sec && sec.schemaProfiler) || { excessiveExposures: [], stackTraces: [], graphqlHints: [] };

  const compBadge = document.getElementById('compliancePercentBadge');
  const compTbody = document.getElementById('complianceTbody');
  if (compBadge) {
    compBadge.textContent = `${comp.compliancePercent || 0}% Compliant`;
    compBadge.className = `badge ${comp.compliancePercent >= 80 ? 'badge-emerald' : (comp.compliancePercent >= 50 ? 'badge-amber' : 'badge-rose')}`;
  }
  if (compTbody) {
    const controls = comp.controls || [];
    if (controls.length === 0) {
      compTbody.innerHTML = '<tr><td colspan="4" style="padding:12px; text-align:center; color:var(--text-secondary);">Awaiting telemetry evaluation.</td></tr>';
    } else {
      compTbody.innerHTML = controls.map(c => `
        <tr style="border-bottom:1px solid var(--border);">
          <td style="padding:8px 12px; font-weight:700;">${escapeHtml(c.standard)}</td>
          <td style="padding:8px 12px;">${escapeHtml(c.control)}</td>
          <td style="padding:8px 12px;"><span class="badge ${c.status === 'PASS' ? 'badge-emerald' : 'badge-rose'}">${escapeHtml(c.status)}</span></td>
          <td style="padding:8px 12px; font-size:11.5px; color:var(--text-secondary);">${escapeHtml(c.detail)}</td>
        </tr>
      `).join('');
    }
  }

  const protoBadge = document.getElementById('protoStatusBadge');
  const protoList = document.getElementById('protoList');
  const protoTotal = (proto.pollutedKeys?.length || 0) + (proto.urlVectors?.length || 0) + (proto.mergeSinks?.length || 0);
  if (protoBadge) {
    protoBadge.textContent = protoTotal > 0 ? `${protoTotal} Risk${protoTotal > 1 ? 's' : ''}` : 'Clean';
    protoBadge.className = `badge ${proto.pollutedKeys?.length ? 'badge-rose' : (protoTotal > 0 ? 'badge-amber' : 'badge-emerald')}`;
  }
  if (protoList) {
    if (protoTotal === 0) {
      protoList.innerHTML = '<span style="color:var(--text-secondary);">No prototype pollution URL vectors, unguarded merges, or Object.prototype pollutions detected.</span>';
    } else {
      const items = [
        ...(proto.pollutedKeys || []).map(k => `<div><span class="badge badge-rose">ACTIVE CANARY</span> Polluted Object.prototype key: <code>${escapeHtml(k)}</code></div>`),
        ...(proto.urlVectors || []).map(u => `<div><span class="badge badge-amber">URL VECTOR</span> <code>${escapeHtml(u)}</code></div>`),
        ...(proto.mergeSinks || []).map(m => `<div><span class="badge badge-amber">MERGE SINK</span> <code>${escapeHtml(m.source)}</code>: ${escapeHtml(m.snippet)}</div>`)
      ];
      protoList.innerHTML = items.join('');
    }
  }

  const schemaBadge = document.getElementById('schemaProfilerBadge');
  const schemaTbody = document.getElementById('schemaProfilerTbody');
  const schemaRows = [
    ...(schema.excessiveExposures || []).map(e => ({ type: 'API3_OVERFETCH', url: e.url, detail: e.keys.map(k => `${k.path} (${k.masked})`).join(', ') })),
    ...(schema.stackTraces || []).map(s => ({ type: 'STACK_TRACE', url: s.url, detail: `${s.engine}: ${s.sample}` })),
    ...(schema.graphqlHints || []).map(g => ({ type: 'GRAPHQL_HINT', url: g.url, detail: g.indicator }))
  ];
  if (schemaBadge) {
    schemaBadge.textContent = `${schemaRows.length} Issue${schemaRows.length === 1 ? '' : 's'}`;
    schemaBadge.className = `badge ${schemaRows.length > 0 ? 'badge-rose' : 'badge-emerald'}`;
  }
  if (schemaTbody) {
    if (schemaRows.length === 0) {
      schemaTbody.innerHTML = '<tr><td colspan="3" style="padding:10px; text-align:center; color:var(--text-secondary);">No API3 property leaks or backend stack traces captured.</td></tr>';
    } else {
      schemaTbody.innerHTML = schemaRows.map(r => `
        <tr style="border-bottom:1px solid var(--border);">
          <td style="padding:6px 10px;"><span class="badge ${r.type === 'API3_OVERFETCH' ? 'badge-rose' : 'badge-amber'}">${escapeHtml(r.type)}</span></td>
          <td style="padding:6px 10px; font-family:monospace; font-size:11px; word-break:break-all;">${escapeHtml(r.url)}</td>
          <td style="padding:6px 10px; font-family:monospace; font-size:11px;">${escapeHtml(r.detail)}</td>
        </tr>
      `).join('');
    }
  }
}

function renderDefenseSectionCard(badgeId, listId, rows, emptyText, suffixSingular = 'Risk') {
  const badge = document.getElementById(badgeId);
  const list = document.getElementById(listId);
  if (badge) {
    badge.textContent = rows.length > 0 ? `${rows.length} ${suffixSingular}${rows.length === 1 ? '' : 's'}` : 'Clean';
    badge.className = `badge ${rows.length > 0 ? 'badge-amber' : 'badge-emerald'}`;
  }
  if (list) {
    list.innerHTML = rows.length === 0
      ? `<span>${escapeHtml(emptyText)}</span>`
      : rows.map(r => `<div style="margin-bottom:6px;"><span class="badge ${r.cls || 'badge-amber'}">${escapeHtml(r.tag)}</span> ${r.html}</div>`).join('');
  }
}

function renderDefenseTab(sec) {
  const csrf = (sec && sec.csrfAudit) || { vulnerableForms: [], unprotectedMutations: [] };
  const domNav = (sec && sec.domNavigation) || { redirectVectors: [], clobberCandidates: [], tabnabbingLinks: [] };
  const meta = (sec && sec.pageMetadata) || { publicAttribution: [], commentLeaks: [], adminMetadataLeaks: [] };
  const ai = (sec && sec.aiSurface) || { directProviderCalls: [], exposedPrompts: [], unsanitizedSinks: [] };
  const ssrf = (sec && sec.ssrfSurface) || { internalTargets: [], proxySurfaces: [] };
  const tplUp = (sec && sec.templateUpload) || { templateSinks: [], cstiSurfaces: [], uploadRisks: [] };
  const baas = (sec && sec.baasSurface) || { backends: [], privilegedLeaks: [] };

  const csrfRows = [
    ...(csrf.vulnerableForms || []).map(f => ({
      tag: 'FORM NO TOKEN',
      cls: f.hasPassword || f.hasPayment ? 'badge-rose' : 'badge-amber',
      html: `<code>${escapeHtml(f.method)} ${escapeHtml(f.action)}</code>`
    })),
    ...(csrf.unprotectedMutations || []).map(m => ({
      tag: 'WEAK SAMESITE MUTATION',
      cls: 'badge-rose',
      html: `<code>${escapeHtml(m.method)} ${escapeHtml(m.url)}</code>`
    }))
  ];

  const domNavRows = [
    ...(domNav.redirectVectors || []).map(r => ({
      tag: 'REDIRECT SINK',
      cls: r.schemeRisk === 'DANGEROUS_SCHEME' ? 'badge-rose' : 'badge-amber',
      html: `<code>${escapeHtml(r.parameter)}</code> -> <code>${escapeHtml(r.destination)}</code>`
    })),
    ...(domNav.clobberCandidates || []).map(c => ({
      tag: 'DOM CLOBBER',
      html: `<code>${escapeHtml(c.identifier)}</code>: ${escapeHtml(c.reason)}`
    })),
    ...(domNav.tabnabbingLinks || []).map(l => ({
      tag: 'NOOPENER MISSING',
      html: `<code>${escapeHtml(l)}</code>`
    }))
  ];

  const metaRows = [
    ...(meta.adminMetadataLeaks || []).map(a => ({
      tag: 'ADMIN/USER METADATA',
      cls: 'badge-rose',
      html: `<code>${escapeHtml(a.source)}</code>: ${escapeHtml((a.fields || []).map(f => `${f.key} (${f.masked})`).join(', ') || 'User Enum Endpoint')}`
    })),
    ...(meta.commentLeaks || []).map(c => ({
      tag: 'HTML COMMENT',
      html: `<code>${escapeHtml(c.preview)}</code>`
    })),
    ...(meta.publicAttribution || []).map(p => ({
      tag: 'PUBLIC SEO AUTHOR',
      cls: 'badge-neutral',
      html: `${escapeHtml(p.source)}: <strong>${escapeHtml(p.name)}</strong>`
    }))
  ];

  const aiRows = [
    ...(ai.directProviderCalls || []).map(d => ({
      tag: 'DIRECT LLM CALL',
      cls: d.hasClientAuthHeader ? 'badge-rose' : 'badge-amber',
      html: `<code>${escapeHtml(d.provider)}</code> in <code>${escapeHtml(d.source)}</code>`
    })),
    ...(ai.exposedPrompts || []).map(p => ({
      tag: 'PROMPT EXPOSED',
      html: `<code>${escapeHtml(p.key)}</code> (${escapeHtml(p.source)}): ${escapeHtml(p.preview)}`
    })),
    ...(ai.unsanitizedSinks || []).map(s => ({
      tag: 'UNSANITIZED AI SINK',
      cls: 'badge-rose',
      html: `<code>${escapeHtml(s.source)}</code>: ${escapeHtml(s.snippet)}`
    }))
  ];

  const ssrfRows = [
    ...(ssrf.internalTargets || []).map(t => ({
      tag: t.classification || 'INTERNAL URI',
      cls: t.classification === 'CLOUD_METADATA' ? 'badge-rose' : 'badge-amber',
      html: `<code>${escapeHtml(t.parameter)}</code> -> <code>${escapeHtml(t.value)}</code>`
    })),
    ...(ssrf.proxySurfaces || []).map(p => ({
      tag: 'FETCH PROXY',
      html: `<code>${escapeHtml(p.parameter)}</code> on <code>${escapeHtml(p.sourceUrl)}</code>`
    }))
  ];

  const tplUpRows = [
    ...(tplUp.templateSinks || []).map(s => ({
      tag: `${s.framework || 'TEMPLATE'} SINK`,
      cls: 'badge-rose',
      html: `<code>${escapeHtml(s.sink)}</code> in <code>${escapeHtml(s.source)}</code>`
    })),
    ...(tplUp.cstiSurfaces || []).map(c => ({
      tag: 'CSTI SURFACE',
      html: `<code>${escapeHtml(c.framework)}</code>: ${escapeHtml(c.indicator)}`
    })),
    ...(tplUp.uploadRisks || []).map(u => ({
      tag: 'FILE UPLOAD',
      html: `<code>${escapeHtml(u.name)}</code> (accept: <code>${escapeHtml(u.accept)}</code>)`
    }))
  ];

  renderDefenseSectionCard('csrfStatusBadge', 'csrfAuditList', csrfRows, 'No unprotected POST forms or weak SameSite mutations detected.');
  renderDefenseSectionCard('domNavStatusBadge', 'domNavList', domNavRows, 'No off-origin redirect params, unsafe links, or DOM clobber candidates detected.');
  renderDefenseSectionCard('pageMetadataBadge', 'pageMetadataList', metaRows, 'No internal HTML comment leaks or admin metadata serialization detected.', 'Item');
  renderDefenseSectionCard('aiSurfaceBadge', 'aiSurfaceList', aiRows, 'No client-side LLM endpoints, serialized system prompts, or raw AI HTML sinks detected.', 'Finding');
  renderDefenseSectionCard('ssrfSurfaceBadge', 'ssrfSurfaceList', ssrfRows, 'No cloud metadata targets, private network URIs, or fetch proxy parameters observed.');
  renderDefenseSectionCard('templateUploadBadge', 'templateUploadList', tplUpRows, 'No unsafe template HTML bindings, CSTI markers, or unrestricted file inputs detected.');

  const baasRows = [
    ...(baas.privilegedLeaks || []).map(l => ({
      tag: 'CRITICAL SECRET',
      cls: 'badge-rose',
      html: `<strong>${escapeHtml(l.provider)}</strong> in <code>${escapeHtml(l.source)}</code> (${escapeHtml(l.maskedValue)})`
    })),
    ...(baas.backends || []).map(b => ({
      tag: b.provider,
      cls: 'badge-amber',
      html: `<code>${escapeHtml(b.endpoint)}</code> &mdash; ${escapeHtml(b.lockCheck)}`
    }))
  ];
  renderDefenseSectionCard('baasSurfaceBadge', 'baasSurfaceList', baasRows, 'No Cloud BaaS endpoints or exposed client secret variables detected.', 'Backend');

  const totalDefenseRisks = csrfRows.length + domNavRows.length + (meta.adminMetadataLeaks?.length || 0) + (meta.commentLeaks?.length || 0) + aiRows.length + ssrfRows.length + tplUpRows.length + baasRows.length;
  const topBadge = document.getElementById('defenseSurfaceBadge');
  if (topBadge) {
    topBadge.textContent = `${totalDefenseRisks} Risk${totalDefenseRisks === 1 ? '' : 's'}`;
    topBadge.className = `badge ${totalDefenseRisks > 0 ? 'badge-amber' : 'badge-emerald'}`;
  }

  // Localhost Practice Lab & Benchmark (Juice Shop / WebGoat)
  const lab = (sec && sec.localLabBenchmark) || { isLocalhost: false, appLabel: 'Not Assessed', detectedCount: 0, totalChecks: 0, detectionRatePercent: 0, challenges: [] };
  const labBadge = document.getElementById('localLabBadge');
  const labScoreBadge = document.getElementById('localLabScoreBadge');
  const labSummary = document.getElementById('localLabSummary');
  const labList = document.getElementById('localLabChecklist');
  const btnLabRun = document.getElementById('btnRunLocalLabChecks');

  if (labBadge) {
    labBadge.textContent = lab.isLocalhost ? 'LOCAL LAB ACTIVE' : 'Non-Local Target';
    labBadge.className = `badge ${lab.isLocalhost ? 'badge-cyan' : 'badge-neutral'}`;
  }
  if (labScoreBadge) {
    labScoreBadge.textContent = `${lab.detectionRatePercent || 0}% Detected (${lab.detectedCount}/${lab.totalChecks})`;
    labScoreBadge.className = `badge ${lab.detectionRatePercent >= 60 ? 'badge-emerald' : 'badge-amber'}`;
  }
  if (labSummary) {
    labSummary.textContent = `${lab.appLabel} — Client-Observable Security Benchmark`;
  }
  if (labList) {
    const challenges = lab.challenges || [];
    if (challenges.length === 0) {
      labList.innerHTML = '<span style="color:var(--text-secondary);">Open localhost / OWASP Juice Shop / WebGoat or a demo snapshot to view guided lab benchmarks.</span>';
    } else {
      labList.innerHTML = challenges.map(ch => `
        <div style="padding:8px 10px; border:1px solid var(--border); border-radius:4px; background:var(--bg-muted);">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
            <strong>${escapeHtml(ch.name)}</strong>
            <span class="badge ${ch.detected ? 'badge-emerald' : 'badge-neutral'}" style="font-size:10px;">${ch.detected ? 'DETECTED' : 'NOT SEEN YET'}</span>
          </div>
          <div style="font-size:11px; color:var(--text-secondary); margin-top:3px;"><strong>Why It Breaks:</strong> ${escapeHtml(ch.whyItBreaks)}</div>
          <div style="font-size:11px; color:#10b981; margin-top:2px;"><strong>Secure Fix:</strong> ${escapeHtml(ch.secureFix)}</div>
        </div>
      `).join('');
    }
  }

  if (btnLabRun && !btnLabRun._bound) {
    btnLabRun._bound = true;
    btnLabRun.addEventListener('click', async () => {
      const resultsEl = document.getElementById('localLabActiveResults');
      const tokenEl = document.getElementById('localLabAuthToken');
      const authToken = tokenEl ? tokenEl.value.trim() : '';
      const targetUrl = currentSession?.url || '';
      const curLab = (currentSecurityReport && currentSecurityReport.localLabBenchmark) || { appType: 'GENERIC_LOCALHOST' };
      const verifier = new ActiveVerificationInterface({
        enabled: true,
        authorizationToken: authToken || null
      });
      if (!targetUrl || !verifier.canVerify(targetUrl).permitted) {
        if (resultsEl) {
          resultsEl.textContent = verifier.canVerify(targetUrl).reason || 'Local checks only run on localhost / 127.0.0.1 with an authorization token.';
        }
        return;
      }
      if (resultsEl) resultsEl.textContent = 'Running read-only localhost lab template check...';
      try {
        const origin = new URL(targetUrl).origin;
        const checks = await LocalLabMode.runAuthorizedLabChecks(origin, verifier, curLab.appType);
        if (resultsEl) {
          resultsEl.innerHTML = checks.map(c => `<div><code>${escapeHtml(c.url || c.templateId)}</code> &rarr; <strong>${c.matched ? 'MATCHED' : `Status ${c.status || 'Checked'}`}</strong> (${escapeHtml(c.evidence || c.reason || '')})</div>`).join('');
        }
      } catch (err) {
        if (resultsEl) resultsEl.textContent = `Local check error: ${err.message}`;
      }
    });
  }

  const btnDevQa = document.getElementById('btnRunLocalDevQa');
  if (btnDevQa && !btnDevQa._bound) {
    btnDevQa._bound = true;
    btnDevQa.addEventListener('click', async () => {
      const resultsEl = document.getElementById('localLabActiveResults');
      const tokenEl = document.getElementById('localLabAuthToken');
      const authToken = tokenEl ? tokenEl.value.trim() : '';
      const targetUrl = currentSession?.url || '';
      const verifier = new ActiveVerificationInterface({
        enabled: true,
        authorizationToken: authToken || null
      });
      if (!targetUrl || !verifier.canVerify(targetUrl).permitted) {
        if (resultsEl) {
          resultsEl.textContent = verifier.canVerify(targetUrl).reason || 'Pre-prod Dev QA runs strictly on localhost / 127.0.0.1 with an authorization token.';
        }
        return;
      }
      if (resultsEl) resultsEl.textContent = 'Running read-only loopback Dev QA verification...';
      try {
        const origin = new URL(targetUrl).origin;
        const qa = await LocalLabMode.runPreProductionDevQa(origin, verifier);
        if (resultsEl) {
          if (!qa.executed) {
            resultsEl.textContent = qa.reason || 'Pre-prod Dev QA skipped.';
          } else {
            resultsEl.innerHTML = qa.checks.map(chk => {
              const cls = chk.status === 'PASS' ? 'badge-emerald' : (chk.status === 'WARN' ? 'badge-amber' : 'badge-rose');
              return `<div style="margin-top:4px;"><span class="badge ${cls}" style="font-size:10px;">${escapeHtml(chk.status)}</span> <strong>${escapeHtml(chk.name)}:</strong> ${escapeHtml(chk.detail)}</div>`;
            }).join('');
          }
        }
      } catch (err) {
        if (resultsEl) resultsEl.textContent = `Local Dev QA error: ${err.message}`;
      }
    });
  }
}


