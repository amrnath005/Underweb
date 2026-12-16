// Apply saved theme immediately
(function initTheme() {
  const savedTheme = localStorage.getItem('uw-theme') || 'light';
  document.documentElement.setAttribute('data-theme', savedTheme);
})();

import { FingerprintEngine } from '../../detection/fingerprint-engine.js';
import { LeakDetector } from '../../security/leak-detector.js';
import { FraudShieldAnalyzer } from '../../security/fraud-shield-analyzer.js';
import { SecurityAnalyzer } from '../../security/security-analyzer.js';
import { BountyTriageFilter, BOUNTY_TRIAGE_MODES } from '../../security/bounty-triage-filter.js';
import { HarExporter } from '../../security/har-exporter.js';
import { ScopeManager } from '../../security/scope-manager.js';

function createEmptySession(tabId, url = '', title = '') {
  let host = '';
  if (url) {
    try {
      host = new URL(url).hostname;
    } catch {}
  }
  return {
    tabId: tabId || 0,
    url: url || '',
    title: title || (host || 'Active Tab'),
    startTime: Date.now(),
    primaryDomain: host || 'No active tab',
    stats: {
      totalRequests: 0,
      totalBytes: 0,
      firstPartyCount: 0,
      thirdPartyCount: 0,
      apiCount: 0
    },
    domainsCount: host ? 1 : 0,
    protocols: [],
    runtime: {
      frameworks: [],
      globals: [],
      apis: [],
      domMetrics: { frameworkMarkers: [] },
      storage: { localStorageCount: 0, cookies: [] }
    },
    security: {
      isHttps: url ? url.startsWith('https://') : false,
      headers: {}
    }
  };
}

document.addEventListener('DOMContentLoaded', async () => {
  try {
    const protocolBadge = document.getElementById('protocolBadge');
  const siteProtocol = document.getElementById('siteProtocol');
  const siteHostname = document.getElementById('siteHostname');
  const securityBadge = document.getElementById('securityBadge');
  const popupLeakBadge = document.getElementById('popupLeakBadge');

  const totalRequests = document.getElementById('totalRequests');
  const domainsCount = document.getElementById('domainsCount');
  const thirdPartyCount = document.getElementById('thirdPartyCount');
  const apiCount = document.getElementById('apiCount');

  const techBadgesContainer = document.getElementById('techBadgesContainer');
  const techCountBadge = document.getElementById('techCountBadge');
  const infraBadgesContainer = document.getElementById('infraBadgesContainer');
  const cookieMetric = document.getElementById('cookieMetric');
  const storageMetric = document.getElementById('storageMetric');

  const openDashboardBtn = document.getElementById('openDashboardBtn');
  const themeToggleBtn = document.getElementById('themeToggleBtn');

  function updatePopupThemeIcon(theme) {
    const icon = document.getElementById('popupThemeIcon');
    if (!icon) return;
    if (theme === 'dark') {
      icon.innerHTML = '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path>';
    } else {
      icon.innerHTML = '<circle cx="12" cy="12" r="5"></circle><line x1="12" y1="1" x2="12" y2="3"></line><line x1="12" y1="21" x2="12" y2="23"></line><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line><line x1="1" y1="12" x2="3" y2="12"></line><line x1="21" y1="12" x2="23" y2="12"></line><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line>';
    }
  }

  if (themeToggleBtn) {
    const html = document.documentElement;
    updatePopupThemeIcon(html.getAttribute('data-theme') || 'light');
    themeToggleBtn.addEventListener('click', () => {
      const curr = html.getAttribute('data-theme') || 'light';
      const next = curr === 'light' ? 'dark' : 'light';
      html.setAttribute('data-theme', next);
      localStorage.setItem('uw-theme', next);
      updatePopupThemeIcon(next);
    });
  }

  let activeTab = null;
  if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.query) {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      activeTab = tab;
    } catch {}
  }

  // Open Dashboard handler
  openDashboardBtn.addEventListener('click', () => {
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getURL) {
      const dashboardUrl = chrome.runtime.getURL(`src/ui/dashboard/dashboard.html${activeTab ? `?tabId=${activeTab.id}` : ''}`);
      chrome.tabs.create({ url: dashboardUrl });
    } else {
      window.open('../dashboard/dashboard.html', '_blank');
    }
  });

  let session = null;

  // 1. Query Background Service Worker first for full in-memory telemetry (complete snapshot)
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage && activeTab) {
    try {
      const response = await chrome.runtime.sendMessage({
        action: 'GET_TAB_SESSION',
        tabId: activeTab.id
      });
      if (response && response.success && response.data) {
        session = response.data;
      }
    } catch {}
  }

  // 2. Fallback to compact chrome.storage.session if background response unavailable
  if (!session && typeof chrome !== 'undefined' && chrome.storage && chrome.storage.session && activeTab) {
    try {
      const stored = await chrome.storage.session.get([`session_${activeTab.id}`]);
      if (stored && stored[`session_${activeTab.id}`]) {
        session = stored[`session_${activeTab.id}`];
      }
    } catch {}
  }

  // 3. Auto-trigger live DOM + MAIN-world rescan if tab opened before extension loaded
  if (
    typeof chrome !== 'undefined' &&
    chrome.runtime &&
    chrome.runtime.sendMessage &&
    activeTab &&
    activeTab.url &&
    activeTab.url.startsWith('http') &&
    (!session || !session.runtime || !session.runtime.domMetrics || !Array.isArray(session.runtime.domMetrics.scripts))
  ) {
    try {
      const rescan = await chrome.runtime.sendMessage({ action: 'RESCAN_ACTIVE_TAB', tabId: activeTab.id });
      if (rescan && rescan.success && rescan.data) {
        session = rescan.data;
      }
    } catch {}
  }

  // 4. Fallback to clean real tab empty shell (NO MOCK DATA)
  if (!session) {
    session = createEmptySession(activeTab ? activeTab.id : 0, activeTab ? activeTab.url : '', activeTab ? activeTab.title : '');
  }

    // Render Target URL
    if (session.url) {
      try {
        const u = new URL(session.url);
        siteProtocol.textContent = u.protocol + '//';
        siteHostname.textContent = u.hostname + (u.pathname !== '/' ? u.pathname : '');
      } catch {
        siteHostname.textContent = session.url;
      }
    }

    // Protocol & Security
    const isHttps = (session.security && session.security.isHttps) || (session.url ? session.url.startsWith('https://') : false);
    securityBadge.textContent = isHttps ? 'HTTPS' : 'INSECURE';
    securityBadge.className = `badge ${isHttps ? 'badge-emerald' : 'badge-rose'}`;

    // Pre-Attack Fraud Shield Early Warning
    const fraudReport = FraudShieldAnalyzer.analyze(session);
    const fraudAlertBanner = document.getElementById('fraudAlertBanner');
    const fraudAlertTitle = document.getElementById('fraudAlertTitle');
    const fraudAlertBadge = document.getElementById('fraudAlertBadge');
    const fraudAlertMessage = document.getElementById('fraudAlertMessage');

    if (fraudAlertBanner && (fraudReport.riskLevel === 'CRITICAL' || fraudReport.riskLevel === 'HIGH') && fraudReport.alerts.length > 0) {
      fraudAlertBanner.style.display = 'block';
      if (fraudAlertBadge) fraudAlertBadge.textContent = fraudReport.riskLevel;
      if (fraudAlertTitle) fraudAlertTitle.textContent = 'PRE-ATTACK FRAUD WARNING';
      if (fraudAlertMessage) fraudAlertMessage.textContent = fraudReport.alerts[0].message;
      fraudAlertBanner.onclick = () => {
        if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getURL) {
          const dashboardUrl = chrome.runtime.getURL(`src/ui/dashboard/dashboard.html?tab=tab-fraud${activeTab ? `&tabId=${activeTab.id}` : ''}`);
          chrome.tabs.create({ url: dashboardUrl });
        } else {
          window.open('../dashboard/dashboard.html?tab=tab-fraud', '_blank');
        }
      };
    }

    // In-Flight Database/Secret Leaks
    const detectedLeaks = LeakDetector.detect(session);
    if (popupLeakBadge) {
      if (detectedLeaks.length > 0) {
        popupLeakBadge.style.display = 'inline-block';
        popupLeakBadge.textContent = `${detectedLeaks.length} Leak${detectedLeaks.length > 1 ? 's' : ''}`;
        popupLeakBadge.onclick = (e) => {
          e.stopPropagation();
          if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getURL) {
            const dashboardUrl = chrome.runtime.getURL(`src/ui/dashboard/dashboard.html?tab=tab-security${activeTab ? `&tabId=${activeTab.id}` : ''}`);
            chrome.tabs.create({ url: dashboardUrl });
          } else {
            window.open('../dashboard/dashboard.html?tab=tab-security', '_blank');
          }
        };
      } else {
        popupLeakBadge.style.display = 'none';
      }
    }

    if (session.protocols && session.protocols.length > 0) {
      protocolBadge.textContent = session.protocols[0].toUpperCase();
    } else if (session.runtime && session.runtime.performance && session.runtime.performance.protocol) {
      protocolBadge.textContent = session.runtime.performance.protocol.toUpperCase();
    } else {
      protocolBadge.textContent = isHttps ? 'TLS 1.3' : 'HTTP';
    }

    // Metrics
    totalRequests.textContent = session.stats.totalRequests || 0;
    domainsCount.textContent = session.domainsCount || 0;
    thirdPartyCount.textContent = session.stats.thirdPartyCount || 0;
    apiCount.textContent = session.stats.apiCount || (session.runtime.apis ? session.runtime.apis.length : 0);

    // Detected Tech via universal FingerprintEngine
    const detectedTechs = FingerprintEngine.detect(session);
    techCountBadge.textContent = `${detectedTechs.length} Techs`;

    if (detectedTechs.length > 0) {
      techBadgesContainer.innerHTML = '';
      detectedTechs.slice(0, 10).forEach(t => {
        const badge = document.createElement('span');
        badge.className = `badge ${t.confidence === 'HIGH' ? 'badge-cyan' : 'badge-neutral'}`;
        badge.textContent = t.name;
        badge.title = `${t.category} (${t.status}, ${t.confidence} confidence, score: ${t.score}%)`;
        techBadgesContainer.appendChild(badge);
      });
      if (detectedTechs.length > 10) {
        const moreBadge = document.createElement('span');
        moreBadge.className = 'badge badge-neutral';
        moreBadge.textContent = `+${detectedTechs.length - 10} more`;
        techBadgesContainer.appendChild(moreBadge);
      }
    } else {
      techBadgesContainer.innerHTML = '<span class="text-muted" style="font-size:11px;">None detected yet</span>';
    }

    // Infrastructure detection
    const infraItems = [];
    let h = (session.security && session.security.headers) || {};
    if (Object.keys(h).length === 0 && session.requests && session.requests.length > 0) {
      const mainReq = session.requests.find(r => (r.type === 'main_frame' || r.type === 'document') && r.responseHeaders) || session.requests.find(r => r.responseHeaders);
      if (mainReq && mainReq.responseHeaders) {
        h = mainReq.responseHeaders;
      }
    }

    if (h && Object.keys(h).length > 0) {
      if (h['cf-ray'] || (h['server'] && h['server'].toLowerCase().includes('cloudflare'))) {
        infraItems.push('Cloudflare');
      }
      if (h['x-amz-cf-id'] || h['x-amz-id-2']) {
        infraItems.push('AWS CloudFront');
      }
      if (h['x-vercel-id']) {
        infraItems.push('Vercel');
      }
      if (h['x-nf-request-id'] || (h['server'] && h['server'].toLowerCase().includes('netlify'))) {
        infraItems.push('Netlify');
      }
      if (h['x-fastly-request-id']) {
        infraItems.push('Fastly');
      }
      if (h['server']) {
        infraItems.push(h['server']);
      }
    }

    if (session.domains && session.domains.length > 0) {
      const domainsJoined = session.domains.join(' ').toLowerCase();
      if (!infraItems.includes('Cloudflare') && domainsJoined.includes('cloudflare')) infraItems.push('Cloudflare');
      if (!infraItems.includes('AWS CloudFront') && (domainsJoined.includes('cloudfront') || domainsJoined.includes('amazonaws'))) infraItems.push('AWS CloudFront');
      if (!infraItems.includes('Vercel') && domainsJoined.includes('vercel')) infraItems.push('Vercel');
    }

    if (session.ipAddresses && session.ipAddresses.length > 0) {
      infraItems.push(`IP: ${session.ipAddresses[0]}`);
    }

    if (infraItems.length > 0) {
      infraBadgesContainer.innerHTML = '';
      infraItems.slice(0, 4).forEach(item => {
        const badge = document.createElement('span');
        badge.className = 'badge badge-purple';
        badge.textContent = item;
        infraBadgesContainer.appendChild(badge);
      });
    } else {
      infraBadgesContainer.innerHTML = '<span class="text-muted" style="font-size:11px;">Awaiting response headers</span>';
    }

    // Storage & Live Security Score + Top Findings
    const lsCount = session.runtime && session.runtime.storage ? session.runtime.storage.localStorageCount : 0;
    storageMetric.textContent = `${lsCount} LocalStorage Keys`;

    const popupSignalLeadBadge = document.getElementById('popupSignalLeadBadge');
    const popupScoreBadge = document.getElementById('popupScoreBadge');
    const popupFindingsList = document.getElementById('popupFindingsList');
    const popupHeaderWarn = document.getElementById('popupHeaderWarn');
    const btnPopupReloadScan = document.getElementById('btnPopupReloadScan');
    const btnPopupCopyUrls = document.getElementById('btnPopupCopyUrls');
    const btnPopupExportHar = document.getElementById('btnPopupExportHar');
    const btnPopupRescan = document.getElementById('btnPopupRescan');

    const getSavedScopeRules = () => {
      try { return localStorage.getItem('uw-scope-rules') || ''; } catch { return ''; }
    };

    const flashButtonLabel = (btn, tempText, fallbackText, delayMs = 1400) => {
      if (!btn) return;
      btn.textContent = tempText;
      setTimeout(() => {
        if (btn) btn.textContent = fallbackText;
      }, delayMs);
    };

    const isHttpActive = !!(activeTab && activeTab.url && activeTab.url.startsWith('http'));
    [btnPopupCopyUrls, btnPopupExportHar, btnPopupRescan].forEach(btn => {
      if (btn && !isHttpActive) btn.disabled = true;
    });

    if (btnPopupCopyUrls && !btnPopupCopyUrls._bound) {
      btnPopupCopyUrls._bound = true;
      btnPopupCopyUrls.addEventListener('click', async () => {
        if (!session) return;
        const rules = ScopeManager.parseRules(getSavedScopeRules());
        const defaultApex = session.primaryApex || session.primaryDomain || '';
        const candidates = [
          session.url,
          ...((session.requests || []).map(r => r && r.url)),
          ...((session.runtime?.apis || []).map(a => a && a.url))
        ].filter(u => typeof u === 'string' && u.startsWith('http'));

        const inScopeUrls = Array.from(new Set(candidates)).filter(
          u => ScopeManager.evaluateUrl(u, rules, defaultApex).inScope
        );

        if (inScopeUrls.length === 0) {
          flashButtonLabel(btnPopupCopyUrls, '0 In-Scope', 'Copy URLs');
          return;
        }
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(inScopeUrls.join('\n'));
            flashButtonLabel(btnPopupCopyUrls, `Copied ${inScopeUrls.length}`, 'Copy URLs');
          } else {
            flashButtonLabel(btnPopupCopyUrls, 'No Clipboard', 'Copy URLs');
          }
        } catch {
          flashButtonLabel(btnPopupCopyUrls, 'Copy Failed', 'Copy URLs');
        }
      });
    }

    if (btnPopupExportHar && !btnPopupExportHar._bound) {
      btnPopupExportHar._bound = true;
      btnPopupExportHar.addEventListener('click', () => {
        if (!session) return;
        const harText = HarExporter.serialize(session, {
          rawScopeRules: getSavedScopeRules(),
          redactAuthHeaders: true
        });
        const safeDomain = String(session.primaryDomain || 'underweb').replace(/[^a-zA-Z0-9.-]/g, '_');
        const blob = new Blob([harText], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${safeDomain}-underweb.har`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        flashButtonLabel(btnPopupExportHar, 'Exported!', 'Export HAR 1.2');
      });
    }

    if (btnPopupRescan && !btnPopupRescan._bound) {
      btnPopupRescan._bound = true;
      btnPopupRescan.addEventListener('click', async () => {
        if (!activeTab || typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) return;
        btnPopupRescan.disabled = true;
        btnPopupRescan.textContent = 'Scanning...';
        try {
          await chrome.runtime.sendMessage({ action: 'RESCAN_ACTIVE_TAB', tabId: activeTab.id });
          await new Promise(resolve => setTimeout(resolve, 450));
          const updated = await chrome.runtime.sendMessage({ action: 'GET_TAB_SESSION', tabId: activeTab.id });
          if (updated && updated.session) {
            session = updated.session;
          }
          if (chrome.cookies && chrome.cookies.getAll && session?.url?.startsWith('http')) {
            chrome.cookies.getAll({ url: session.url }, (freshCookies) => {
              renderPopupSecurity(freshCookies || []);
            });
          } else {
            renderPopupSecurity([]);
          }
          flashButtonLabel(btnPopupRescan, 'Updated!', 'Rescan Tab');
        } catch {
          flashButtonLabel(btnPopupRescan, 'Retry', 'Rescan Tab');
        } finally {
          btnPopupRescan.disabled = !isHttpActive;
        }
      });
    }

    if (btnPopupReloadScan && activeTab) {
      btnPopupReloadScan.onclick = async () => {
        if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.reload) {
          btnPopupReloadScan.textContent = 'Reloading...';
          btnPopupReloadScan.disabled = true;
          await chrome.tabs.reload(activeTab.id);
          window.close();
        }
      };
    }

    const renderPopupSecurity = (cookies = []) => {
      cookieMetric.textContent = `${cookies.length} Cookie${cookies.length === 1 ? '' : 's'}`;
      const sec = SecurityAnalyzer.analyze(session, cookies);

      const triage = BountyTriageFilter.filter(sec.findings || [], BOUNTY_TRIAGE_MODES.LEADS_ONLY);
      const leadCount = triage.filtered.length;
      if (popupSignalLeadBadge) {
        popupSignalLeadBadge.textContent = `${leadCount} Tier-1 Lead${leadCount === 1 ? '' : 's'}`;
        popupSignalLeadBadge.className = leadCount > 0 ? 'badge badge-red' : 'badge badge-emerald';
      }

      if (popupHeaderWarn) {
        popupHeaderWarn.style.display = (session.url && session.url.startsWith('http') && sec.assessmentState !== 'ASSESSED') ? 'flex' : 'none';
      }

      if (popupScoreBadge) {
        if (sec.score === null) {
          popupScoreBadge.textContent = 'Awaiting Headers';
          popupScoreBadge.className = 'badge badge-amber';
        } else {
          const cls = sec.score >= 85 ? 'badge-emerald' : (sec.score >= 70 ? 'badge-cyan' : (sec.score >= 50 ? 'badge-amber' : 'badge-rose'));
          popupScoreBadge.textContent = `Grade ${sec.grade} · ${sec.score}/100`;
          popupScoreBadge.className = `badge ${cls}`;
        }
      }

      if (popupFindingsList) {
        const sevRank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
        const topFindings = [...(sec.findings || [])]
          .filter(f => f.severity !== 'INFO')
          .sort((a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9))
          .slice(0, 3);

        if (topFindings.length === 0) {
          popupFindingsList.innerHTML = `<span class="empty-state-text">${sec.assessmentState === 'ASSESSED' ? 'No medium/high issues observed on this view.' : 'Reload tab to evaluate full response headers.'}</span>`;
        } else {
          popupFindingsList.innerHTML = '';
          topFindings.forEach(f => {
            const row = document.createElement('div');
            row.className = 'popup-finding-row';
            const cls = (f.severity === 'CRITICAL' || f.severity === 'HIGH') ? 'badge-rose' : (f.severity === 'MEDIUM' ? 'badge-amber' : 'badge-cyan');
            const titleSpan = document.createElement('span');
            titleSpan.className = 'popup-finding-title';
            titleSpan.title = String(f.title || '');
            titleSpan.textContent = String(f.title || '');
            const sevSpan = document.createElement('span');
            sevSpan.className = `badge ${cls}`;
            sevSpan.textContent = String(f.severity || 'INFO');
            row.appendChild(titleSpan);
            row.appendChild(sevSpan);
            row.onclick = () => {
              const targetTab = (f.cwe === 'CWE-352' || f.cwe === 'CWE-601' || f.cwe === 'CWE-918' || String(f.id || '').startsWith('AI_')) ? 'tab-defense' : 'tab-security';
              if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getURL) {
                chrome.tabs.create({ url: chrome.runtime.getURL(`src/ui/dashboard/dashboard.html?tab=${targetTab}${activeTab ? `&tabId=${activeTab.id}` : ''}`) });
              }
            };
            popupFindingsList.appendChild(row);
          });
        }
      }
    };

    // Query cookies directly via chrome.cookies
    if (session.url && session.url.startsWith('http') && typeof chrome !== 'undefined' && chrome.cookies && chrome.cookies.getAll) {
      chrome.cookies.getAll({ url: session.url }, (cookies) => {
        renderPopupSecurity(cookies || []);
      });
    } else {
      renderPopupSecurity([]);
    }
  } catch (err) {
    console.error('Failed to load session data in popup:', err);
  }
});
