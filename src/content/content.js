// src/content/content.js
// Isolated Content Script: DOM analysis, client storage auditing,
// PerformanceObserver telemetry, and page-world relay to Background Service Worker.

(function () {
  const EVENT_PREFIX = '__UNDERWEB_TELEMETRY__';

  // Inject page-analyzer.js into MAIN world (fallback for browsers without scripting.executeScript world: MAIN)
  function injectPageAnalyzer() {
    try {
      const target = document.head || document.documentElement;
      if (!target) {
        document.addEventListener('DOMContentLoaded', injectPageAnalyzer, { once: true });
        return;
      }
      const script = document.createElement('script');
      script.src = chrome.runtime.getURL('src/content/page-analyzer.js');
      script.onload = () => script.remove();
      script.onerror = () => script.remove();
      target.appendChild(script);
    } catch {}
  }

  // Runtime findings aggregated in this content script
  const runtimeState = {
    globals: [],
    frameworks: [],
    libraries: [],
    apis: [],
    websockets: [],
    browserApis: [],
    performance: {},
    storage: {
      localStorageCount: 0,
      localStorageKeys: [],
      sessionStorageCount: 0,
      indexedDbDatabases: [],
      cookies: []
    },
    permissions: {},
    domMetrics: {
      scriptsCount: 0,
      stylesheetsCount: 0,
      imagesCount: 0,
      iframesCount: 0,
      scripts: [],
      stylesheets: [],
      metaTags: {},
      manifest: null,
      frameworkMarkers: []
    },
    messageListeners: [],
    postMessages: []
  };

  // 1. Listen for messages from MAIN world page-analyzer
  window.addEventListener('message', (event) => {
    if (event.source !== window || !event.data || event.data.source !== EVENT_PREFIX) return;

    const { type, data } = event.data;

    if (type === 'GLOBALS_DETECTED') {
      runtimeState.globals = data;
      dispatchTelemetry();
    } else if (type === 'BROWSER_API_USED') {
      if (!runtimeState.browserApis.some(b => b.api === data.api)) {
        runtimeState.browserApis.push(data);
        dispatchTelemetry();
      }
    } else if (type === 'API_REQUEST_START') {
      if (!runtimeState.apis.some(a => a.url === data.url && a.timestamp === data.timestamp)) {
        runtimeState.apis.push(data);
        if (runtimeState.apis.length > 50) runtimeState.apis.shift();
      }
      dispatchTelemetry();
    } else if (type === 'API_REQUEST_FINISH') {
      const existingApi = [...runtimeState.apis].reverse().find(a => a.url === data.url && a.method === data.method);
      if (existingApi) {
        Object.assign(existingApi, data);
      } else {
        runtimeState.apis.push(data);
        if (runtimeState.apis.length > 50) runtimeState.apis.shift();
      }
      dispatchTelemetry();
    } else if (type === 'WEBSOCKET_OPEN' || type === 'WEBSOCKET_CLOSE') {
      const existing = runtimeState.websockets.find(ws => ws.url === data.url);
      if (existing) {
        existing.status = type === 'WEBSOCKET_OPEN' ? 'OPEN' : 'CLOSED';
        existing.timestamp = data.timestamp;
      } else {
        runtimeState.websockets.push({
          url: data.url,
          status: type === 'WEBSOCKET_OPEN' ? 'OPEN' : 'CLOSED',
          timestamp: data.timestamp
        });
        if (runtimeState.websockets.length > 30) runtimeState.websockets.shift();
      }
      dispatchTelemetry();
    } else if (type === 'DOM_SINK_TRIGGERED') {
      if (!runtimeState.domSinks) runtimeState.domSinks = [];
      runtimeState.domSinks.push(data);
      if (runtimeState.domSinks.length > 50) runtimeState.domSinks.shift();
      dispatchTelemetry();
    } else if (type === 'CANARY_EXECUTED') {
      if (!runtimeState.domSinks) runtimeState.domSinks = [];
      runtimeState.domSinks.push({ ...data, canaryExecuted: true });
      dispatchTelemetry();
    } else if (type === 'MESSAGE_LISTENER_REGISTERED') {
      if (!runtimeState.messageListeners) runtimeState.messageListeners = [];
      runtimeState.messageListeners.push(data);
      if (runtimeState.messageListeners.length > 50) runtimeState.messageListeners.shift();
      dispatchTelemetry();
    } else if (type === 'POSTMESSAGE_DISPATCHED') {
      if (!runtimeState.postMessages) runtimeState.postMessages = [];
      runtimeState.postMessages.push(data);
      if (runtimeState.postMessages.length > 50) runtimeState.postMessages.shift();
      dispatchTelemetry();
    } else if (type === 'FRAUD_BEACON_SENT') {
      if (!runtimeState.fraudTelemetry) runtimeState.fraudTelemetry = { beacons: [], sensitiveInputListeners: [], walletCalls: [] };
      runtimeState.fraudTelemetry.beacons.push(data);
      if (runtimeState.fraudTelemetry.beacons.length > 30) runtimeState.fraudTelemetry.beacons.shift();
      dispatchTelemetry();
    } else if (type === 'FRAUD_SENSITIVE_LISTENER') {
      if (!runtimeState.fraudTelemetry) runtimeState.fraudTelemetry = { beacons: [], sensitiveInputListeners: [], walletCalls: [] };
      runtimeState.fraudTelemetry.sensitiveInputListeners.push(data);
      if (runtimeState.fraudTelemetry.sensitiveInputListeners.length > 30) runtimeState.fraudTelemetry.sensitiveInputListeners.shift();
      dispatchTelemetry();
    } else if (type === 'FRAUD_WALLET_CALL') {
      if (!runtimeState.fraudTelemetry) runtimeState.fraudTelemetry = { beacons: [], sensitiveInputListeners: [], walletCalls: [] };
      runtimeState.fraudTelemetry.walletCalls.push(data);
      if (runtimeState.fraudTelemetry.walletCalls.length > 30) runtimeState.fraudTelemetry.walletCalls.shift();
      dispatchTelemetry();
    } else if (type === 'HYDRATION_STATES_DETECTED') {
      runtimeState.hydrationStates = data;
      dispatchTelemetry();
    } else if (type === 'FINGERPRINT_API_CALLED') {
      if (!runtimeState.fingerprintingEvents) runtimeState.fingerprintingEvents = [];
      runtimeState.fingerprintingEvents.push(data);
      if (runtimeState.fingerprintingEvents.length > 60) runtimeState.fingerprintingEvents.shift();
      dispatchTelemetry();
    } else if (type === 'PROTOTYPE_POLLUTION_CANARY') {
      runtimeState.prototypePollutedKeys = Array.isArray(data) ? data : [];
      dispatchTelemetry();
    } else if (type === 'CSP_VIOLATION_OBSERVED') {
      if (!runtimeState.cspViolations) runtimeState.cspViolations = [];
      const dup = runtimeState.cspViolations.some(v => v.violatedDirective === data.violatedDirective && v.blockedURI === data.blockedURI);
      if (!dup) {
        runtimeState.cspViolations.push(data);
        if (runtimeState.cspViolations.length > 30) runtimeState.cspViolations.shift();
        dispatchTelemetry();
      }
    } else if (type === 'RUNTIME_ERROR_OBSERVED') {
      if (!runtimeState.jsErrors) runtimeState.jsErrors = [];
      const dup = runtimeState.jsErrors.some(e => e.message === data.message && e.filename === data.filename && e.lineno === data.lineno);
      if (!dup) {
        runtimeState.jsErrors.push(data);
        if (runtimeState.jsErrors.length > 30) runtimeState.jsErrors.shift();
        dispatchTelemetry();
      }
    } else if (type === 'UNHANDLED_REJECTION_OBSERVED') {
      if (!runtimeState.unhandledRejections) runtimeState.unhandledRejections = [];
      const dup = runtimeState.unhandledRejections.some(e => e.message === data.message);
      if (!dup) {
        runtimeState.unhandledRejections.push(data);
        if (runtimeState.unhandledRejections.length > 30) runtimeState.unhandledRejections.shift();
        dispatchTelemetry();
      }
    } else if (type === 'RESOURCE_ERROR_OBSERVED') {
      if (!runtimeState.resourceErrors) runtimeState.resourceErrors = [];
      const dup = runtimeState.resourceErrors.some(e => e.tag === data.tag && e.url === data.url);
      if (!dup) {
        runtimeState.resourceErrors.push(data);
        if (runtimeState.resourceErrors.length > 30) runtimeState.resourceErrors.shift();
        dispatchTelemetry();
      }
    } else if (type === 'CONSOLE_ERROR_OBSERVED') {
      if (!runtimeState.consoleErrors) runtimeState.consoleErrors = [];
      const dup = runtimeState.consoleErrors.some(e => e.message === data.message);
      if (!dup) {
        runtimeState.consoleErrors.push(data);
        if (runtimeState.consoleErrors.length > 30) runtimeState.consoleErrors.shift();
        dispatchTelemetry();
      }
    }
  });

  // 2. Perform DOM & CSS Inspection
  function analyzeDom() {
    // Scripts & stylesheets
    const scriptElements = Array.from(document.querySelectorAll('script[src]'));
    runtimeState.domMetrics.scriptsCount = document.querySelectorAll('script').length;
    runtimeState.domMetrics.scripts = scriptElements.map(s => s.src).filter(Boolean).slice(0, 100);
    runtimeState.inlineScripts = Array.from(document.querySelectorAll('script:not([src])'))
      .map(s => (s.textContent || '').trim())
      .filter(code => code.length > 10)
      .slice(0, 20)
      .map(code => code.slice(0, 32768));

    const linkElements = Array.from(document.querySelectorAll('link[rel="stylesheet"]'));
    runtimeState.domMetrics.stylesheetsCount = linkElements.length;
    runtimeState.domMetrics.stylesheets = linkElements.map(l => l.href).filter(Boolean).slice(0, 50);

    const manifestLink = document.querySelector('link[rel="manifest"]');
    runtimeState.domMetrics.manifest = manifestLink ? manifestLink.href : null;

    runtimeState.domMetrics.imagesCount = document.querySelectorAll('img').length;
    const iframes = Array.from(document.querySelectorAll('iframe'));
    runtimeState.domMetrics.iframesCount = iframes.length;
    runtimeState.domMetrics.iframes = iframes.map(f => ({
      src: f.src || f.getAttribute('data-src') || 'about:blank',
      sandbox: f.getAttribute('sandbox') || null,
      hasSandbox: f.hasAttribute('sandbox'),
      allow: f.getAttribute('allow') || null
    })).slice(0, 30);

    // Meta tags
    const metas = document.querySelectorAll('meta');
    const metaMap = {};
    metas.forEach(m => {
      const name = m.getAttribute('name') || m.getAttribute('property') || m.getAttribute('http-equiv');
      const content = m.getAttribute('content');
      if (name && content) {
        metaMap[name.toLowerCase()] = content;
      }
    });
    runtimeState.domMetrics.metaTags = metaMap;

    // Framework DOM markers
    const markers = [];
    if (document.getElementById('__next')) markers.push({ framework: 'Next.js', marker: '#__next' });
    if (document.getElementById('___gatsby')) markers.push({ framework: 'Gatsby', marker: '#___gatsby' });
    if (document.getElementById('__nuxt') || document.querySelector('[data-n-head]')) markers.push({ framework: 'Nuxt', marker: '#__nuxt or [data-n-head]' });
    if (document.getElementById('app') || document.querySelector('[data-v-]')) markers.push({ framework: 'Vue.js', marker: 'data-v- attribute or #app' });
    if (document.querySelector('[data-reactroot]') || document.querySelector('[data-react-helmet]')) markers.push({ framework: 'React', marker: '[data-reactroot]' });
    if (document.querySelector('[ng-version]')) markers.push({ framework: 'Angular', marker: `ng-version: ${document.querySelector('[ng-version]').getAttribute('ng-version')}` });
    if (document.querySelector('[ng-app]')) markers.push({ framework: 'AngularJS', marker: '[ng-app]' });
    if (document.querySelector('[class*="svelte-"]')) markers.push({ framework: 'Svelte', marker: 'class="svelte-*"' });
    if (document.querySelector('astro-island') || document.querySelector('[class*="astro-"]')) markers.push({ framework: 'Astro', marker: 'astro-island or class="astro-*"' });
    if (document.querySelector('[x-data]')) markers.push({ framework: 'Alpine.js', marker: '[x-data]' });
    if (document.querySelector('[hx-get]') || document.querySelector('[hx-post]')) markers.push({ framework: 'HTMX', marker: '[hx-*]' });
    if (document.querySelector('meta[name="generator"][content*="WordPress"]') || document.querySelector('link[href*="wp-content"]')) markers.push({ framework: 'WordPress', marker: 'WordPress asset/meta' });
    if (document.querySelector('#shopify-features') || document.querySelector('link[href*="cdn.shopify.com"]')) markers.push({ framework: 'Shopify', marker: 'Shopify asset/marker' });
    if (document.querySelector('#__VIEWSTATE')) markers.push({ framework: 'ASP.NET', marker: '#__VIEWSTATE' });
    if (document.querySelector('canvas')) markers.push({ framework: 'HTML5 Canvas', marker: 'canvas element' });

    // CSS Class inspections
    const classListSample = Array.from(document.querySelectorAll('[class]')).slice(0, 100).map(el => el.className).join(' ');
    if (/\b(flex|grid|p-\d|m-\d|text-(sm|base|lg|xl)|bg-(white|black|gray|slate))\b/.test(classListSample)) {
      markers.push({ framework: 'Tailwind CSS', marker: 'Utility class signatures (flex, grid, p-*, text-*)' });
    }
    if (/\b(navbar-toggler|form-control|modal-backdrop|carousel-item|dropdown-toggle)\b/.test(classListSample) || document.querySelector('link[href*="bootstrap"]')) {
      markers.push({ framework: 'Bootstrap', marker: 'Bootstrap class/stylesheet signatures' });
    }
    if (/\b(MuiButton|MuiBox|MuiTypography)\b/.test(classListSample)) {
      markers.push({ framework: 'Material UI (MUI)', marker: 'MUI component class signatures' });
    }
    if (/\b(ant-btn|ant-layout|ant-row)\b/.test(classListSample)) {
      markers.push({ framework: 'Ant Design', marker: 'Ant Design class signatures' });
    }
    if (/\b(chakra-button|chakra-stack)\b/.test(classListSample)) {
      markers.push({ framework: 'Chakra UI', marker: 'Chakra UI class signatures' });
    }

    runtimeState.domMetrics.frameworkMarkers = markers;

    // Forms metadata (passive credential, payment & CSRF token inspection)
    try {
      const formElements = Array.from(document.querySelectorAll('form'));
      runtimeState.domMetrics.forms = formElements.map(form => {
        const inputs = Array.from(form.querySelectorAll('input'));
        const actionAttr = form.getAttribute('action') || window.location.href;
        const hasPassword = inputs.some(inp => (inp.type || '').toLowerCase() === 'password');
        const hasPayment = inputs.some(inp => {
          const ac = (inp.getAttribute('autocomplete') || '').toLowerCase();
          const name = (inp.name || inp.id || '').toLowerCase();
          return ac.startsWith('cc-') || /card.?num|cvv|cvc|expir/i.test(name);
        });
        const hasCsrfToken = inputs.some(inp => {
          const type = (inp.type || '').toLowerCase();
          const name = (inp.name || inp.id || '').toLowerCase();
          return type === 'hidden' && /(?:csrf|xsrf|_token|authenticity_token|__requestverificationtoken|nonce)/i.test(name);
        });
        const isSearchForm = (form.getAttribute('role') || '').toLowerCase() === 'search' ||
          inputs.some(inp => (inp.type || '').toLowerCase() === 'search');
        let isCrossOriginAction = false;
        try {
          isCrossOriginAction = new URL(actionAttr, window.location.href).origin !== window.location.origin;
        } catch {}
        return {
          action: actionAttr,
          method: (form.getAttribute('method') || 'GET').toUpperCase(),
          hasPassword,
          hasPayment,
          hasCsrfToken,
          isSearchForm,
          isCrossOriginAction
        };
      }).slice(0, 25);
    } catch {}

    // Passive SEO author metadata, bounded HTML comments, unsafe target=_blank links, and DOM clobber candidates
    try {
      const jsonLdAuthors = [];
      document.querySelectorAll('script[type="application/ld+json"]').forEach(sc => {
        try {
          const obj = JSON.parse(sc.textContent || '{}');
          const author = obj && (obj.author?.name || (Array.isArray(obj.author) ? obj.author[0]?.name : obj.author));
          if (typeof author === 'string') jsonLdAuthors.push(author);
        } catch {}
      });
      runtimeState.domMetrics.seoMetadata = {
        authorMeta: metaMap['author'] || null,
        ogAuthor: metaMap['article:author'] || null,
        jsonLdAuthors: jsonLdAuthors.slice(0, 10)
      };

      const htmlComments = [];
      const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
      let node;
      while ((node = walker.nextNode()) && htmlComments.length < 25) {
        const txt = String(node.nodeValue || '').trim();
        if (txt.length >= 6) htmlComments.push(txt.slice(0, 300));
      }
      runtimeState.domMetrics.htmlComments = htmlComments;

      const unsafeLinks = [];
      let unsafeCount = 0;
      document.querySelectorAll('a[target="_blank"][href]').forEach(a => {
        try {
          const u = new URL(a.href, window.location.href);
          if (u.origin !== window.location.origin) {
            const rel = (a.getAttribute('rel') || '').toLowerCase();
            if (!rel.includes('noopener') && !rel.includes('noreferrer')) {
              unsafeCount++;
              if (unsafeLinks.length < 15) unsafeLinks.push(`${u.origin}${u.pathname}`);
            }
          }
        } catch {}
      });
      runtimeState.domMetrics.unsafeTargetBlankCount = unsafeCount;
      runtimeState.domMetrics.unsafeTargetBlankSamples = unsafeLinks;

      const clobberRiskGlobals = new Set(['config', 'settings', 'security', 'user', 'admin', 'auth', 'dompurify', 'currentscript', 'location', 'sanitizer']);
      const idCounts = new Map();
      const clobberCandidates = [];
      document.querySelectorAll('[id], [name]').forEach(el => {
        if (clobberCandidates.length >= 20) return;
        const val = el.getAttribute('id') || el.getAttribute('name') || '';
        if (!val) return;
        const lower = val.toLowerCase();
        if (clobberRiskGlobals.has(lower)) {
          clobberCandidates.push({ identifier: val, reason: `Collides with sensitive window global "${val}"` });
        } else {
          const prev = idCounts.get(val) || 0;
          idCounts.set(val, prev + 1);
          if (prev === 1) {
            clobberCandidates.push({ identifier: val, reason: 'Duplicate id/name attribute creates HTMLCollection lookup' });
          }
        }
      });
      runtimeState.domMetrics.clobberCandidates = clobberCandidates;

      // File upload inputs and DOM template binding sinks
      const fileInputs = Array.from(document.querySelectorAll('input[type="file"]')).slice(0, 15).map(inp => {
        const parentForm = inp.closest('form');
        const actionAttr = parentForm ? (parentForm.getAttribute('action') || window.location.href) : window.location.href;
        let isCrossOrigin = false;
        try {
          isCrossOrigin = new URL(actionAttr, window.location.href).origin !== window.location.origin;
        } catch {}
        return {
          name: inp.getAttribute('name') || inp.getAttribute('id') || 'file',
          accept: inp.getAttribute('accept') || '',
          multiple: inp.hasAttribute('multiple'),
          formAction: actionAttr,
          isCrossOrigin
        };
      });
      runtimeState.domMetrics.fileInputs = fileInputs;

      const templateSinks = [];
      if (document.querySelector('[v-html]')) templateSinks.push({ framework: 'Vue', sink: 'v-html', source: 'DOM element' });
      if (document.querySelector('[ng-bind-html]')) templateSinks.push({ framework: 'AngularJS', sink: 'ng-bind-html', source: 'DOM element' });
      runtimeState.domMetrics.templateSinks = templateSinks;

      // Capture bounded Main-Document rendered HTML snapshot (mitigates MV3 webRequest response-body absence)
      if (document.documentElement && typeof document.documentElement.outerHTML === 'string') {
        runtimeState.documentHtml = document.documentElement.outerHTML.slice(0, 150000);
      }
    } catch {}
  }

  // 3. Inspect Client Storage
  function analyzeStorage() {
    try {
      if (window.localStorage) {
        runtimeState.storage.localStorageCount = window.localStorage.length;
        runtimeState.storage.localStorageKeys = Object.keys(window.localStorage).slice(0, 50);
      }
    } catch {
      // Storage access blocked or restricted
    }

    try {
      if (window.sessionStorage) {
        runtimeState.storage.sessionStorageCount = window.sessionStorage.length;
      }
    } catch {
      // Storage access blocked
    }

    if (window.indexedDB && indexedDB.databases) {
      indexedDB.databases().then(dbs => {
        runtimeState.storage.indexedDbDatabases = dbs.map(db => db.name || 'unnamed');
        dispatchTelemetry();
      }).catch(() => {});
    }
  }

  // 4. Audit Browser Permissions & Capabilities
  async function auditPermissions() {
    const permissionsToCheck = ['geolocation', 'notifications', 'clipboard-read', 'camera', 'microphone'];
    for (const name of permissionsToCheck) {
      if (navigator.permissions && navigator.permissions.query) {
        try {
          const status = await navigator.permissions.query({ name });
          runtimeState.permissions[name] = status.state;
        } catch {
          // Permission not supported or restricted in this browser context
        }
      }
    }
  }

  // 5. Audit Real PerformanceNavigationTiming
  function analyzePerformance() {
    try {
      if (typeof window !== 'undefined' && window.performance && window.performance.getEntriesByType) {
        const navEntries = window.performance.getEntriesByType('navigation');
        if (navEntries && navEntries.length > 0) {
          const nav = navEntries[0];
          runtimeState.performance = {
            protocol: nav.nextHopProtocol || '',
            ttfb: Math.max(0, Math.round(nav.responseStart - nav.requestStart)),
            dns: Math.max(0, Math.round(nav.domainLookupEnd - nav.domainLookupStart)),
            tcp: Math.max(0, Math.round(nav.connectEnd - nav.connectStart)),
            tls: nav.secureConnectionStart > 0 ? Math.max(0, Math.round(nav.connectEnd - nav.secureConnectionStart)) : 0,
            download: Math.max(0, Math.round(nav.responseEnd - nav.responseStart)),
            domContentLoaded: Math.max(0, Math.round(nav.domContentLoadedEventEnd - nav.startTime)),
            domInteractive: Math.max(0, Math.round(nav.domInteractive - nav.startTime)),
            loadComplete: Math.max(0, Math.round(nav.loadEventEnd - nav.startTime)),
            transferSize: nav.transferSize || 0,
            encodedBodySize: nav.encodedBodySize || 0,
            decodedBodySize: nav.decodedBodySize || 0
          };
        }

        // Harvest all network resources loaded by the browser (Resource Timing API)
        const resourceEntries = window.performance.getEntriesByType('resource');
        const harvested = [];

        if (navEntries && navEntries.length > 0) {
          const nav = navEntries[0];
          harvested.push({
            requestId: `nav_main_${window.location.href}`,
            url: window.location.href,
            method: 'GET',
            type: 'main_frame',
            protocol: nav.nextHopProtocol || '',
            size: nav.transferSize || 0,
            duration: Math.max(0, Math.round(nav.responseEnd - nav.startTime)),
            status: 200,
            timeStamp: Math.round(performance.timeOrigin || Date.now())
          });
        }

        if (resourceEntries && resourceEntries.length > 0) {
          for (const res of resourceEntries.slice(0, 200)) {
            if (!res.name || res.name.startsWith('data:') || res.name.startsWith('blob:')) continue;
            harvested.push({
              requestId: `res_${res.name}_${Math.round(res.startTime)}`,
              url: res.name,
              method: 'GET',
              type: res.initiatorType || 'other',
              protocol: res.nextHopProtocol || '',
              size: res.transferSize || res.encodedBodySize || 0,
              duration: Math.max(0, Math.round(res.duration || 0)),
              status: 200,
              timeStamp: Math.round((performance.timeOrigin || Date.now()) + res.startTime)
            });
          }
        }
        runtimeState.harvestedResources = harvested;
      }
    } catch {}
  }

  // 6. Send aggregated telemetry to Background Service Worker
  let debounceTimeout = null;
  function dispatchTelemetry() {
    if (debounceTimeout) clearTimeout(debounceTimeout);
    debounceTimeout = setTimeout(() => {
      chrome.runtime.sendMessage({
        action: 'CONTENT_TELEMETRY',
        url: window.location.href,
        payload: runtimeState
      }).catch(() => {});
    }, 200);
  }

  // 7. Interactive Click Recorder & Live Re-Scan Triggers
  let isRecordingClick = false;
  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message.action === 'SET_CLICK_RECORDING') {
      isRecordingClick = !!message.enabled;
    } else if (message.action === 'RUN_DOM_RESCAN') {
      analyzeDom();
      analyzeStorage();
      analyzePerformance();
      try {
        window.dispatchEvent(new CustomEvent('__UNDERWEB_RESCAN_REQUEST__'));
      } catch {}
      dispatchTelemetry();
      if (sendResponse) sendResponse({ success: true });
    }
  });

  window.addEventListener('click', (e) => {
    if (!isRecordingClick) return;
    const target = e.target;
    if (!target) return;

    const clickData = {
      tagName: target.tagName,
      id: target.id || '',
      className: typeof target.className === 'string' ? target.className : '',
      text: (target.innerText || target.value || '').slice(0, 40),
      timestamp: Date.now()
    };

    chrome.runtime.sendMessage({
      action: 'INTERACTION_EVENT',
      event: {
        type: 'CLICK',
        target: clickData
      }
    }).catch(() => {});
  }, true);

  // Initialize
  injectPageAnalyzer();
  analyzeDom();
  analyzeStorage();
  analyzePerformance();
  auditPermissions().then(() => dispatchTelemetry());

  // Re-run DOM & performance inspection once DOM and window are completely ready
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      analyzeDom();
      analyzeStorage();
      analyzePerformance();
      dispatchTelemetry();
    });
  } else {
    analyzeDom();
    analyzeStorage();
    analyzePerformance();
    dispatchTelemetry();
  }

  window.addEventListener('load', () => {
    setTimeout(() => {
      analyzePerformance();
      dispatchTelemetry();
    }, 300);
  });
})();
