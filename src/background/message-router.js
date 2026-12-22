// src/background/message-router.js
// Inter-process messaging dispatcher between Background, Content Scripts, Popup, and Dashboard.

import { Logger } from '../utils/logger.js';
import { UrlUtils } from '../utils/url-utils.js';
import { DomainUtils } from '../utils/domain-utils.js';
import { FraudShieldAnalyzer } from '../security/fraud-shield-analyzer.js';
import { LeakDetector } from '../security/leak-detector.js';
import { BundleStreamScanner } from '../security/bundle-stream-scanner.js';

const logger = new Logger('MessageRouter');

export class MessageRouter {
  /**
   * @param {import('./session-manager.js').SessionManager} sessionManager
   * @param {object} [engineCoordinator]
   */
  constructor(sessionManager, engineCoordinator = null) {
    this.sessionManager = sessionManager;
    this.engineCoordinator = engineCoordinator;
    this.handlers = new Map();
    this.registerDefaultHandlers();
  }

  register(action, handler) {
    this.handlers.set(action, handler);
  }

  /**
   * Merge unseen performance-harvested subresources into a TabSession without duplicating webRequest entries.
   * @param {import('./session-manager.js').TabSession} session
   * @param {Array<object>} harvestedResources
   */
  static mergeHarvestedResources(session, harvestedResources = []) {
    if (!session || !Array.isArray(harvestedResources)) return;
    const knownUrls = new Set((session.requests || []).map(r => r && r.url).filter(Boolean));
    for (const res of harvestedResources) {
      if (res && res.url && !knownUrls.has(res.url)) {
        knownUrls.add(res.url);
        session.recordRequest(res);
      }
    }
  }

  registerDefaultHandlers() {
    // 1. Return snapshot of a specific tab session
    this.register('GET_TAB_SESSION', async (message, sender) => {
      const tabId = message.tabId || (sender && sender.tab ? sender.tab.id : null);
      if (!tabId) {
        return { success: false, error: 'No tabId provided' };
      }
      let session = await this.sessionManager.getAsync(tabId);
      if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.get) {
        try {
          const tabInfo = await chrome.tabs.get(tabId);
          if (tabInfo && tabInfo.url && !UrlUtils.isInternalOrSpecial(tabInfo.url)) {
            if (!session) {
              session = this.sessionManager.getOrCreate(tabId, tabInfo.url);
            } else if (!session.url || session.url !== tabInfo.url) {
              session.url = tabInfo.url;
              session.primaryDomain = UrlUtils.getHostname(tabInfo.url);
              session.primaryApex = DomainUtils.getApexDomain(session.primaryDomain);
              session.security.isHttps = UrlUtils.isSecure(tabInfo.url);
            }
            if (tabInfo.title && !session.title) session.title = tabInfo.title;
            if (tabInfo.favIconUrl && !session.favicon) session.favicon = tabInfo.favIconUrl;
          }
        } catch {}
      }
      if (!session) {
        return { success: false, error: `No active session for tab ${tabId}` };
      }
      return { success: true, data: session.getSnapshot() };
    });

    // 2. Receive telemetry payload from content script / page analyzer
    this.register('CONTENT_TELEMETRY', async (message, sender) => {
      const tabId = sender.tab ? sender.tab.id : message.tabId;
      if (!tabId) return { success: false };

      const session = await this.sessionManager.getOrCreateAsync(tabId, message.url || (sender.tab && sender.tab.url));
      if (message.url && (!session.url || !session.primaryDomain)) {
        session.url = message.url;
        session.primaryDomain = UrlUtils.getHostname(message.url);
        session.primaryApex = DomainUtils.getApexDomain(session.primaryDomain);
        session.security.isHttps = UrlUtils.isSecure(message.url);
      }

      if (message.payload) {
        // Merge unseen performance-harvested resources even if partial webRequest items exist
        if (Array.isArray(message.payload.harvestedResources)) {
          MessageRouter.mergeHarvestedResources(session, message.payload.harvestedResources);
        }

        // Merge runtime data
        if (message.payload.globals) session.runtime.globals = message.payload.globals;
        if (message.payload.frameworks) session.runtime.frameworks = message.payload.frameworks;
        if (message.payload.libraries) session.runtime.libraries = message.payload.libraries;
        if (message.payload.apis) session.runtime.apis = message.payload.apis;
        if (message.payload.websockets) {
          session.runtime.websockets = message.payload.websockets;
          session.stats.websocketCount = message.payload.websockets.length;
        }
        if (message.payload.browserApis) {
          session.runtime.browserApis = message.payload.browserApis;
        }
        if (message.payload.performance) {
          session.runtime.performance = message.payload.performance;
        }
        if (message.payload.storage) session.runtime.storage = message.payload.storage;
        if (message.payload.permissions) session.runtime.permissions = message.payload.permissions;
        if (message.payload.domMetrics) session.runtime.domMetrics = message.payload.domMetrics;
        if (message.payload.domSinks) session.runtime.domSinks = message.payload.domSinks;
        if (message.payload.messageListeners) session.runtime.messageListeners = message.payload.messageListeners;
        if (message.payload.postMessages) session.runtime.postMessages = message.payload.postMessages;
        if (message.payload.fraudTelemetry) session.runtime.fraudTelemetry = message.payload.fraudTelemetry;
        if (message.payload.hydrationStates) session.runtime.hydrationStates = message.payload.hydrationStates;
        if (message.payload.inlineScripts) session.runtime.inlineScripts = message.payload.inlineScripts;
        if (Array.isArray(message.payload.scripts)) session.runtime.scripts = message.payload.scripts;
        if (message.payload.fingerprintingEvents) session.runtime.fingerprintingEvents = message.payload.fingerprintingEvents;
        if (message.payload.prototypePollutedKeys) session.runtime.prototypePollutedKeys = message.payload.prototypePollutedKeys;
        if (message.payload.cspViolations) session.runtime.cspViolations = message.payload.cspViolations;
        if (Array.isArray(message.payload.jsErrors)) session.runtime.jsErrors = message.payload.jsErrors.slice(-30);
        if (Array.isArray(message.payload.unhandledRejections)) session.runtime.unhandledRejections = message.payload.unhandledRejections.slice(-30);
        if (Array.isArray(message.payload.resourceErrors)) session.runtime.resourceErrors = message.payload.resourceErrors.slice(-30);
        if (Array.isArray(message.payload.consoleErrors)) session.runtime.consoleErrors = message.payload.consoleErrors.slice(-30);
        if (typeof message.payload.documentHtml === 'string') session.runtime.documentHtml = message.payload.documentHtml.slice(0, 150000);
        if (message.payload.security) {
          Object.assign(session.security, message.payload.security);
        }
        this.sessionManager.schedulePersist(tabId);
        this.evaluateTabBadgeAlert(tabId, session);
        this.prefetchFirstPartyScripts(tabId, session);
      }
      return { success: true };
    });

    // 3. Receive interaction recording events ("What Happens When I Click")
    this.register('INTERACTION_EVENT', async (message, sender) => {
      const tabId = sender.tab ? sender.tab.id : message.tabId;
      if (!tabId) return { success: false };

      const session = this.sessionManager.get(tabId);
      if (session && session.isRecordingInteractions) {
        session.interactionLogs.push({
          timestamp: Date.now(),
          ...message.event
        });
      }
      return { success: true };
    });

    // 4. Toggle interaction recording state
    this.register('TOGGLE_CLICK_RECORDER', async (message) => {
      const { tabId, enabled } = message;
      const session = this.sessionManager.get(tabId);
      if (session) {
        session.isRecordingInteractions = enabled;
        if (enabled && message.clearPrevious) {
          session.interactionLogs = [];
        }
        // Notify content script in that tab
        try {
          chrome.tabs.sendMessage(tabId, {
            action: 'SET_CLICK_RECORDING',
            enabled: session.isRecordingInteractions
          });
        } catch (err) {
          logger.warn(`Failed to notify content script in tab ${tabId}`, err);
        }
        return { success: true, isRecording: session.isRecordingInteractions };
      }
      return { success: false, error: 'Session not found' };
    });

    // 5. Force live DOM + MAIN-world analyzer re-injection & collection on an active tab
    this.register('RESCAN_ACTIVE_TAB', async (message) => {
      const { tabId } = message;
      if (!tabId) return { success: false, error: 'No tabId provided' };
      try {
        if (typeof chrome !== 'undefined' && chrome.scripting && chrome.scripting.executeScript) {
          try {
            await chrome.scripting.executeScript({ target: { tabId }, files: ['src/content/page-analyzer.js'], world: 'MAIN', injectImmediately: true });
          } catch {}
          try {
            await chrome.tabs.sendMessage(tabId, { action: 'RUN_DOM_RESCAN' });
          } catch {
            // Content script was not injected yet (e.g., tab opened before install)
            try {
              await chrome.scripting.executeScript({ target: { tabId }, files: ['src/content/content.js'] });
            } catch {}
          }
        }
      } catch {}
      const session = await this.sessionManager.getAsync(tabId);
      return session ? { success: true, data: session.getSnapshot() } : { success: false };
    });

    // 6. Receive full HTTP response bodies captured natively via Chrome/Firefox DevTools network API
    this.register('DEVTOOLS_BODY_TELEMETRY', async (message) => {
      const { tabId, payload } = message;
      if (!tabId || !payload || !payload.url || UrlUtils.isInternalOrSpecial(payload.url)) {
        return { success: false };
      }
      const session = await this.sessionManager.getOrCreateAsync(tabId, payload.url);
      session.recordRequest({
        requestId: payload.requestId || `dt_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        url: payload.url,
        method: payload.method || 'GET',
        type: payload.type || 'other',
        status: payload.status || 200,
        requestHeaders: payload.requestHeaders || {},
        responseHeaders: payload.responseHeaders || {},
        postData: payload.postData || payload.requestBody || '',
        responseBody: payload.responseBody || ''
      });
      this.evaluateTabBadgeAlert(tabId, session);
      this.sessionManager.schedulePersist(tabId);
      return { success: true };
    });
  }

  /**
   * Listen and dispatch chrome.runtime.onMessage.
   */
  listen() {
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      if (!message || !message.action) {
        return false;
      }

      const handler = this.handlers.get(message.action);
      if (handler) {
        Promise.resolve(handler(message, sender))
          .then((res) => sendResponse(res))
          .catch((err) => {
            logger.error(`Error handling ${message.action}:`, err);
            sendResponse({ success: false, error: err.message });
          });
        return true; // Keep channel open for async response
      }

      logger.warn(`Unregistered message action: ${message.action}`);
      return false;
    });
  }

  /**
   * Automatically update toolbar extension badge when CRITICAL/HIGH fraud or leak threats appear.
   */
  evaluateTabBadgeAlert(tabId, session) {
    if (typeof chrome === 'undefined' || !chrome.action || !chrome.action.setBadgeText || !session) return;
    try {
      const snapshot = session.getSnapshot ? session.getSnapshot() : session;
      const fraud = FraudShieldAnalyzer.analyze(snapshot);
      if (fraud.riskLevel === 'CRITICAL' || fraud.riskLevel === 'HIGH') {
        chrome.action.setBadgeText({ text: '!', tabId }).catch(() => {});
        chrome.action.setBadgeBackgroundColor({ color: '#ef4444', tabId }).catch(() => {});
        return;
      }
      const leaks = LeakDetector.detect(snapshot);
      if (leaks.length > 0) {
        chrome.action.setBadgeText({ text: String(leaks.length), tabId }).catch(() => {});
        chrome.action.setBadgeBackgroundColor({ color: '#f59e0b', tabId }).catch(() => {});
        return;
      }
      chrome.action.setBadgeText({ text: '', tabId }).catch(() => {});
    } catch {}
  }

  static resolveLazyChunkUrls(lazyChunks = [], baseUrl, pageOrigin) {
    const resolved = [];
    const seen = new Set();
    if (!Array.isArray(lazyChunks) || !baseUrl || !pageOrigin) return resolved;
    for (const chunkRef of lazyChunks) {
      if (typeof chunkRef !== 'string' || !chunkRef.trim()) continue;
      try {
        const u = new URL(chunkRef.trim(), baseUrl);
        if (u.origin === pageOrigin && /\.(?:js|mjs)(?:\?|$)/i.test(u.href) && !seen.has(u.href)) {
          seen.add(u.href);
          resolved.push(u.href);
        }
      } catch {}
    }
    return resolved.slice(0, 12);
  }

  /**
   * Safely fetch up to 20 first-party <script src> and lazy import() bundles and resolve sourceMappingURLs.
   */
  async prefetchFirstPartyScripts(tabId, session) {
    if (typeof fetch !== 'function' || !session || !session.url || session._prefetchInFlight) return;
    session._prefetchInFlight = true;
    try {
      const pageOrigin = new URL(session.url).origin;
      const scripts = (session.runtime && session.runtime.domMetrics && Array.isArray(session.runtime.domMetrics.scripts))
        ? session.runtime.domMetrics.scripts
        : [];
      if (scripts.length === 0) return;

      if (!session.runtime.fetchedScripts) session.runtime.fetchedScripts = [];
      if (!session.runtime.bundleArtifacts) session.runtime.bundleArtifacts = [];
      if (!session.runtime.sourceMapSources) session.runtime.sourceMapSources = [];
      if (!session.runtime.sourceMapContents) session.runtime.sourceMapContents = [];
      if (!session.runtime.sourceMapUrls) session.runtime.sourceMapUrls = [];

      const alreadyScanned = new Set(session.runtime.bundleArtifacts.map(a => a && a.source).filter(Boolean));
      session.runtime.fetchedScripts.forEach(s => { if (s && s.source) alreadyScanned.add(s.source); });

      const queue = scripts
        .filter(u => typeof u === 'string' && u.startsWith(pageOrigin) && !alreadyScanned.has(u))
        .slice(0, Math.max(0, 20 - session.runtime.bundleArtifacts.length));

      if (queue.length === 0) return;

      let lazyQueuedCount = 0;
      const MAX_LAZY_CHUNKS = 6;

      for (let qi = 0; qi < queue.length && session.runtime.bundleArtifacts.length < 20; qi++) {
        const scriptUrl = queue[qi];
        if (alreadyScanned.has(scriptUrl)) continue;
        alreadyScanned.add(scriptUrl);
        try {
          const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
          const timer = controller ? setTimeout(() => controller.abort(), 3500) : null;
          const res = await fetch(scriptUrl, {
            method: 'GET',
            credentials: 'omit',
            signal: controller ? controller.signal : undefined
          });
          if (timer) clearTimeout(timer);
          if (!res.ok) continue;
          const fullText = await res.text();
          if (!fullText || fullText.length === 0) continue;

          // Scan full text up to 2MB in transient memory so giant chunks never hide deep routes/banners
          const artifact = BundleStreamScanner.scanChunk(scriptUrl, fullText.slice(0, 2000000));
          session.runtime.bundleArtifacts.push(artifact);

          // Enqueue explicit same-origin lazy import() chunks declared inside this bundle
          if (Array.isArray(artifact.lazyChunks) && lazyQueuedCount < MAX_LAZY_CHUNKS) {
            const lazyUrls = MessageRouter.resolveLazyChunkUrls(artifact.lazyChunks, scriptUrl, pageOrigin);
            for (const lu of lazyUrls) {
              if (!alreadyScanned.has(lu) && !queue.includes(lu) && lazyQueuedCount < MAX_LAZY_CHUNKS && queue.length < 20) {
                queue.push(lu);
                lazyQueuedCount++;
              }
            }
          }

          if (session.runtime.fetchedScripts.length < 10) {
            session.runtime.fetchedScripts.push({
              source: scriptUrl,
              code: fullText.slice(0, 150000)
            });
          }

          // Auto-resolve explicit //# sourceMappingURL= on same first-party origin
          if (artifact.sourceMappingUrl) {
            try {
              const mapUrl = new URL(artifact.sourceMappingUrl, scriptUrl).href;
              if (mapUrl.startsWith(pageOrigin) && !session.runtime.sourceMapUrls.includes(mapUrl)) {
                const mapCtrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
                const mapTimer = mapCtrl ? setTimeout(() => mapCtrl.abort(), 3000) : null;
                const mapRes = await fetch(mapUrl, {
                  method: 'GET',
                  credentials: 'omit',
                  signal: mapCtrl ? mapCtrl.signal : undefined
                });
                if (mapTimer) clearTimeout(mapTimer);
                if (mapRes.ok) {
                  const mapText = await mapRes.text();
                  if (mapText && mapText.length <= 1500000) {
                    const parsedMap = JSON.parse(mapText);
                    if (parsedMap && Array.isArray(parsedMap.sources)) {
                      session.runtime.sourceMapUrls.push(mapUrl);
                      const existingSet = new Set(session.runtime.sourceMapSources);
                      const seenSrcContents = new Set((session.runtime.sourceMapContents || []).map(c => c && c.source));
                      parsedMap.sources.forEach((src, sIdx) => {
                        if (typeof src === 'string' && !existingSet.has(src)) {
                          existingSet.add(src);
                          session.runtime.sourceMapSources.push(src);
                        }
                        if (
                          Array.isArray(parsedMap.sourcesContent) &&
                          typeof parsedMap.sourcesContent[sIdx] === 'string' &&
                          typeof src === 'string' &&
                          !src.includes('node_modules') &&
                          session.runtime.sourceMapContents.length < 10 &&
                          !seenSrcContents.has(src)
                        ) {
                          seenSrcContents.add(src);
                          session.runtime.sourceMapContents.push({
                            source: src,
                            code: parsedMap.sourcesContent[sIdx].slice(0, 120000),
                            mapUrl
                          });
                        }
                      });
                    }
                  }
                }
              }
            } catch {}
          }
        } catch {}
      }
      this.evaluateTabBadgeAlert(tabId, session);
      this.sessionManager.schedulePersist(tabId);
    } catch {} finally {
      session._prefetchInFlight = false;
    }
  }
}
