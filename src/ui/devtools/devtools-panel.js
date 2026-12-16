// src/ui/devtools/devtools-panel.js
// DevTools Panel UI controller displaying captured HTTP response bodies and launching full Dashboard.

import { normalizeHarHeaders } from './devtools.js';

document.addEventListener('DOMContentLoaded', () => {
  const listEl = document.getElementById('dtCaptureList');
  const countBadge = document.getElementById('dtCaptureCountBadge');
  const openBtn = document.getElementById('btnOpenMainDashboard');
  let captured = 0;

  const tabId = (typeof chrome !== 'undefined' && chrome.devtools && chrome.devtools.inspectedWindow)
    ? chrome.devtools.inspectedWindow.tabId
    : null;

  if (openBtn) {
    openBtn.addEventListener('click', () => {
      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getURL) {
        const url = chrome.runtime.getURL(`src/ui/dashboard/dashboard.html${tabId ? `?tabId=${tabId}` : ''}`);
        chrome.tabs.create({ url });
      }
    });
  }

  if (typeof chrome !== 'undefined' && chrome.devtools && chrome.devtools.network && chrome.devtools.network.onRequestFinished && listEl) {
    chrome.devtools.network.onRequestFinished.addListener((entry) => {
      const req = entry.request || {};
      const res = entry.response || {};
      if (!req.url || !req.url.startsWith('http')) return;
      const mime = (res.content && res.content.mimeType) || '';
      if (mime && !/(?:json|html|javascript|xml|graphql|text)/i.test(mime)) return;

      entry.getContent((content, encoding) => {
        if (!content || encoding === 'base64') return;
        captured++;
        if (countBadge) countBadge.textContent = `${captured} Captured`;
        const row = document.createElement('div');
        row.style.cssText = 'padding:6px 10px; border:1px solid var(--border); border-radius:4px; background:var(--bg-muted); word-break:break-all;';
        const statusSpan = document.createElement('strong');
        statusSpan.textContent = `[${res.status || 200}] ${req.method || 'GET'} `;
        const urlSpan = document.createElement('span');
        urlSpan.textContent = req.url;
        const sizeSpan = document.createElement('span');
        sizeSpan.style.cssText = 'color:var(--text-secondary); margin-left:8px;';
        sizeSpan.textContent = `(${content.length} chars • headers: ${Object.keys(normalizeHarHeaders(res.headers)).length})`;
        row.appendChild(statusSpan);
        row.appendChild(urlSpan);
        row.appendChild(sizeSpan);
        listEl.prepend(row);
        while (listEl.children.length > 60) {
          listEl.removeChild(listEl.lastChild);
        }
      });
    });
  }
});
