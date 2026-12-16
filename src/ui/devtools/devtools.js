// src/ui/devtools/devtools.js
// Native Browser DevTools Network Listener & Panel Bootstrap.
// Uses chrome.devtools.network.onRequestFinished (with request.getContent) to capture raw HTTP
// response bodies for HTML navigations, subresources, and bundles that MV3 webRequest cannot read.

const TEXT_MIME_RE = /(?:json|html|javascript|ecmascript|xml|graphql|text|x-www-form-urlencoded)/i;
const MAX_DEVTOOLS_BODY = 131072;

export function normalizeHarHeaders(headersArr = []) {
  const out = {};
  if (!Array.isArray(headersArr)) return out;
  for (const h of headersArr) {
    if (h && h.name) {
      out[String(h.name).toLowerCase()] = String(h.value ?? '');
    }
  }
  return out;
}

if (typeof chrome !== 'undefined' && chrome.devtools) {
  try {
    if (chrome.devtools.panels && chrome.devtools.panels.create) {
      chrome.devtools.panels.create(
        'Underweb',
        '../../../assets/icons/icon32.png',
        'src/ui/devtools/devtools-panel.html'
      );
    }
  } catch {}

  try {
    const inspectedTabId = chrome.devtools.inspectedWindow ? chrome.devtools.inspectedWindow.tabId : null;
    if (chrome.devtools.network && chrome.devtools.network.onRequestFinished && inspectedTabId) {
      chrome.devtools.network.onRequestFinished.addListener((entry) => {
        try {
          const req = entry.request || {};
          const res = entry.response || {};
          const url = req.url || '';
          if (!url.startsWith('http')) return;

          const mime = (res.content && res.content.mimeType) || '';
          if (mime && !TEXT_MIME_RE.test(mime)) return;

          const reqHeaders = normalizeHarHeaders(req.headers);
          const resHeaders = normalizeHarHeaders(res.headers);
          const reqBody = req.postData && typeof req.postData.text === 'string'
            ? req.postData.text.slice(0, 16384)
            : '';

          entry.getContent((content, encoding) => {
            if (!content || encoding === 'base64') return;
            chrome.runtime.sendMessage({
              action: 'DEVTOOLS_BODY_TELEMETRY',
              tabId: inspectedTabId,
              payload: {
                url,
                method: req.method || 'GET',
                type: entry._resourceType || 'other',
                status: res.status || 200,
                requestHeaders: reqHeaders,
                responseHeaders: resHeaders,
                requestBody: reqBody,
                responseBody: String(content).slice(0, MAX_DEVTOOLS_BODY)
              }
            }).catch(() => {});
          });
        } catch {}
      });
    }
  } catch {}
}
