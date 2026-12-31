// src/ui/dashboard/panels/core-panels.js
// XSS-hardened modular renderers for core Dashboard list panels (APIs, First Contact, Privacy, Learn).

import { escapeHtml } from './format-utils.js';

export function renderApiList(container, badge, catalogedApis = []) {
  if (badge) badge.textContent = `${catalogedApis.length} Endpoints`;
  if (!container) return;
  container.innerHTML = '';

  if (catalogedApis.length === 0) {
    container.innerHTML = '<div class="empty-state">No REST or GraphQL API transactions observed yet.</div>';
    return;
  }

  catalogedApis.forEach(api => {
    const safeMethod = String(api.method || 'GET').toUpperCase();
    const methodClass = safeMethod.toLowerCase().replace(/[^a-z]/g, '') || 'get';
    const row = document.createElement('div');
    row.className = 'api-item';
    row.innerHTML = `
      <div>
        <span class="method-tag method-${methodClass}">${escapeHtml(safeMethod)}</span>
        <span style="margin-left: 8px;">${escapeHtml(api.path || '')}</span>
      </div>
      <div>
        <span class="badge badge-slate">${escapeHtml(api.apiType || 'REST')}</span>
        <span class="badge badge-cyan">${escapeHtml(api.callCount || 0)} calls</span>
      </div>
    `;
    container.appendChild(row);
  });
}

export function renderLearnGrid(container, knowledgeBase = {}, filterQuery = '') {
  if (!container) return;
  container.innerHTML = '';
  const q = String(filterQuery || '').toLowerCase();

  for (const [, entry] of Object.entries(knowledgeBase || {})) {
    if (q && !String(entry.name || '').toLowerCase().includes(q) && !String(entry.what || '').toLowerCase().includes(q)) {
      continue;
    }

    const card = document.createElement('div');
    card.className = 'learn-card';
    card.innerHTML = `
      <div class="learn-card-title">${escapeHtml(entry.name)}</div>
      <div class="learn-section">
        <span class="learn-section-label">WHAT</span>
        <span class="learn-section-text">${escapeHtml(entry.what)}</span>
      </div>
      <div class="learn-section">
        <span class="learn-section-label">WHY</span>
        <span class="learn-section-text">${escapeHtml(entry.why)}</span>
      </div>
      <div class="learn-section">
        <span class="learn-section-label">HOW</span>
        <span class="learn-section-text">${escapeHtml(entry.how)}</span>
      </div>
      <div class="learn-section">
        <span class="learn-section-label">EVIDENCE</span>
        <span class="learn-section-text">${escapeHtml(entry.evidence)}</span>
      </div>
      <div class="learn-section">
        <span class="learn-section-label">REAL-WORLD USE</span>
        <span class="learn-section-text">${escapeHtml(entry.realWorldUse)}</span>
      </div>
    `;
    container.appendChild(card);
  }
}
