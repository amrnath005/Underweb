# Underweb Store Listing & Publishing Guide (`v1.4.0`)

Ready-to-paste copy and review disclosures for **Chrome Web Store**, **Microsoft Edge Add-ons**, and **Mozilla Firefox Add-ons (AMO)**.

---

## Listing Metadata
- **Name:** `Underweb — Website Intelligence & Architecture Explorer`
- **Short Name:** `Underweb`
- **Version:** `1.4.0`
- **Category:** Developer Tools / Productivity
- **License:** MIT (`LICENSE`)
- **Support / Source:** `https://github.com/amrnath005/Underweb`

## Short Description (≤ 132 chars)
> Explore the technology, network, APIs, runtime bugs, security headers, and architecture behind every website—100% local & passive.

## Single-Purpose Statement
Underweb passively analyzes the active webpage's client-side architecture, technology stack, network metadata, runtime errors, and defensive security posture locally inside the user's browser with zero external telemetry.

## Detailed Description
Underweb is a local-first, strictly passive Manifest V3 browser extension for developers, students, and security engineers:
- **Evidence-Backed Tech Stack (207 Signatures):** Separates directly `OBSERVED` technologies from `INFERRED` relationships—zero fabricated backend claims.
- **20-Panel Grouped Console + Sidebar Search:** Overview, Tech Stack, Network & APIs, Graph Topology (Mermaid/SVG), Security & Privacy, Bug Bounty Hub, OpenAPI Studio, GraphQL Harvester (`.graphql` SDL synthesizer), SRI Supply Chain, WebSocket Telemetry, Storage & Tokens, Origin Isolation, Auth Diff Studio, Fraud Shield, JS AST Auditor, OAuth & OIDC, SW & Cache, History & Diff, Compliance & API3, and Defense Surface.
- **Native MV3 DevTools Panel:** Captures raw non-XHR HTML/JSON/GraphQL/script bodies locally via `chrome.devtools.network.onRequestFinished`.
- **Live Runtime Bug & Error Diagnostics:** Surfaces uncaught JS exceptions (`file:line:col`), unhandled Promise rejections, dangling third-party `<script>` loads, redacted `console.error` leaks, and HTTP `4xx`/`5xx` failures.
- **Secret, Error & AST Auditing:** Masks detected credentials by default; checks Shannon entropy, debug flags, static JS taint flows, ReDoS regexes, `Math.random()` token usage, and source-map security comments.
- **Actionable Explanations & Stack-Aware Fixes:** Plain-English notes, conceptual risk explanations, copy-paste patches (11 targets: Nginx, Apache, Vercel, Netlify, Next.js, Middleware, Cloudflare, Supabase RLS, Express, Django, GitHub Actions CI), and verification steps.
- **CI/CD Ready Exports:** Redacted HAR 1.2, Markdown reports, and GitHub Code Scanning SARIF 2.1.0.

## Permission Justifications (Reviewer Notes)
| Permission | Justification |
| :--- | :--- |
| `webRequest` | Passively reads HTTP response headers, status codes, protocols, and remote IP metadata to audit security headers and map network dependencies. |
| `cookies` | Reads `HttpOnly`, `Secure`, and `SameSite` flags on the inspected domain strictly for defensive cookie hygiene scoring. |
| `storage` | Persists tab session snapshots across MV3 service worker restarts and stores local user preferences (theme, scope rules). |
| `scripting` | Runs read-only DOM/runtime global inspection probes on the active tab. |
| `tabs` & `activeTab` | Resolves active tab URL, title, and ID to bind captured telemetry to the popup/dashboard. |
| `<all_urls>` | Enables inspecting public websites the user chooses to visit; no browsing data is ever transmitted externally. |

## Privacy Disclosure
- **Remote Code / Analytics:** None. Zero outbound telemetry, zero remote servers, zero third-party tracking SDKs.
- **Data Handling:** All captured telemetry stays strictly inside local browser storage (`chrome.storage.session` and `IndexedDB`) until cleared by the user.
- **Content Security Policy:** `script-src 'self'; object-src 'self'`.

## Release Screenshot Checklist (`1280×800`)
1. Tab 01 Overview (grouped 5-section sidebar + sidebar filter visible)
2. Tab 04 Graph Topology (dependency graph + Mermaid/SVG export)
3. Tab 05 Security & Privacy (score, live CSP violations, runtime bugs, hardening pack selector)
4. Finding Detail Modal (Plain-English note, Attacker angle, Exact Fix + Copy Fix, Verify Fix)
5. Toolbar Popup (`TIER_1` Lead badge, Copy URLs, Export HAR 1.2, Rescan Tab)
