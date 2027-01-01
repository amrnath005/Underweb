# Underweb Complete Module & Surface Index

Verified inventory of everything currently built in **Underweb (`v1.4.0`)**.

---

## Summary Counts
- **Runtime & UI Source Files (`src/`):** `145` files across `13` directories (`159` JS files validated in Edge/Firefox packages including `data/` packs; `src/utils/mock-data.js` excluded from prod builds)
- **Technology Signatures (`data/technologies/`):** `19` pack files, **`270` unique signatures** (`0` errors, `0` warnings)
- **Passive Security & Bug-Hunting Categories (`SecurityAnalyzer`):** **`50` categories**
- **UI Surfaces:** Toolbar Popup + **20-Panel Dashboard** + **MV3 DevTools Network Panel** + **Headless CLI (`bin/underweb-cli.js`)**
- **Threat-Chain Synthesis (`SeniorChainReasoner`):** **`8` multi-layer chains**
- **Hardening Pack Targets (`HardeningPackGenerator`):** **`14` templates**
- **Automated Tests (`tests/`):** `32` `.test.js` files + `test-runner.js` + `browser-smoke.mjs` (**`1337 Passed, 0 Failed`**)

---

## 1. All 20 Dashboard Panels (`src/ui/dashboard/dashboard.html`)

| # | Tab ID | Title | Primary Purpose |
| :-: | :--- | :--- | :--- |
| 01 | `tab-overview` | Overview | Executive posture snapshot, vitals, stack summary, quick actions |
| 02 | `tab-stack` | Tech Stack | 207-signature observed vs. inferred stack breakdown with evidence records |
| 03 | `tab-network` | Network & APIs | Waterfall traffic, IPs, HTTP/2 & HTTP/3, REST/API cataloging |
| 04 | `tab-architecture` | Graph Topology | Force-directed dependency graph, Dijkstra pathing, Mermaid/SVG export |
| 05 | `tab-security` | Security & Privacy | 5-pillar score, headers, cookies, mixed content, live CSP violations, **live runtime bugs (`4xx`/`5xx`/JS crashes)**, hardening packs |
| 06 | `tab-bounty` | Bug Bounty Hub | Signal-first triage (`TIER_1`–`TIER_3`), scope rules, leaks, Markdown/SARIF/HAR 1.2 export |
| 07 | `tab-openapi` | OpenAPI Studio | Passively reconstructed OpenAPI spec & YAML export |
| 08 | `tab-graphql` | GraphQL Harvester | Operations, batching/depth audit, `.graphql` SDL synthesizer & download |
| 09 | `tab-sri` | SRI Supply Chain | Subresource Integrity hashing audit across third-party scripts/styles |
| 10 | `tab-websocket` | WebSocket Telemetry | `ws://` vs `wss://` transport & origin hygiene inspection |
| 11 | `tab-storage` | Storage & Tokens | `localStorage`, `sessionStorage`, IndexedDB, client JWT inspection |
| 12 | `tab-isolation` | Origin Isolation | COOP/COEP/CORP & CORS defense matrix |
| 13 | `tab-idor` | Auth Diff Studio | Passive cross-tab / same-apex snapshot role correlation (`/{id}`, `/{uuid}` normalization) |
| 14 | `tab-fraud` | Fraud Shield | Phishing, typosquatting, skimmer beacon & wallet call risk checks |
| 15 | `tab-jsast` | JS AST Auditor | Deobfuscation, cross-chunk taint flows, lazy chunks, hidden routes, static bug smells |
| 16 | `tab-oauth` | OAuth & OIDC | PKCE, `state` parameter, implicit token leak audit |
| 17 | `tab-swcache` | SW & Cache | Service Worker scope & shared-cache deception risk checks |
| 18 | `tab-history` | History & Diff | IndexedDB saved sessions, score/header/bug/leak/GraphQL/SRI/script-drift diffs & CI gate verdict |
| 19 | `tab-compliance` | Compliance & API3 | Compliance control mapping, OWASP API3 excessive data & verbose stack traces |
| 20 | `tab-defense` | Defense Surface | Sink-defense matrix, Cloud BaaS exposure, CLI handoff & loopback Dev QA benchmark |

Additional Extension Surfaces:
- **Toolbar Popup** (`src/ui/popup/`): Security grade badge, `TIER_1` Signal Lead badge, **`Copy URLs`** (scope-filtered), **`Export HAR 1.2`** (redacted), **`Rescan Tab`**.
- **MV3 DevTools Panel** (`src/ui/devtools/`): `chrome.devtools.network.onRequestFinished` + `getContent` forwarding non-XHR text/JSON/HTML bodies via `DEVTOOLS_BODY_TELEMETRY`.

---

## 2. All 50 Passive Security & Bug-Hunting Categories (`src/security/security-analyzer.js`)

| Cat | Domain |
| :-: | :--- |
| 1 | Transport Security (Max 25 pts) |
| 2 | Security Headers (Max 30 pts) |
| 3 | Mixed Content (Max 15 pts) |
| 4 | Cookie Security (Max 15 pts) |
| 5 | Origin Isolation & Policy Integrity (Max 15 pts) |
| 6 | Code Exposure & Source Maps (Informational) |
| 7 | In-Flight Database Leaks, Secrets & Error Traces (`LeakDetector` v2 + entropy + `line:col`) |
| 8 | Route & Attack Surface Harvesting |
| 9 | Client JWT Token & Cryptographic Auditing |
| 10 | Source Map Project Tree Reconstruction |
| 11 | Outdated Client-Side Dependencies (including Chart.js, Quill, Swiper CVEs) |
| 12 | Media & Document Exposures, Presigned Cloud Storage |
| 13 | Parameter & Attack Surface Harvesting (IDOR/SSRF/Auth/DOM) |
| 14 | Comprehensive CSP Multi-Policy & Bypass Analysis |
| 15 | DOM XSS & JavaScript Data Flow Analysis |
| 16 | Endpoint Intelligence & Canonicalization |
| 17 | Session Lifecycle & URL Token Analysis |
| 18 | PostMessage & Cross-Window Security Audit |
| 19 | Subresource Integrity (SRI) & Supply Chain Audit |
| 20 | WebSocket & Live Stream Security Inspector |
| 21 | Client-Side Storage & Token Integrity Auditor |
| 22 | Origin Isolation & CORS Defense Matrix |
| 23 | Authorization & IDOR Differential Analysis Studio |
| 24 | Pre-Attack Fraud & Phishing Shield |
| 25 | JS AST Deobfuscation & Hidden Surface Audit (plus surfaced taint & static bug rules) |
| 26 | OAuth 2.0 / OIDC State-Machine Inspector |
| 27 | Service Worker & Cache Discrepancy Auditor |
| 28 | SSR Hydration & Client-State Leak Inspector |
| 29 | Cloud Bucket, Subdomain & Webhook Harvester |
| 30 | Covert Browser Fingerprinting Auditor |
| 31 | Defensive Media-Delivery & Paywall Hygiene (Redacted) |
| 32 | Client-Side Prototype Pollution Auditor (CWE-1321) |
| 33 | OWASP API3 Excessive Data & Stack Trace Profiler |
| 34 | Masked Page Metadata & HTML Comment Hygiene |
| 35 | CSRF & State-Changing Request Hygiene (CWE-352) |
| 36 | Open Redirect, Tabnabbing & DOM Clobbering |
| 37 | Client-Side AI / LLM Prompt & Output Surface |
| 38 | SSRF & Internal URL Parameter Surface (CWE-918) |
| 39 | Client Template Injection & Upload Hygiene |
| 40 | Cloud BaaS & Public Env Secret Auditor (Supabase/Firebase/etc.) |
| 41 | Nuclei-Style Declarative Passive Templates & SecLists Intel |
| 42 | Live Runtime Bugs, Crashes, Broken Assets & HTTP Errors (`RuntimeBugAnalyzer`) |
| 43 | Modern Response, Banner & Download Hygiene Audit (`ResponseHygieneAuditor`) |
| 44 | Auth, Cache-Control, Redirect & Cookie Prefix Hygiene (`AuthCacheAuditor`) |
| 45 | Discovery & Policy File Auditor (`WellKnownAuditor` — `security.txt`, `robots.txt`, PWA manifest) |
| 46 | Third-Party Vendor Blast-Radius Risk Scorer (`ThirdPartyRiskScorer`) |
| 47 | Sensitive Browser API & `Permissions-Policy` Auditor (`BrowserPermissionAuditor`) |
| 48 | HTML Link, Base-Tag, Form-Action & Preload Integrity (`LinkIntegrityAuditor`) |
| 49 | REST/JSON API Response, Method & JSONP Hygiene (`ApiResponseHygieneAuditor`) |
| 50 | Public Content, Debug Flags & JSON-LD Exposure (`ContentExposureAuditor`) |

---

## 3. Complete `src/` Directory Inventory (`145` files)

### `src/algorithms/` (6)
`bfs.js`, `centrality.js`, `connected-components.js`, `dependency-depth.js`, `dfs.js`, `shortest-path.js`

### `src/architecture/` (4)
`graph.js`, `graph-builder.js`, `graph-exporter.js`, `inference-engine.js`

### `src/background/` (4)
`message-router.js`, `origin-recon-aggregator.js`, `service-worker.js`, `session-manager.js`

### `src/content/` (2)
`content.js`, `page-analyzer.js`

### `src/detection/` (3)
`fingerprint-engine.js`, `sourcemap-detector.js`, `wasm-detector.js`

### `src/evidence/` (1)
`evidence-engine.js`

### `src/infrastructure/` (7)
`asn-analyzer.js`, `cdn-detector.js`, `dns-spoof-auditor.js`, `hosting-detector.js`, `http-analyzer.js`, `infrastructure-graph.js`, `ip-analyzer.js`

### `src/network/` (9)
`api-detector.js`, `domain-analyzer.js`, `endpoint-intelligence.js`, `network-graph.js`, `request-analyzer.js`, `request-timeline.js`, `resource-classifier.js`, `response-analyzer.js`, `websocket-analyzer.js`

### `src/privacy/` (6)
`browser-api-analyzer.js`, `cookie-analyzer.js`, `fingerprinting-auditor.js`, `privacy-analyzer.js`, `storage-analyzer.js`, `tracker-detector.js`

### `src/security/` (77)
- **Core Orchestration & Model:** `security-analyzer.js`, `finding-model.js`, `finding-deduplicator.js`, `context-snippet.js`, `boundary-enforcer.js`, `evidence-correlator.js`, `senior-chain-reasoner.js`, `blast-radius-calculator.js`, `audit-flow-tracker.js`, `compliance-matrix.js`
- **Explanations, Fixes & Reporting:** `plain-english-translator.js`, `remediation-blueprint.js`, `hardening-pack-generator.js`, `bounty-report-builder.js`, `bounty-report-generator.js`, `bounty-triage-filter.js`, `sarif-generator.js`, `har-exporter.js`, `har-importer.js`, `rule-pack-io.js`, `scope-manager.js`, `recon-intelligence-pack.js`
- **Leak, Bug & Schema Detection:** `leak-detector.js`, `runtime-bug-analyzer.js`, `content-exposure-auditor.js`, `sensitive-schema-profiler.js`, `hydration-state-inspector.js`, `page-metadata-auditor.js`, `baas-env-auditor.js`, `cloud-asset-harvester.js`, `media-exposure-analyzer.js`, `media-hygiene-auditor.js`, `source-tree-reconstructor.js`
- **JS AST, Taint & Supply Chain:** `js-ast-auditor.js`, `js-ast-engine.js`, `js-lexer-deobfuscator.js`, `cross-chunk-linker.js`, `bundle-stream-scanner.js`, `dom-xss-analyzer.js`, `prototype-pollution-auditor.js`, `dependency-auditor.js`, `third-party-risk-scorer.js`, `sri-auditor.js`, `template-engine.js`, `template-upload-auditor.js`
- **Headers, Auth, API & Cross-Origin:** `header-analyzer.js`, `response-hygiene-auditor.js`, `auth-cache-auditor.js`, `api-response-hygiene-auditor.js`, `well-known-auditor.js`, `browser-permission-auditor.js`, `link-integrity-auditor.js`, `csp-analyzer.js`, `cors-analyzer.js`, `mixed-content.js`, `isolation-matrix-auditor.js`, `csrf-hygiene-auditor.js`, `jwt-auditor.js`, `oauth-inspector.js`, `session-access-analyzer.js`, `storage-token-auditor.js`, `postmessage-analyzer.js`, `dom-navigation-auditor.js`, `ssrf-sink-auditor.js`, `idor-diff-studio.js`, `graphql-harvester.js`, `openapi-generator.js`, `websocket-inspector.js`, `serviceworker-auditor.js`, `route-harvester.js`, `parameter-harvester.js`
- **Safety, Threat & Diff Utilities:** `fraud-shield-analyzer.js`, `ai-surface-auditor.js`, `click-causal-tracer.js`, `session-diff-engine.js`, `active-verifier.js`, `local-lab-mode.js`

### `src/storage/` (1)
`indexeddb.js`

### `src/ui/` (19)
- `components/dna-chart.js`
- `dashboard/` (`dashboard.html`, `dashboard.css`, `dashboard.js`)
- `dashboard/panels/` (`core-panels.js`, `export-utils.js`, `format-utils.js`, `trend-chart.js`)
- `devtools/` (`devtools.html`, `devtools.js`, `devtools-panel.html`, `devtools-panel.css`, `devtools-panel.js`)
- `graph/graph-renderer.js`
- `popup/` (`popup.html`, `popup.css`, `popup.js`)
- `styles/theme.css`
- `timeline/timeline-renderer.js`

### `src/utils/` (6)
`domain-utils.js`, `logger.js`, `mock-data.js` *(excluded from prod builds)*, `parsers.js`, `time-utils.js`, `url-utils.js`

---

## 4. `bin/`, `data/`, `scripts/`, and `tests/`

- **`bin/`:** `underweb-cli.js` (single-file `--input` and batch `--input-dir` headless CI auditor).
- **`data/`:** `demo-snapshots.js`, `providers.js`, `security-templates.js`, `technologies.js`, plus `data/technologies/` (`19` modular files totaling `270` unique signatures).
- **`scripts/`:** `build-edge-package.js`, `build-firefox-package.js`, `validate-signature.js`, `generate-icons.js`, `generate-scorpion-icons.js`, `resize-icons.ps1`.
- **`tests/`:** `test-runner.js`, `browser-smoke.mjs`, plus `32` `.test.js` suites:
  `advanced-surface.test.js`, `autonomous-security.test.js`, `blast-deobf-dns.test.js`, `bounty-5x5.test.js`, `bounty-pipeline.test.js`, `bundle-pipeline-wiring.test.js`, `defense-suite.test.js`, `defensive-pro-suite53.test.js`, `devqa-lazychunks.test.js`, `e2e-suite51.test.js`, `enterprise-beast.test.js`, `extended-reconnaissance.test.js`, `flow-cloud-causal.test.js`, `fraud-shield.test.js`, `hydration-inspector.test.js`, `idor-diff-studio.test.js`, `postmessage-analyzer.test.js`, `protocol-and-ast.test.js`, `recon-5x5.test.js`, `remediation-blueprint.test.js`, `runtime-telemetry.test.js`, `security-pipeline.test.js`, `semgrep-nuclei-lab.test.js`, `suite54-cli-escaping.test.js`, `suite55-hygiene-batch-trend.test.js`, `suite56-authcache-hardening-scope.test.js`, `suite57-signal-cats45-47-exports.test.js`, `suite58-link-rulepack-golden.test.js`, `suite59-cats49-50-csv-sigs.test.js`, `v2-bugs-leaks-fixes.test.js`, `v2-hardening-privacy-diff.test.js`, `veteran-intel.test.js`.

---

## 5. Hardening Pack Targets (`HardeningPackGenerator`)
1. `nginx` (`underweb-security-headers.conf`)
2. `vercel` (`vercel.json`)
3. `netlify` (`_headers`)
4. `nextjs` (`next.config.js`)
5. `nextjs-middleware` (`middleware.ts`)
6. `cloudflare` (`cloudflare-security-headers.txt`)
7. `supabase-rls` (`supabase-rls-lockdown.sql`)
8. `express` (`security-headers.middleware.js`)
9. `django` (`security_settings.py`)
10. `fastapi` (`security_headers_middleware.py`)
11. `apache` (`underweb-security.htaccess`)
12. `caddy` (`Caddyfile.security`)
13. `cf-worker` (`security-headers-worker.js`)
14. `github-actions-ci` (`underweb-security-gate.yml`)
