# Changelog

All notable changes to the **Underweb** project will be documented in this file.

---

## [Unreleased]

### Fixed
- **Finding Deduplication (`FindingDeduplicator`)**: Collapses repeated identical findings (such as `53×` outbound `postMessage` wildcard warnings) into a single grouped entry with `occurrences`, `(×N)` title suffix, unique line numbers, and up to 3 sample evidences.
- **Score & Grade Consistency (`SecurityAnalyzer`)**: Suppresses misleading `[HIGH] Missing CSP` findings when main document headers were never captured (`PARTIALLY_ASSESSED` now reports grade `N/A`), and caps observed-header pages omitting CSP below Grade A (`<= 84`).
- **Outbound vs. Inbound `postMessage` Guidance**: Separated plain-English explanations and fix snippets for outbound `targetOrigin: "*"` dispatches vs. inbound `addEventListener("message")` origin validation.
- **CLI `--scope` Regression (`bin/underweb-cli.js`)**:
  - Passed `{ scopeRules: scope }` instead of `{ rawScopeRules: scope }` to `SecurityAnalyzer.analyze()` so `--scope` properly evaluates in-scope vs. out-of-scope URLs in headless CI audits.

### Added
- **50-Category Milestone — API & Content Exposure Auditors (`ApiResponseHygieneAuditor` Cat 49 & `ContentExposureAuditor` Cat 50)**:
  - Cat 49 detects unbounded 200+ item JSON collections, verbose `stack`/`sql`/`debug` error keys, risky `TRACE`/`TRACK`/`DEBUG` HTTP methods, and JSONP callback reflection.
  - Cat 50 detects bulk plaintext email exposure (masked in evidence), `debug`/`mock`/`bypass`/`impersonate` query flags, internal HTML comment hints (redacted), and JSON-LD contact fields.
- **270-Signature Milestone (`240 → 270` unique)**: Added 30 non-duplicate signatures across Analytics/Support/Observability (`intercom`, `crisp`, `zendesk`, `drift`, `hubspot`, `tawk`, `launchdarkly`, `statsig`, `bugsnag`, `rollbar`), E-Commerce (`razorpay`, `adyen`, `square`, `braintree`, `mollie`), CMS (`prismic`, `framer`, `directus`, `hygraph`), API/AI (`algolia`, `typesense`, `meilisearch`, `openai`), and Libraries/AI (`anthropic`, `elevenlabs`, `lucide`, `storybook`, `lottie`, `pixijs`, `highlightjs`).
- **Tab 05 Surface Hygiene Strip & Filtered Findings CSV**: Added live Category 43–50 status pill strip (`#surfaceHygieneList`), collapsed duplicate count display on the findings badge, and formula-safe **Export CSV** (`buildFindingsCsv()`) for filtered findings.
- **HTML Link, Base-Tag, Form-Action & Preload Integrity Auditor (`LinkIntegrityAuditor` — Category 48)**: Passively detects cleartext `http://` form actions on HTTPS pages, external/insecure `<base href>` tags, cleartext canonical/preload/stylesheet links, `target="_blank"` anchors missing `rel="noopener noreferrer"`, and inline `javascript:` URIs.
- **Portable Custom Rule Pack Export/Import (`RulePackIO`)**: Export and import validated JSON rule packs (`customTemplates` + `secListWords`, 256 KB cap) directly inside Tab 06.
- **Tab 05 Third-Party Vendor Blast-Radius Card**: Surfaces ranked external host risk scores (`0–100`), request counts, and risk drivers live inside Security & Privacy.
- **Golden Real-Site Regression Fixtures (Suite 58)**: Added anonymized SPA, hardened SaaS (`100/100`), and e-commerce storefront regression fixtures.
- **Signal Quality & Surrounding Source Context (`src/security/context-snippet.js`)**: Attaches bounded `±2` line source snippets around XSS/Leak/AST findings (rendered in Dashboard modal, Markdown reports, and HTML dossiers).
- **Discovery & Policy File Auditor (`WellKnownAuditor` — Category 45)**: Passively audits captured `/.well-known/security.txt`, `/robots.txt`, and PWA `manifest.json` / `.webmanifest` files.
- **Third-Party Vendor Blast-Radius Risk Scorer (`ThirdPartyRiskScorer` — Category 46)**: Scores external hosts `0–100` across JS execution, missing SRI, insecure HTTP, cookie/auth involvement, tracker classification, and error rates.
- **Sensitive Browser API & Permissions-Policy Auditor (`BrowserPermissionAuditor` — Category 47)**: Cross-checks client usage of `getUserMedia`, `geolocation`, `clipboard.read`, `usb`, `bluetooth`, `serial`, `midi`, `display-capture`, `notifications`, and `BroadcastChannel` against `Permissions-Policy`.
- **Printable Interactive HTML Dossier & CLI PR Comment Format**: Upgraded `ComplianceMatrix.exportHtmlDossier()` with `@media print` styling, interactive checkboxes, vendor risk ranking, `×N` badges, and escaped `codeSnippet` blocks; added `--format html` and `--format pr-comment` to `bin/underweb-cli.js`.
- **Technology Signature Expansion (`207 → 240` unique)**: Added 33 signatures across Analytics (`umami`, `fathom`, `simple-analytics`, `heap`), Security (`cloudflare-turnstile`, `hcaptcha`, `recaptcha`, `arkose-labs`, `imperva`, `akamai-waf`), E-Commerce (`paddle`, `lemonsqueezy`, `gumroad`, `chargebee`, `klarna`), Backend (`hono`, `bun`, `deno`, `fastapi`, `gin`, `phoenix`), Infrastructure (`cloudflare-pages`, `cloudflare-workers`, `convex`, `neon`, `turso`, `upstash`, `resend`, `digitalocean`), and Libraries (`zod`, `framer-motion`, `radix-ui`, `shadcn-ui`).
- **Authentication, Cache-Control, Redirect & Cookie Prefix Auditor (`AuthCacheAuditor` — Category 44)**:
  - Passively detects cacheable sensitive/authenticated `200` responses (`public`/`s-maxage`/`max-age>0`), shared-cache auth responses missing `Vary: Cookie/Authorization`, dynamic `Access-Control-Allow-Origin` missing `Vary: Origin`, HTTPS-to-HTTP downgrade redirects or tokens/codes in `Location` query strings (redacted in evidence), HTTP Basic auth challenges, and RFC 6265bis `__Host-`/`__Secure-` cookie prefix violations.
  - Integrated plain-English explanations (`PlainEnglishTranslator`) and exact remediation snippets (`RemediationBlueprint`).
- **Expanded Hardening Pack Targets (11 → 14)** (`HardeningPackGenerator` & Tab 05 selector):
  - Added **FastAPI / Starlette** (`security_headers_middleware.py`), **Caddy** (`Caddyfile.security`), and **Cloudflare Worker** (`security-headers-worker.js`).
- **CLI CI Enhancements (`bin/underweb-cli.js`)**:
  - Added `--min-score <0-100>` quality gate and `--format hardening --platform <target>` export.
- **Modern Response, Banner & Download Hygiene Auditor (`ResponseHygieneAuditor` — Category 43)**:
  - Passively detects wildcard `Permissions-Policy` hardware/payment directives, exact `Server` / `X-Powered-By` / framework version banners, inline `image/svg+xml` served without `attachment` or `CSP sandbox`, logout routes missing `Clear-Site-Data`, `Timing-Allow-Origin: *` on API/sensitive routes, downloadable binary/CSV/PDF responses missing `attachment` or `nosniff`, and API/internal routes missing `X-Robots-Tag: noindex`.
  - Integrated plain-English risk explanations (`PlainEnglishTranslator`) and exact remediation snippets (`RemediationBlueprint`).
- **Tab 05 Live Finding Search, Severity & Triage Filters**:
  - Added `#findingsSearchInput`, `#findingsSeverityFilter`, and `#findingsTriageFilter` (`ALL` / `SIGNAL_FIRST` / `LEADS_ONLY`) above `#securityFindingsList` with live filtered badge counts (`X of Y Findings`) and `T1 Lead` / `T2 Verify` badges.
- **Tab 18 Offline HAR/JSON Dropzone & SVG Trend Chart (`src/ui/dashboard/panels/trend-chart.js`)**:
  - Added drag-and-drop / file-picker importer (`#offlineImportDropzone`) backed by `HarImporter.loadSession()` to load and inspect any `.har` or Underweb `.json` capture across all 20 panels locally.
  - Added zero-dependency XSS-escaped inline SVG security score trend chart (`renderTrendChartSvg`) plotting up to the last 12 chronological saved snapshots.
- **Batch Directory CLI Mode (`bin/underweb-cli.js --input-dir <dir>`)**:
  - Scans all `.har` and `.json` captures inside a directory, deduplicates identical findings, aggregates runtime/HTTP `5xx` bugs, emits unified SARIF 2.1.0, Markdown table, JSON, or summary reports, and enforces `--fail-on` CI exit codes.
- **Automated Tests (Suites 55–59)**:
  - Added `tests/suite55-hygiene-batch-trend.test.js`, `tests/suite56-authcache-hardening-scope.test.js`, `tests/suite57-signal-cats45-47-exports.test.js`, `tests/suite58-link-rulepack-golden.test.js`, and `tests/suite59-cats49-50-csv-sigs.test.js` bringing the suite to **`1337 Passed, 0 Failed`**.

---

## [1.4.0] - 2026-12-31

### Fixed
- **Dashboard Runtime & Self-Security Audit**:
  - Removed 7 accidentally duplicated `gql.sdl` blocks inside non-GraphQL render functions in `dashboard.js` that could throw `ReferenceError: gql is not defined`.
  - Upgraded `escapeHtml()` to escape single quotes (`&#39;`) and coerce non-strings safely, moved escaping/URL/CSV helpers into `src/ui/dashboard/panels/format-utils.js`, escaped remaining unescaped `innerHTML` interpolations across `dashboard.js` (`firstContactList`, `infraPipelineContainer`, `cookieIssuesContainer`, `permissionsContainer`, `trackersContainer`, `parameterTbody`, `postMessageListenersTbody`, `apiListContainer`, `learnGrid`).
  - Neutralized CSV formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) and doubled embedded quotes in `buildNetworkCsv()`.

### Added
- **Headless CI CLI & HAR 1.2 Importer (`bin/underweb-cli.js`, `src/security/har-importer.js`)**:
  - Zero-dependency CLI supporting `--input <file.har|snapshot.json>`, `--baseline <path>`, `--scope <rules>`, `--format <summary|markdown|sarif|json>`, `--output <path>`, and `--fail-on <CRITICAL|HIGH|MEDIUM|LOW|NONE>` with non-zero CI exit codes on threshold or baseline `FAIL_REGRESSION`.
- **Dashboard Panel Modularization (`src/ui/dashboard/panels/`)**:
  - Extracted `format-utils.js`, `export-utils.js`, and `core-panels.js` (registered in Edge and Firefox packagers).
- **Real-Browser Smoke Test & Release Pipeline**:
  - Added `tests/browser-smoke.mjs` (`npm run smoke`) verifying live Chromium/Edge headless DOM rendering for `dashboard.html` and `popup.html`.
  - Added `.github/workflows/release.yml` (publishes Edge & Firefox ZIPs on `v*` tags), MIT `LICENSE`, and `docs/STORE_LISTING.md`.
  - Added **Suite 54** (`tests/suite54-cli-escaping.test.js`) testing escaping, CSV neutralization, `HarImporter`, and end-to-end CLI exit codes.
  - Synchronized version to `1.4.0` across `manifest.json`, `package.json`, `HarExporter`, `SarifGenerator`, `BountyReportBuilder`, `BountyReportGenerator`, and tests.
- **Repository & Documentation Organization**:
  - Moved 7 internal technical spec documents into `docs/` (`DETECTION_ENGINE.md`, `GRAPH_ALGORITHMS.md`, `IMPLEMENTATION_PLAN.md`, `NETWORK_ENGINE.md`, `PRIVACY_MODEL.md`, `PROJECT_SPEC.md`, `SECURITY_MODEL.md`).
  - Added `docs/README.md` documentation hub and verified `docs/MODULE_INDEX.md` covering all `139` `src/` files, `42` security categories, `20` dashboard panels, `11` hardening targets, and `26` test modules.
  - Refreshed `README.md`, `ARCHITECTURE.md`, and `CHANGELOG.md` to match the live codebase (`1205` passing assertions).
- **Dashboard, Popup & DevTools UI Organization**:
  - Grouped the flat 20-panel Dashboard sidebar into 5 logical sections (`Core Recon`, `Security & Bugs`, `APIs & Supply Chain`, `Auth, Storage & Origin`, `History & Defense`) with count badges, sticky `#sidebarFilterInput` search (`Escape` clears), left-accent active highlight, ultrawide max-width panel centering, and responsive topbar wrapping.
  - Extracted inline styles from `devtools-panel.html` into `devtools-panel.css` (registered in Edge/Firefox packagers) and moved popup inline alert/layout styles into semantic classes in `popup.css`.
- **JS AST Auditing Expansion (`JsAstAuditor` — Suite 53a)**:
  - Surfaced 4 previously-silent `JsAstEngine` rules as first-class `FindingModel` findings with `line:column` and `taintTrace`: `AST_DYNAMIC_EVAL_TAINTED`, `AST_DOM_XSS_UNSANITIZED`, `AST_OPEN_REDIRECT_TAINTED`, `AST_PROTOTYPE_DYNAMIC_KEY`.
  - Added 5 static JS/source-map checks: `JS_AST_POSTMESSAGE_MISSING_ORIGIN_CHECK`, `JS_AST_INSECURE_STORAGE_TOKEN`, `JS_AST_INSECURE_RANDOMNESS`, `JS_AST_REDOS_RISK_REGEX`, and `JS_AST_SOURCEMAP_INTERNAL_COMMENTS`.
- **CI-Grade SARIF 2.1.0 & Quality Gate (`SarifGenerator` — Suite 53b)**:
  - Added `properties['security-severity']`, `external/cwe/*` tags, `helpUri`, `help.markdown`, FNV-1a `partialFingerprints.primaryLocationLineHash`, multi-hop `codeFlows`, `fixes`, and `SarifGenerator.buildCiSummary()`.
- **Expanded Hardening Packs (`HardeningPackGenerator` — Suite 53c)**:
  - Added **Django** (`security_settings.py`), **Apache** (`underweb-security.htaccess`), and **GitHub Actions CI Gate** (`underweb-security-gate.yml`) templates (11 total).
- **Regression Gating & Drift Diffing (`SessionDiffEngine` v2 — Suite 53d)**:
  - Added `headerRegressions`, `bugDelta`, `leakDelta`, `graphqlDrift`, `sriRegressions`, and `gateStatus` (`FAIL_REGRESSION` | `WARN_DRIFT` | `PASS`), rendered in Tab 18.

---

## [1.3.0] — Latest Pushed Milestones (`5667cc9`, `8063c28`, `7e5117d`, `7e9f5cb`, `47d29a8`)

### Added
- **Live Runtime Bug & Error Capture (`RuntimeBugAnalyzer` — Category 42, `5667cc9`)**:
  - Read-only listeners in `page-analyzer.js` → `content.js` → `message-router.js` → `session-manager.js` → `origin-recon-aggregator.js` for uncaught JS exceptions, unhandled Promise rejections, broken DOM/dangling third-party `<script>` loads (`CWE-829`), and non-recursive `console.error` captures, plus HTTP `4xx`/`5xx`/`status=0` analysis.
  - Added Tab 05 **Live Runtime Bugs, Errors & Failed HTTP (`4xx/5xx`)** card, `priorityOrder` (`P0`–`P3`), `Copy Fix` button, `Verify Fix` box, and fixed unescaped HTML rendering on `f.remediation` / `f.limitations`.
- **`LeakDetector` v2 & `SensitiveSchemaProfiler` v2 (`5667cc9`)**:
  - Exact `line:column` tracking, 15+ additional cloud/AI/CI/webhook token detectors, Discord/JWT false-positive fix, Shannon-entropy generic secret detector, debug-mode/framework-debugger detection, RFC1918 private IP URL detection, and expanded ORM/Go/Rails/GraphQL stack trace patterns.
  - Expanded `PlainEnglishTranslator` v2 (30+ specific rules), stack-aware `RemediationBlueprint` v2, and `SeniorChainReasoner` Chains 6–8 (8 total).
- **MV3 DevTools Panel, GraphQL SDL Synthesizer, Popup Actions & Script Drift (`8063c28`)**:
  - Fixed IndexedDB `StorageManager.unwrapSnapshot()` bug and added `/{id}`/`/{uuid}` normalized cross-tab correlation.
  - Added MV3 `devtools_page` panel (`DEVTOOLS_BODY_TELEMETRY`) to capture non-XHR response bodies.
  - Added popup `TIER_1` Signal Lead badge + `Copy URLs`, `Export HAR 1.2`, and `Rescan Tab`.
  - Added `GraphqlHarvester.generateSdl()` / `compareSchemas()` and fixed selection-field extraction.
  - Added Chart.js (`CVE-2020-7746`), Quill (`CVE-2025-15056`), and Swiper (`CVE-2026-27212`) advisories and third-party script/version drift tracking.
  - Added `tests/e2e-suite51.test.js` and fixed `test-runner.js` `suite()` promise return handling.
- **Semgrep-Style JS AST, Nuclei-Style Templates, Hardening Packs & 20-Panel Suite (`47d29a8`–`7e5117d`)**:
  - Added `JsAstEngine`, `CrossChunkLinker`, `BundleStreamScanner`, `TemplateEngine`, `ReconIntelligencePack`, `HardeningPackGenerator`, `BaaSEnvAuditor`, `SeniorChainReasoner`, `OriginReconAggregator`, `BountyTriageFilter`, `ScopeManager`, `HarExporter`, and `LocalLabMode`.

### Earlier [1.3.0] Foundation - 2026-10-09

### Added
- **Bug Bounty & In-Flight Secret Scanner (`LeakDetector`)**:
  - Passive client-side inspection for database connection string leaks (`postgres://`, `mysql://`, `mongodb://`, `redis://`) across in-flight HTTP responses, scripts, and runtime telemetry.
  - Verbose SQL database error stack traces and internal query exception leaks (MySQL, PostgreSQL, SQLite, MSSQL) mapped to CWE-209.
  - Cloud, payment, and AI API key detection (Stripe live keys, AWS Access Key IDs, GitHub PATs, OpenAI, Anthropic, Google Gemini API keys).
  - Shannon entropy randomness calculation (`calculateEntropy`) to eliminate false positives from static form labels and mock placeholders.
  - Safe credential masking by default (`maskSecret`) protecting researcher privacy with a granular UI reveal/mask toggle.
- **One-Click Bug Bounty Report Generator (`BountyReportBuilder`)**:
  - Instant submission-ready HackerOne and Bugcrowd Markdown reports including CVSS v3.1 scores, redacted proof-of-concept evidence, technical impact assessment, and remediation actions.
  - Comprehensive Bug Bounty Reconnaissance Dossier exporter (`generateReconReport`) compiling attack surface routes, client auth tokens, reconstructed source map trees, and findings into a professional markdown dossier.
  - OASIS SARIF v2.1.0 document exporter for automated ingestion into GitHub Code Scanning and enterprise AppSec pipelines.
- **Source Map Project Tree Reconstructor (`SourceTreeReconstructor`)**:
  - Reconstructs complete original source code directory hierarchies from exposed JavaScript source maps (`.map` assets, webpack, vite, and turbopack bundles).
  - Normalizes bundler path prefixes (`webpack:///./`, `webpack://_N_E/`, `vite:///`, relative traversal artifacts).
  - Automatically assesses sensitivity, flagging high-value directories (`admin/`, `config/`, `.env`, `secrets/`) and files (`firebase`, `aws`, `stripe`, credentials, auth tokens).
  - Generates standard ASCII file trees (`tree` format) with one-click clipboard copy.
  - Interactive "Paste / Upload .map" modal in the Dashboard allowing instant offline parsing of raw `.map` JSON or source path lists.
- **Client Route & Attack Surface Harvester (`RouteHarvester`)**:
  - Passively extracts frontend SPA route declarations, internal administrative paths, and API endpoints from client scripts, network requests, and DOM metadata.
  - Categorizes routes into privilege tiers: `ADMIN`, `DEBUG`, `AUTH`, `PAYMENT`, `API`, and `PUBLIC`.
  - Automatically emits actionable security findings for exposed administrative interfaces (`EXPOSED_ADMIN_ROUTE_SURFACE`) and diagnostic consoles (`EXPOSED_DEBUG_DIAGNOSTIC_ENDPOINT`).
  - Interactive searchable and filterable table in Dashboard with category badges and privilege indicators.
- **Client JWT & Authentication Token Auditor (`JwtAuditor`)**:
  - Offline inspection and Base64Url decoding of JWT tokens discovered in cookies, local storage, and Authorization headers.
  - Identifies critical unsigned tokens (`alg: "none"`) rated CRITICAL (CVSS 9.8, CWE-327) and flags administrative role claims (`ADMIN`, `isAdmin`).
  - Real-time expiration audit detecting retained stale auth tokens (CWE-613).
  - Interactive token inspector displaying decoded headers, decoded payload claims, expiry status, and masked token with copy option.
- **Enhanced UI Telemetry Badges & Modals**:
  - Topbar alert badge in Dashboard indicating live leak counts and scrolling directly into the bounty auditor.
  - Dedicated Bug Bounty & Leaked Secrets Auditor, Attack Surface & Route Harvester, Client JWT Auditor, and Source Map Project Tree cards in the Security Posture tab.
  - Interactive Bug Bounty submission modal with Markdown copy, `.md` download, and `.sarif` download capabilities.
  - Real-time leak warning indicator on the extension popup for immediate awareness.
- **Expanded Test Suite (Suites 24-27)**:
  - 39 new unit test assertions validating directory hierarchy reconstruction, route categorization, JWT algorithm verification, and recon dossier generation (209 passed tests total across all suites, 0 failures).

---

## [1.2.0] - 2026-09-25

### Added
- **GitHub Actions Automated CI Workflow**: `.github/workflows/ci.yml` running validation and test matrix on Node.js 18, 20, and 22 across push and PR events.
- **Technology Signature Validator CLI**: `scripts/validate-signature.js` enforcing schema constraints, valid evidence keys, and the Zero Fabrication rule across all 207 technology definitions.
- **One-Click Architecture Diagram Exporters**: `GraphExporter` generating GitHub-native Mermaid Markdown (`.mmd`) diagrams and standalone vector SVG (`.svg`) files directly from the interactive architecture canvas.
- **Live Interactive Web Playground**: GitHub Pages web demo with real-world recorded production telemetry snapshots (Next.js SaaS, Shopify Enterprise, WordPress CMS) allowing instant exploration without extension installation.
- **Deep WebAssembly (WASM) Toolchain Attribution**: `WasmDetector` identifying `.wasm` binary payloads and attributing source compiler toolchains (Rust `wasm-bindgen`, Go/TinyGo `wasm_exec`, Emscripten C/C++, AssemblyScript).
- **Source Map Exposure Auditing**: `SourcemapDetector` passively flagging exposed production `.map` assets and `SourceMap` headers in security audit findings.
- **Mozilla Firefox (Gecko MV3) Target**: `scripts/build-firefox-package.js` automating Gecko MV3 manifest transformation, import integrity verification, AST compilation check, and bundle generation (`dist/Underweb-Firefox.zip`).
- **Expanded Test Suite (Suites 17 & 18)**: 147 automated unit assertions across 18 test suites covering diagram generation, WASM toolchain identification, and source map audits.

---

## [1.1.0] - 2026-09-24

### Fixed
- **Critical Security Posture Grading Bug**: Resolved issue where multiple HTTPS websites were incorrectly awarded `Grade F (Score: 10/100)` with false "Plaintext Unencrypted HTTP Connection", "Missing CSP", and "Missing HSTS".
- **Main Document vs Subresource Isolation**: Security analyzer now isolates the main document's transport and response headers from subresource assets, preventing a single passive HTTP image from collapsing the entire site's security score.
- **Active vs. Passive Mixed Content**: Created dedicated `MixedContentDetector` distinguishing high-risk Active Mixed Content (scripts, stylesheets, XHR/fetch, -8 pts) from Passive Mixed Content (images, audio, video, -2 pts).
- **Modern Clickjacking Defense Recognition**: `HeaderAnalyzer` now recognizes `Content-Security-Policy: frame-ancestors` (e.g. `'none'`, `'self'`) as complete, superior protection against clickjacking, eliminating false "Missing X-Frame-Options" alerts.
- **Unobserved Response Headers Mitigation**: Added `PARTIALLY_ASSESSED` state for pre-existing tabs opened prior to extension installation or reload; prevents penalizing sites for unobserved response headers.
- **Service Worker Lifecycle & Persistence**: Main document URL, primary domain, and HTTPS status now consistently sync to `chrome.storage.session` and survive background service worker sleep/wake events.

### Added
- **5-Pillar Categorical Security Scoring**:
  - Transport Security (25 pts)
  - Defense-in-Depth Headers (30 pts)
  - Mixed Content (15 pts)
  - Cookie Hygiene (15 pts)
  - Origin Isolation (15 pts)
- **Security Finding Inspector Modal**: Interactive deep-dive modal in the Dashboard displaying affected URL, resource scope (Main Document vs Subresource), party scope (First-Party vs Third-Party), observed evidence, expected security baseline, and actionable remediation guidance.
- **Category Score Breakdown Pills**: Dashboard now displays per-category score pills (`Transport: 25/25`, `Headers: 30/30`, etc.) and a Main Document Baseline grid.
- **Automated Regression Test Suite**: Added Suite 16 to `tests/test-runner.js` with comprehensive regression tests validating HTTPS baselines, mixed content differentiation, modern clickjacking detection, and partial assessment handling (126 passing tests).
- **Open-Source GitHub Architecture Overhaul**: Complete documentation revamp including Mermaid architecture diagram, transparent capability limits, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, and GitHub issue/PR templates.

---

## [1.0.0] - 2026-09-23

### Added
- **Core Extension Engine**: Manifest V3 architecture with background service worker, type-safe message router, and per-tab ring-buffer session manager.
- **Runtime Page Analyzer**: Injected `MAIN` world monitor inspecting `window.*` globals, hooking `fetch` & `XMLHttpRequest` for API telemetry, and observing `WebSocket` handshakes.
- **Content Script Explorer**: Non-invasive isolated world DOM scanner evaluating framework markers, meta generator tags, CSS utility class tokens (Tailwind, Bootstrap, MUI), and client storage.
- **Network Intelligence**: Passive webRequest inspector tracking real socket IPs (`details.ip`), protocols (HTTP/1.1, HTTP/2, HTTP/3 QUIC), compression, and eTLD+1 first-party vs third-party attribution.
- **Technology Fingerprinting Engine**: Multi-factor detection covering 200+ technologies across Frontend Frameworks, Meta-Frameworks, CSS, Libraries, Build Tools, CMS, Analytics, Payments, and Cloud Infrastructure with probabilistic confidence scoring.
- **Infrastructure Topology**: Client-to-origin resolution pipeline mapping `Browser → DNS → Remote IP / ASN → CDN Edge → Origin Host → Application`.
- **Privacy & Storage Auditor**: In-depth cookie hygiene inspection, tracker detection, storage auditing (LocalStorage, SessionStorage, IndexedDB), and sensor/hardware surveillance scoring.
- **Security Posture Evaluator**: CSP directive parser, HSTS validation, CORS wildcard detector, mixed content scanner, and security grading rubric (A-F).
- **Interactive Architecture Graph**: Canvas force-directed graph renderer with zoom, pan, node dragging, node inspector drawer, and integrated CS graph algorithms (BFS, DFS, Dijkstra Shortest Path, Betweenness Centrality, Connected Components, Dependency Depth).
- **"What Happens When I Click?"**: Interactive investigation mode recording step-by-step causal cascades (`Click → DOM Mutation → API Request → Response → Storage Update → Analytics Beacon`).
- **Student Learning Mode**: Educational encyclopedia offering WHAT, WHY, HOW, EVIDENCE, and REAL-WORLD USE explanations for web concepts and technologies.
- **Website DNA & Comparison**: Multi-axis radar complexity visualization and side-by-side comparison engine.
- **Persistence & Export**: Local IndexedDB historical session storage and multi-format export (JSON, Markdown, CSV).
- **Automated Test Suite**: Zero-dependency test runner validating domain extraction, resource classification, fingerprinting, and graph algorithms.
