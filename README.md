<div align="center">

# Underweb

**Explore the technology, bugs, leaks, and architecture beneath every website.**

A local-first, **strictly passive** Manifest V3 browser extension and zero-dependency CLI auditor that turns any webpage or HAR 1.2 capture into an evidence-backed technical dossier — with plain-English risk explanations and copy-paste fixes.

[![Release](https://img.shields.io/badge/Version-1.4.0-crimson.svg)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/amrnath005/Underweb/actions/workflows/ci.yml/badge.svg)](https://github.com/amrnath005/Underweb/actions)
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-success.svg)](manifest.json)
[![Tests: 1337 Passed](https://img.shields.io/badge/Tests-1337%20Passed-emerald.svg)](tests/test-runner.js)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero%20(Local--First)-blueviolet.svg)](#privacy--permissions)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Web%20Playground-orange.svg)](https://amrnath005.github.io/Underweb/)

[Live Playground](https://amrnath005.github.io/Underweb/) · [Install](#installation) · [CLI Auditor](#headless-cli-auditor) · [20-Panel Console](#three-inspection-surfaces) · [Docs Hub](docs/README.md)

</div>

---

## Why Underweb?

Most browser inspectors either match superficial URL strings or dump noisy warnings with no context. Underweb is built around three engineering principles:

1. **Evidence Over Guesswork** — Every detected technology separates directly `OBSERVED` signals (globals, headers, DOM, scripts, WASM) from `INFERRED` relationships. Underweb never fabricates hidden backend databases or infrastructure without observable proof.
2. **Actionable Defensive Depth** — Instead of leaving you with raw codes, every finding pairs **What Is Open** (plain English), **How an Attacker Could Abuse It**, a **Stack-Aware Copy-Paste Fix** (14 targets), and a **Verify Fix** check.
3. **100% Local-First & Strictly Passive** — Zero outbound telemetry, zero cloud API keys, zero active exploitation or fuzzing. All analysis runs deterministically inside your browser or local Node.js CLI.

---

## At a Glance (`v1.4.0`)

| Metric | Value |
| :--- | :--- |
| **Technology Signatures** | **270 unique** across `19` modular packs (`npm run validate`: `0` errors) |
| **Security & Bug Categories** | **50 passive categories** orchestrated by `SecurityAnalyzer` |
| **Inspection Surfaces** | Toolbar Popup · **20-Panel Grouped Dashboard** · **MV3 DevTools Panel** · **Headless CLI** |
| **Hardening Pack Targets** | **14 templates** (Nginx, Apache, Caddy, Vercel, Netlify, Next.js, Middleware, Cloudflare, Cloudflare Worker, Supabase RLS, Express, Django, FastAPI, GitHub Actions CI) |
| **Threat-Chain Synthesis** | **8 multi-layer chains** (`SeniorChainReasoner`) |
| **Source & Build Footprint** | `145` files across `13` `src/` directories (`159` JS files validated in Edge/Firefox builds) |
| **Automated Verification** | **1337 Passed, 0 Failed** (`32` `.test.js` suites + `test-runner.js`) · **11/11** real-browser smoke checks |

---

## Live Interactive Playground

Try Underweb directly in your browser without installing the extension:

**[Launch Underweb Live Web Playground →](https://amrnath005.github.io/Underweb/)**

Pre-loaded with recorded real-world stack snapshots:
- **Next.js SaaS App** — App Router, React 19, Tailwind CSS, Stripe, GraphQL, Vercel Edge
- **Shopify E-Commerce** — Liquid, Storefront API, CDN assets, checkout telemetry
- **WordPress Publishing** — Gutenberg core, WooCommerce, REST API, caching headers

---

## Three Inspection Surfaces

### 1. Toolbar Popup (`src/ui/popup/`)
Instant snapshot for the active tab: security grade badge, **`TIER_1` Signal Lead** badge (`BountyTriageFilter`), tech/infra/storage footprint, fraud alert banner, and one-click actions:
- **Copy URLs** (filtered by your scope rules)
- **Export HAR 1.2** (authorization/cookie headers redacted by default)
- **Rescan Tab**

### 2. 20-Panel Grouped Dashboard (`src/ui/dashboard/`)
Organized into **5 logical sidebar groups** with a sticky **`Filter 20 panels...`** search box (`Escape` clears):

| Group | Panels |
| :--- | :--- |
| **Core Recon (4)** | `01` Overview · `02` Tech Stack · `03` Network & APIs · `04` Graph Topology (Mermaid/SVG) |
| **Security & Bugs (5)** | `05` Security & Privacy (incl. live CSP violations, runtime bugs & live search/severity/triage filters) · `06` Bug Bounty Hub · `14` Fraud Shield · `15` JS AST Auditor · `19` Compliance & API3 |
| **APIs & Supply Chain (4)** | `07` OpenAPI Studio · `08` GraphQL Harvester (`.graphql` SDL export) · `09` SRI Supply Chain · `10` WebSocket Telemetry |
| **Auth, Storage & Origin (5)** | `11` Storage & Tokens · `12` Origin Isolation · `13` Auth Diff Studio (`/{id}`, `/{uuid}` normalized) · `16` OAuth & OIDC · `17` SW & Cache |
| **History & Defense (2)** | `18` History & Diff (offline HAR/JSON dropzone, SVG score trend chart, CI gate verdict & script drift) · `20` Defense Surface (BaaS, sink matrix, loopback Dev QA) |

### 3. Native MV3 DevTools Panel (`src/ui/devtools/`)
Listens to `chrome.devtools.network.onRequestFinished` and calls `getContent()` to passively capture raw non-XHR HTML, JSON, GraphQL, and script response bodies into `TabSession` and HAR exports.

---

## Core Capabilities

- **Live Runtime Bugs, Errors & HTTP Failures (Category 42)** — Captures uncaught JS exceptions (`file:line:col`), unhandled Promise rejections, broken DOM assets & dangling third-party `<script>` loads (`CWE-829`), auto-redacted `console.error` leaks, and HTTP `4xx`/`5xx`/CORS `status=0` failures.
- **Modern Response, Banner & Download Hygiene (Category 43)** — Passively flags `Permissions-Policy` hardware/payment wildcards (`*`), exact `Server`/`X-Powered-By` version banners, inline `image/svg+xml` without `attachment` or `CSP sandbox`, logout routes missing `Clear-Site-Data`, `Timing-Allow-Origin: *` on API/sensitive routes, downloadable files missing `attachment`/`nosniff`, and API/internal routes missing `X-Robots-Tag: noindex`.
- **Auth, Cache-Control, Redirect & Cookie Prefix Hygiene (Category 44)** — Flags cacheable sensitive/authenticated `200` responses, shared-cache auth responses missing `Vary: Cookie/Authorization`, dynamic CORS missing `Vary: Origin`, HTTPS-to-HTTP downgrade or token-leaking `Location` redirects (redacted in evidence), HTTP Basic auth challenges, and RFC 6265bis `__Host-`/`__Secure-` cookie prefix violations.
- **Discovery Files, Vendor Risk, Permissions & Link Integrity (Categories 45–48)** — Passively audits `/.well-known/security.txt`, `robots.txt`, and PWA manifests (`WellKnownAuditor`), ranks third-party script vendors `0–100` by blast radius (`ThirdPartyRiskScorer`), cross-checks client hardware/clipboard Web API calls against `Permissions-Policy` (`BrowserPermissionAuditor`), and checks HTML `<form action>`, `<base href>`, `<link>`, `_blank` anchors, and `javascript:` URIs (`LinkIntegrityAuditor`).
- **REST/JSON API & Content Exposure Hygiene (Categories 49–50)** — Flags unpaginated 200+ item JSON dumps, verbose `stack`/`sql`/`debug` error keys, `TRACE`/`TRACK`/`DEBUG` HTTP methods, JSONP callbacks (`ApiResponseHygieneAuditor`), plus masked bulk email exposure, `debug`/`mock`/`bypass` query flags, redacted internal HTML comments, and JSON-LD contact fields (`ContentExposureAuditor`).
- **Smart Deduplication, Score Integrity & Source Snippets** — `FindingDeduplicator` collapses identical repeated findings into a single grouped row (`×N`), `extractContextSnippet` attaches `±2` lines of source context around JS/DOM/Leak hits, and `SecurityAnalyzer` guarantees `PARTIALLY_ASSESSED` tabs report `N/A` and pages missing CSP cannot earn Grade A.
- **Secret, Error & Internal Exposure Scanning (`LeakDetector` v2)** — Detects DB connection URIs, private keys, SQL/ORM/Go/Rails/GraphQL stack traces, 25+ cloud/AI/CI/webhook tokens (AWS, Stripe, GitHub, GitLab, OpenAI, Anthropic, Hugging Face, Groq, Resend, Linear, PlanetScale, npm, PyPI, Shopify, Square, Mailgun, Slack/Discord webhooks, hardcoded Bearer JWTs), generic high-entropy assigned secrets (with placeholder/UUID suppression), debug mode flags, and internal RFC1918 IPs — with exact `line:column` coordinates and masking by default.
- **Static JS AST & Cross-Chunk Taint Auditing (`JsAstAuditor`)** — Zero-dependency parser, deobfuscator, lazy `import()` scanner, and cross-chunk linker surfacing `AST_DYNAMIC_EVAL_TAINTED`, `AST_DOM_XSS_UNSANITIZED`, `AST_OPEN_REDIRECT_TAINTED`, and `AST_PROTOTYPE_DYNAMIC_KEY` alongside checks for missing `postMessage` origin validation, Web Storage token writes, `Math.random()` tokens, nested-quantifier ReDoS regexes, and source-map security `TODO`/`FIXME` comments.
- **GraphQL SDL & API Reverse-Engineering** — Reconstructs OpenAPI specs (YAML/JSON) and `.graphql` SDL schemas (from observed queries, variables, and `__schema` introspection), plus cross-session schema drift comparisons.
- **Expanded Supply-Chain & CVE Checks** — Tracks third-party script additions/removals, CDN/banner version drift, SRI hash removals/changes, and outdated client CVEs (including jQuery, Lodash, Bootstrap, AngularJS, Moment.js, DOMPurify, Axios, Handlebars, Marked, Next.js, Chart.js, Quill, and Swiper).
- **CI-Grade Exports & Regression Gating** — Emits HackerOne/Bugcrowd Markdown reports, formula-safe CSV, redacted HAR 1.2, and **OASIS SARIF 2.1.0** (`security-severity`, `external/cwe/*` tags, `help.markdown`, FNV-1a `partialFingerprints`, taint `codeFlows`, `fixes`, and `buildCiSummary()`). `SessionDiffEngine` v2 flags dropped headers, `5xx`/JS error deltas, leak deltas, GraphQL drift, and SRI regressions with a `FAIL_REGRESSION` | `WARN_DRIFT` | `PASS` verdict.
- **Self-Hardened Extension UI** — Strictly escapes HTML/attributes (`escapeHtml` incl. `'`), blocks `javascript:`/`data:` URLs (`sanitizeUrl`), neutralizes CSV formula injection (`csvSafeCell`), and runs under `script-src 'self'; object-src 'self'` with zero inline scripts or event handlers.

---

## Architecture

```mermaid
flowchart TD
    subgraph Page ["Inspected Webpage"]
        DOM["DOM, Forms & Resource Errors"]
        WIN["Globals, Exceptions & Rejections"]
        NET["Fetch / XHR / WebSockets / WASM"]
    end

    subgraph Content ["Content Pipeline"]
        PA["page-analyzer.js (MAIN World, Read-Only)"]
        CS["content.js (Isolated World Bridge)"]
    end

    subgraph BG ["Background Service Worker (MV3)"]
        SW["service-worker.js + webRequest"]
        MR["message-router.js"]
        SM["SessionManager + OriginReconAggregator"]
        DB["IndexedDB + chrome.storage.session"]
    end

    subgraph Core ["Passive Analysis Engines (Node & Browser)"]
        FE["FingerprintEngine (270 Signatures)"]
        SEC["SecurityAnalyzer (50 Categories)"]
        AST["JsAstAuditor + CrossChunkLinker"]
        BUG["RuntimeBugAnalyzer + LeakDetector v2"]
        EXP["SARIF 2.1.0 / HAR 1.2 / Hardening / DiffEngine"]
    end

    subgraph UI ["Surfaces"]
        POP["Toolbar Popup"]
        DEV["MV3 DevTools Panel"]
        DASH["20-Panel Dashboard"]
        CLI["Headless CLI (bin/underweb-cli.js)"]
    end

    DOM & WIN & NET --> PA -->|postMessage| CS -->|runtime.sendMessage| MR
    SW --> SM
    DEV -->|DEVTOOLS_BODY_TELEMETRY| MR --> SM <--> DB
    SM --> FE & SEC & AST & BUG --> EXP
    FE & SEC & EXP --> DASH & POP
    CLI --> SEC & EXP
```

---

## Installation

### Chrome, Edge, Brave, or Opera (Unpacked)
1. Clone the repository:
   ```bash
   git clone https://github.com/amrnath005/Underweb.git
   cd Underweb
   ```
2. Open `chrome://extensions/` (or `edge://extensions/`) and enable **Developer mode**.
3. Click **Load unpacked** and select the `Underweb/` directory.

### Mozilla Firefox (Gecko MV3)
1. Build the Firefox target:
   ```bash
   npm run build:firefox
   ```
2. Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on...**.
3. Select `dist/firefox-package/manifest.json` (or install `dist/Underweb-Firefox.zip`).

---

## Headless CLI Auditor

Run Underweb's passive analysis pipeline and regression gate directly in CI/CD on any saved **HAR 1.2** archive or **Underweb JSON snapshot** (zero outbound requests, zero external dependencies):

```bash
# Quick executive summary (exits 1 if HIGH or CRITICAL findings exist)
npm run audit -- --input capture.har

# Export GitHub Code Scanning SARIF 2.1.0
npm run audit -- --input capture.har --format sarif --output reports/underweb.sarif --fail-on HIGH

# Batch-audit all .har / .json captures in a folder (deduplicated unified SARIF 2.1.0 / Markdown / JSON)
npm run audit -- --input-dir ./captures --format sarif --output reports/batch.sarif --fail-on HIGH

# Emit a ready-to-deploy security hardening config directly from a capture
npm run audit -- --input capture.har --format hardening --platform caddy --output Caddyfile.security

# Export printable standalone HTML dossier or GitHub/GitLab PR comment card
npm run audit -- --input capture.har --format html --output reports/dossier.html --fail-on NONE
npm run audit -- --input current.har --baseline baseline.har --format pr-comment --output reports/pr.md

# Compare against a baseline capture for header/5xx/SRI/GraphQL regressions
npm run audit -- --input current.har --baseline baseline.har --scope "*.example.com,-staging.example.com" --format markdown --output report.md
```

| Flag | Description |
| :--- | :--- |
| `-i, --input <path>` | Input `.har` (1.2) archive or Underweb session JSON snapshot |
| `-d, --input-dir <dir>` | Batch-audit all `.har` / `.json` captures in a directory (deduplicated) |
| `-b, --baseline <path>` | Optional baseline capture for `SessionDiffEngine` v2 regression gating (single-file mode) |
| `-s, --scope <rules>` | Optional scope filter (e.g., `"*.example.com,-staging.example.com"`) |
| `-f, --format <type>` | `summary` \| `markdown` \| `pr-comment` \| `html` \| `sarif` \| `json` \| `hardening` (default: `summary`) |
| `-p, --platform <name>` | Hardening target for `--format hardening` (`auto`, `nginx`, `caddy`, `apache`, `vercel`, `netlify`, `nextjs`, `express`, `django`, `fastapi`, `cf-worker`, ...) |
| `-o, --output <path>` | Write report to file (creates parent directories automatically) |
| `--fail-on <level>` | `CRITICAL` \| `HIGH` \| `MEDIUM` \| `LOW` \| `NONE` (default: `HIGH`) |
| `--min-score <0-100>` | Optional minimum security score threshold for CI gating |

---

## Development & Verification Scripts

```bash
npm test            # Zero-dependency Node test suite (1337 Passed, 0 Failed — Suites 1–59)
npm run validate    # Validates all 270 unique technology signatures (0 errors, 0 warnings)
npm run smoke       # Real-browser headless Chromium/Edge DOM smoke check (11 checks)
npm run build:edge  # Packages & validates dist/Underweb-Edge.zip
npm run build:firefox # Packages & validates dist/Underweb-Firefox.zip
npm run build:all   # Builds Edge and Firefox packages sequentially
```

Tagging a release (`git tag v1.4.0 && git push --tags`) triggers [`.github/workflows/release.yml`](.github/workflows/release.yml), which runs tests, validates signatures, packages both ZIPs, and publishes a GitHub Release automatically.

---

## Repository Structure

```text
Underweb/
├── bin/underweb-cli.js        # Zero-dependency headless HAR/JSON CI auditor (--input & --input-dir)
├── data/                      # 19 tech packs (270 signatures), templates & demo snapshots
├── dist/                      # Packaged Underweb-Edge.zip & Underweb-Firefox.zip
├── docs/                      # Complete technical documentation & store listing guide
│   ├── README.md              # Documentation hub
│   ├── MODULE_INDEX.md        # Full module, category, panel & test inventory
│   ├── STORE_LISTING.md       # Chrome/Edge/Firefox publishing metadata & checklist
│   ├── DETECTION_ENGINE.md    # Fingerprinting & evidence confidence model
│   ├── NETWORK_ENGINE.md      # Request tracking & eTLD+1 boundary classification
│   ├── GRAPH_ALGORITHMS.md    # BFS, DFS, Dijkstra, centrality & depth analysis
│   ├── SECURITY_MODEL.md      # 5-pillar scoring rubric & passive boundaries
│   ├── PRIVACY_MODEL.md       # Local-first storage & tracker analysis
│   ├── PROJECT_SPEC.md        # Foundational product spec
│   └── IMPLEMENTATION_PLAN.md # Initial engineering milestones
├── scripts/                   # 6 packagers, signature validator & icon tools
├── src/                       # 145 files across 13 directories (incl. dashboard/panels/)
├── tests/                     # 32 *.test.js modules, test-runner.js & browser-smoke.mjs
├── .github/workflows/         # ci.yml (Node 18/20/22 matrix) & release.yml
├── manifest.json              # Manifest V3 (Chrome / Edge / Firefox)
├── package.json               # Scripts, bin & version (v1.4.0)
├── index.html / index.js      # Live Web Playground
├── server.js                  # Local static preview server
├── ARCHITECTURE.md            # MV3 architecture & data-flow diagram
├── CHANGELOG.md               # Release history
├── CONTRIBUTING.md            # Contribution standards
├── CODE_OF_CONDUCT.md         # Community guidelines
├── SECURITY.md                # Disclosure policy & passive-only commitment
└── LICENSE                    # MIT License
```

---

## Privacy & Permissions

Underweb never transmits browsing data to external servers and ships with strict CSP (`script-src 'self'; object-src 'self'`). All state stays inside local `chrome.storage.session` and `IndexedDB`.

| Permission | Purpose |
| :--- | :--- |
| `webRequest` | Passively reads HTTP response headers, status codes, protocols, and remote IPs. |
| `cookies` | Audits cookie security attributes (`HttpOnly`, `Secure`, `SameSite`). |
| `storage` | Persists tab sessions across MV3 service worker sleep/wake cycles and saves preferences. |
| `scripting` | Injects read-only DOM/runtime global inspection probes. |
| `tabs` & `activeTab` | Binds captured telemetry to the active tab and dashboard. |
| `<all_urls>` | Enables passive inspection across websites you visit. |

### Scope & Honest Limitations
- Underweb observes **only** what a target server sends to the browser (plus local HAR/JSON captures in the CLI). It does not replace authorized manual penetration testing, backend source reviews, or runtime server telemetry.
- Pre-existing tabs opened before installing/reloading Underweb show `PARTIALLY_ASSESSED` until reloaded so main-document response headers can be observed.
- Underweb is strictly defensive and passive (`STRICT_PASSIVE`); it will not fuzz, brute-force, exploit, or bypass controls.

---

## Contributing & License

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

> *"Detect everything observable. Infer only what evidence supports. Mark everything else UNKNOWN."*

Licensed under the [MIT License](LICENSE).
