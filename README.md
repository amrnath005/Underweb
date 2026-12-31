# Underweb

> "Explore the technology beneath every website."

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/amrnath005/Underweb/actions/workflows/ci.yml/badge.svg)](https://github.com/amrnath005/Underweb/actions)
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-success.svg)](https://developer.chrome.com/docs/extensions/mv3/intro/)
[![Tests: 1218 Passed](https://img.shields.io/badge/Tests-1218%20Passed-emerald.svg)](tests/test-runner.js)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero%20(Local--First)-blueviolet.svg)](#privacy)
[![Platform](https://img.shields.io/badge/Platform-Chrome%20%7C%20Edge%20%7C%20Firefox%20%7C%20Brave-informational.svg)](#installation--usage)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Web%20Playground-orange.svg)](https://amrnath005.github.io/Underweb/)

Underweb is a local-first, **strictly passive** Manifest V3 browser extension that turns any website into an evidence-backed blueprint: technology stack, network topology, APIs, GraphQL schemas, runtime bugs/errors, secret/PII leaks, static JS AST data flows, threat chains, and stack-aware remediation patches.

---

## Live Interactive Playground

Explore Underweb directly in the browser without installing the extension:
[Launch Underweb Live Web Playground](https://amrnath005.github.io/Underweb/)

Pre-loaded with recorded real-world stack snapshots:
- Modern Next.js SaaS (App Router, React 19, Tailwind CSS, Stripe, GraphQL, Vercel Edge)
- Enterprise Shopify Store (Liquid, Storefront API, CDN assets, checkout telemetry)
- High-Traffic WordPress (Gutenberg core, WooCommerce, REST API, caching headers)

---

## At a Glance (`v1.4.0`)

| Metric | Current Value |
| :--- | :--- |
| **Technology Signatures** | **207 unique** across 19 modular packs (`npm run validate`: 0 errors) |
| **Security & Bug-Hunting Categories** | **42 passive categories** inside `SecurityAnalyzer` |
| **Extension Surfaces** | Toolbar Popup + **20-Panel Dashboard** + **MV3 DevTools Panel** |
| **Source Code Footprint** | `143` files across `13` `src/` directories (`147` JS files validated in prod builds) |
| **Hardening Pack Generators** | **11 targets** (Nginx, Apache, Vercel, Netlify, Next.js, Middleware, Cloudflare, Supabase RLS, Express, Django, GitHub Actions CI) |
| **Threat-Chain Synthesis** | **8 multi-layer chains** (`SeniorChainReasoner`) + plain-English & copy-paste fixes |
| **Automated Test Suite** | **1218 Passed, 0 Failed** across `27` `.test.js` modules + `test-runner.js` |

---

## Core Capabilities

- **Evidence-Backed Technology Fingerprinting** — 207 unique signatures with explicit `OBSERVED` vs. `INFERRED` status, confidence scoring, and zero fabricated backend claims.
- **20-Panel Intelligence Dashboard** — Overview, Tech Stack, Network & APIs, Graph Topology (Mermaid/SVG), Security & Privacy, Bug Bounty Hub, OpenAPI Studio, GraphQL Harvester (`.graphql` SDL synthesizer), SRI Supply Chain, WebSocket Telemetry, Storage & Tokens, Origin Isolation, Auth Diff Studio, Fraud Shield, JS AST Auditor, OAuth & OIDC, SW & Cache, History & Diff, Compliance & API3, and Defense Surface.
- **MV3 DevTools Network Panel** — Captures non-XHR text/JSON/HTML response bodies via `chrome.devtools.network.onRequestFinished` + `getContent`, forwarding redacted telemetry into `TabSession` and `HarExporter`.
- **Live Runtime Bugs, Errors & HTTP Failures (Category 42)** — Read-only capture of uncaught JS exceptions (`filename:line:col`), unhandled Promise rejections, broken DOM assets & dangling third-party `<script>` loads (`CWE-829`), `console.error` leaks (auto-redacted), and HTTP `4xx`/`5xx`/CORS `status=0` failures.
- **In-Flight Leaks & Entropy Secret Scanning (`LeakDetector` v2)** — Database URIs, private keys, SQL/ORM/framework stack traces, 25+ cloud/AI/CI/webhook tokens (AWS, Stripe, GitHub, GitLab, OpenAI, Anthropic, Hugging Face, Groq, Resend, Linear, PlanetScale, npm, PyPI, Shopify, Square, Mailgun, Slack/Discord webhooks, hardcoded Bearer JWTs), generic high-entropy assigned secrets with placeholder/UUID filtering, debug flags, and internal RFC1918 IP references—with exact `line:column` tracking.
- **Static JS AST & Cross-Chunk Taint Auditing** — Zero-dependency AST parser, deobfuscator, cross-chunk linker, lazy `import()` scanner, surfaced taint findings (`AST_DYNAMIC_EVAL_TAINTED`, `AST_DOM_XSS_UNSANITIZED`, `AST_OPEN_REDIRECT_TAINTED`, `AST_PROTOTYPE_DYNAMIC_KEY`), plus static checks for missing `postMessage` origin checks, Web Storage credential writes, `Math.random()` token usage, nested-quantifier ReDoS regexes, and source-map security `TODO`/`FIXME` comments.
- **Threat Explanations, Stack-Aware Fixes & Verification Steps** — `PlainEnglishTranslator` v2 (30+ tailored rules), `RemediationBlueprint` v2 (stack-aware Next.js / Express / Python / Nginx patches, `P0`–`P3` priority, `verifyFix`), and 8 `SeniorChainReasoner` risk chains.
- **CI/CD & Bug Bounty Export Ecosystem** — Scope-filtered **HAR 1.2** export (credential headers redacted), **HackerOne/Bugcrowd Markdown** reports, and **GitHub Code Scanning SARIF 2.1.0** with `security-severity`, `external/cwe/*` tags, `help.markdown`, FNV-1a `partialFingerprints`, taint `codeFlows`, `fixes`, and `SarifGenerator.buildCiSummary()`.
- **Regression Diffing & CI Gate (`SessionDiffEngine` v2)** — Detects score deltas, dropped security headers (`CSP`, `HSTS`, `XFO`, `XCTO`, `Referrer-Policy`), runtime bug & HTTP `5xx` deltas, leak deltas, GraphQL schema drift, SRI integrity removals/changes, and third-party script/version drift—producing a `FAIL_REGRESSION` | `WARN_DRIFT` | `PASS` verdict.
- **Toolbar Popup Quick Actions** — Live `TIER_1` Signal Lead badge, **`Copy URLs`** (scope-filtered), **`Export HAR 1.2`**, and **`Rescan Tab`**.

---

## System Architecture

```mermaid
flowchart TD
    subgraph Browser ["Web Page Execution"]
        DOM["DOM, Forms & Resource Errors"]
        WIN["Runtime Globals, Errors & Promises"]
        NET["Fetch / XHR / WebSockets / WASM"]
    end

    subgraph ContentPipeline ["Content Scripts"]
        PA["page-analyzer.js (MAIN World, Read-Only)"]
        CS["content.js (Isolated World Bridge)"]
    end

    subgraph ExtensionCore ["Background Service Worker (MV3)"]
        SW["service-worker.js + webRequest"]
        MR["message-router.js"]
        SM["SessionManager + OriginReconAggregator"]
        IDB["IndexedDB (Saved Snapshots) + chrome.storage.session"]
    end

    subgraph Engines ["Passive Analysis Pipeline"]
        FE["FingerprintEngine (207 Signatures)"]
        SEC["SecurityAnalyzer (42 Categories)"]
        AST["JsAstAuditor + CrossChunkLinker"]
        BUG["RuntimeBugAnalyzer + LeakDetector v2"]
        OUT["SarifGenerator / HarExporter / HardeningPack / DiffEngine"]
    end

    subgraph UI ["Underweb Surfaces"]
        POP["Toolbar Popup (Quick Actions)"]
        DEV["MV3 DevTools Panel (Body Capture)"]
        DASH["20-Panel Dashboard & Fix Modal"]
    end

    DOM & WIN & NET --> PA -->|postMessage| CS -->|runtime.sendMessage| MR
    SW --> SM
    DEV -->|DEVTOOLS_BODY_TELEMETRY| MR --> SM <--> IDB
    SM --> FE & SEC & AST & BUG --> OUT
    FE & SEC & OUT --> DASH & POP
```

---

## Repository Structure

```text
Underweb/
├── README.md                  # Project overview & quickstart
├── ARCHITECTURE.md            # System architecture specification
├── CHANGELOG.md               # Release history & milestones
├── CONTRIBUTING.md            # Contribution & signature standards
├── CODE_OF_CONDUCT.md         # Community guidelines
├── SECURITY.md                # Security & passive-only policy
├── manifest.json              # MV3 manifest (Chrome / Edge / Firefox)
├── package.json               # Scripts & version (v1.4.0)
├── LICENSE                    # MIT License
├── bin/underweb-cli.js        # Zero-dependency headless HAR/JSON CI auditor
├── index.html / index.js      # Live Web Playground entry
├── server.js                  # Local static preview server
├── .github/workflows/ci.yml   # Node 18/20/22 CI matrix + builds
├── assets/                    # Icons & branding
├── data/                      # 19 tech packs (207 signatures), templates, demo snapshots
├── dist/                      # Packaged Underweb-Edge.zip & Underweb-Firefox.zip
├── docs/                      # Complete technical specs & module index
│   ├── README.md              # Documentation hub
│   ├── MODULE_INDEX.md        # All 139 src/ files, 42 categories, 20 panels, 26 test files
│   ├── DETECTION_ENGINE.md
│   ├── NETWORK_ENGINE.md
│   ├── GRAPH_ALGORITHMS.md
│   ├── SECURITY_MODEL.md
│   ├── PRIVACY_MODEL.md
│   ├── PROJECT_SPEC.md
│   └── IMPLEMENTATION_PLAN.md
├── scripts/                   # Edge/Firefox packagers, signature validator, icon tools
├── src/                       # 139 modular files across 13 directories
└── tests/                     # 26 *.test.js modules + test-runner.js (1205 assertions)
```

For the full file-by-file breakdown, see [docs/MODULE_INDEX.md](docs/MODULE_INDEX.md) and [docs/README.md](docs/README.md).

---

## Installation & Usage

### Chromium (Chrome, Edge, Brave, Opera)
1. Clone: `git clone https://github.com/amrnath005/Underweb.git && cd Underweb`
2. Open `chrome://extensions/` or `edge://extensions/` and enable **Developer mode**.
3. Click **Load unpacked** and select the `Underweb/` folder.

### Mozilla Firefox (Gecko MV3)
1. Run `npm run build:firefox`.
2. Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on...**.
3. Select `dist/firefox-package/manifest.json` (or `dist/Underweb-Firefox.zip`).

### Scripts & Verification
```bash
npm test                # Runs node tests/test-runner.js (Suites 1–54)
npm run validate        # Validates 207 unique technology signatures
npm run audit -- --help # Headless HAR 1.2 / JSON CI auditor & regression gate
npm run smoke           # Real-browser headless Chromium/Edge DOM smoke check
npm run build:edge      # Builds & validates dist/Underweb-Edge.zip
npm run build:firefox   # Builds & validates dist/Underweb-Firefox.zip
npm run build:all       # Builds both packages sequentially
```

---

## Privacy & Permissions

Underweb is strictly **local-first** and **passive (`STRICT_PASSIVE`)**:
- Zero outbound analytics, telemetry beacons, or cloud API dependencies.
- CSP: `script-src 'self'; object-src 'self'` (no `unsafe-eval`, no inline scripts/handlers).
- All session state stays locally inside `chrome.storage.session` and `IndexedDB`.

| Permission | Technical Rationale |
| :--- | :--- |
| `webRequest` | Passively captures response headers, status codes, protocols, and remote IPs. |
| `cookies` | Audits cookie security attributes (`HttpOnly`, `Secure`, `SameSite`). |
| `storage` | Persists active tab sessions across MV3 service worker restarts. |
| `scripting` | Runs read-only DOM/runtime inspection probes. |
| `tabs` & `activeTab` | Binds captured telemetry to the active tab and dashboard. |
| `<all_urls>` | Enables inspection across sites navigated by the user. |

---

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
Distributed under the **MIT License** (`"license": "MIT"` in [`package.json`](package.json)).
