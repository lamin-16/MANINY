<div align="center">

<img src="assets/banner.svg" alt="MANINY DIGITAL" width="100%"/>

<img src="assets/terminal.svg" alt="MANINY Terminal Demo" width="100%"/>

<br/><br/>

[![Node.js](https://img.shields.io/badge/Node.js-%E2%89%A520-339933?style=for-the-badge&logo=node.js&logoColor=white)](https://nodejs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178c6?style=for-the-badge&logo=typescript&logoColor=white)](https://typescriptlang.org)
[![Tests](https://img.shields.io/badge/Tests-113%20passing-3fb950?style=for-the-badge&logo=checkmarx&logoColor=white)](#test-suite)
[![Version](https://img.shields.io/badge/Version-0.5.0-8b5cf6?style=for-the-badge)](https://github.com/lamin-16/MANINY/releases)
[![Zero deps](https://img.shields.io/badge/Runtime_deps-0-orange?style=for-the-badge)](package.json)
[![License](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)](LICENSE)
[![Termux](https://img.shields.io/badge/Termux-ready-a3e635?style=for-the-badge&logo=android&logoColor=black)](https://termux.dev)

<br/>

**A CLI security scanner, exploit chain correlator, and multi-tool Bug Bounty pipeline** — built in pure TypeScript with zero runtime dependencies. Session-aware · WAF-conscious · httpx-compatible · Runs on any Node.js ≥ 20 environment including Android/Termux.

<br/>

[Quick Start](#quick-start) · [Bug Bounty Mode](#bug-bounty-mode) · [Detection Engine](#detection-engine) · [Architecture](#architecture) · [CLI Reference](#cli-reference)

</div>

---

## Why MANINY?

Most security tools solve one problem. MANINY solves the whole pipeline — from subdomain discovery to a structured, chain-correlated JSON attack report — with a single command.

| Capability | Existing tools | MANINY |
|------------|---------------|--------|
| SQL injection | sqlmap (single tool) | 3 independent methods — error-based, boolean-based, time-based blind |
| XSS | many scanners | Unique-marker reflection + encoding context verification |
| Output | text / XML / HTML | Always-structured JSON — feeds directly into other tools |
| Chain correlation | manual analysis | `hybridChains()` — automatic typed exploit chain detection |
| Multi-tool orchestration | bash scripts | 6-adapter pipeline with scope enforcement and rate limiting |
| Session auth | per-tool config | Cookie jar + Bearer token + custom headers across all stages |
| Mobile/Termux | rarely works | First-class support, zero native modules |
| Zero runtime deps | depends on many | Only `typescript` + `@types/node` as devDeps |

---

## Architecture

```mermaid
flowchart TD
    CLI(["cli.ts — Arg parser · Session builder · Mode dispatch"])

    CLI -->|"--bug-bounty"| BB["modes/bug-bounty.ts\nFull pipeline mode"]
    CLI -->|"standard"| RUN["runner.ts — Standard scan"]

    BB --> REG["orchestrator/tool-registry.ts\nDetects installed tools at runtime"]
    BB --> SCV["orchestrator/scope-validator.ts\nCIDR · wildcard · exclude enforcement"]

    REG --> PIPE["orchestrator/pipeline.ts\n6-stage worker pool"]

    subgraph P1["Stage 1 — Discovery"]
        SF["adapters/subfinder.ts\nSubdomain enumeration"]
    end

    subgraph P2["Stage 2 — Crawl"]
        KA["adapters/katana.ts\nJS-aware spider"]
    end

    subgraph P3["Stage 3 — Scan (parallel)"]
        NU["adapters/nuclei.ts\n9000+ templates"]
        NK["adapters/nikto.ts\nWeb scanner"]
    end

    subgraph P4["Stage 4 — Deep Probe"]
        LP["core/live-probe-runner.ts\nTech fingerprint · JWT · Headers"]
        AP["core/http-auth-session-prober.ts\n3-origin CORS · Cookie flags"]
        DP["core/differential-injection-prober.ts\n6-method injection engine"]
        SP["core/ssrf-prober.ts · subdomain-takeover.ts"]
    end

    subgraph P5["Stage 5 — Intelligence"]
        MS["adapters/metasploit.ts\nModule suggestions from CVE map"]
        BS["adapters/burpsuite.ts\nREST API scan"]
    end

    PIPE --> P1 --> P2 --> P3 --> P4 --> P5

    P5 --> EE["core/elite-attack-engine.ts\nRisk escalation · Reproduction steps"]
    EE --> DD["utils/deduplicator.ts\nuniqueById() — O(n) deterministic"]
    DD --> CV["core/exploit-chain-verifier.ts\nhybridChains() · scoreChain() · OWASP"]

    RUN --> STATIC["Static Stages\nheaders · auth · injection · cors"]
    STATIC --> P4

    CV --> OUT(["JSON → stdout\n--attack-report · --elite-matrix · --top-rank · default"])
```

---

## What's New

### v0.5.0 — Bug Bounty Pipeline

| Module | Description |
|--------|-------------|
| `src/adapters/` | **6 tool adapters**: subfinder · katana · nuclei · nikto · metasploit · burpsuite |
| `src/orchestrator/scope-validator.ts` | CIDR, wildcard, and exclude-list scope enforcement. Refuses to run without `authorization.confirmed: true` |
| `src/orchestrator/tool-registry.ts` | Detects installed tools at runtime — gracefully skips missing ones |
| `src/orchestrator/pipeline.ts` | 6-stage worker pool: discovery → crawl → scan → probe → intelligence → correlate |
| `src/modes/bug-bounty.ts` | Full pipeline entry point with banner, stage log, and scope gate |
| `--bug-bounty` `--scope-file` `--pipeline` `--list-tools` `--init-scope` | 5 new CLI flags |
| `--burp-api-url` `--burp-api-key` | Burp Suite Enterprise/Pro REST API integration |

### v0.4.0 — Active Detection

| Module | Description |
|--------|-------------|
| `core/ssrf-prober.ts` | 8 SSRF payloads × 15 response indicators (AWS/GCP/Azure metadata, private IPs) |
| `core/subdomain-takeover.ts` | 17 service fingerprints: GitHub Pages, S3, Heroku, Vercel, Netlify, Shopify… |
| `.github/workflows/ci.yml` | CI on Node 20 & 22 on every push |
| `.github/workflows/release.yml` | Auto-builds and publishes release archive on `v*` tag |

### v0.3.0 — Detection Engine

| Module | Description |
|--------|-------------|
| `core/differential-injection-prober.ts` | SQL: error-based, boolean-based, time-based blind · XSS unique-marker · path traversal content-proof · open redirect |
| `core/jwt-analyzer.ts` | `alg:none` bypass · weak HMAC · expired token accepted · sensitive payload |
| `core/tech-fingerprinter.ts` | 30+ server/framework/WAF/CDN signatures → version disclosure findings |
| `core/session-manager.ts` | Cookie jar + Bearer token + custom headers, in-memory per scan |
| `core/rate-limiter.ts` | Per-host throttling — polite and WAF-evasion-aware |

---

## Installation

```bash
# Clone
git clone https://github.com/lamin-16/MANINY.git
cd MANINY

# Install devDeps (typescript + @types/node only)
npm install

# Build
npm run build

# Verify — 113 tests
npm test
```

> The `dist/` folder ships **pre-compiled**. `node dist/cli.js` works immediately without build.

---

## Quick Start

```bash
# Standard scan — static + live + differential
node dist/cli.js \
  --allow-hosts "api.example.com" \
  --target-urls "https://api.example.com/v1/users?id=1" \
  --attack-report

# With authenticated session
node dist/cli.js \
  --allow-hosts "app.example.com" \
  --target-urls "https://app.example.com/dashboard?ref=1" \
  --cookie "session=abc123" \
  --bearer-token "eyJhbGci..." \
  --attack-report

# Bug Bounty full pipeline
node dist/cli.js \
  --bug-bounty \
  --scope-file scope.json \
  --pipeline full \
  --attack-report
```

---

## CLI Reference

```
MANINY DIGITAL v0.5.0 — Elite Offensive Security CLI

Usage:
  maniny --allow-hosts <hosts> --target-urls <urls> [flags]
  httpx -l targets.txt -json | maniny --allow-hosts "*.example.com" --from-httpx-pipe --attack-report

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
REQUIRED (or --from-httpx-pipe):
  --allow-hosts <hosts>          Comma-separated allow-list of target hostnames.
                                 Wildcard: *.example.com   Catch-all: *
  --target-urls <urls>           Comma-separated list of target URLs.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
OUTPUT  (choose one — default: summary + findings + chains):
  --attack-report                Full JSON: all sections including agents, compliance, techFingerprints.
  --top-exploitability-rank      Sorted array of verified_exploitable findings (max 20).
  --elite-matrix                 hybridChains[] with scores and reproduction steps.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SESSION & AUTH:
  --cookie "name=value"          Session cookie — repeatable.
  --bearer-token <token>         Authorization: Bearer <token>.
  --header "Name: Value"         Custom request header — repeatable.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ACTIVE DETECTION:
  --check-ssrf                   Enable SSRF via parameter injection (8 payloads × 15 indicators).
  --check-takeover               Enable subdomain takeover fingerprinting (17 services).

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
PERFORMANCE:
  --concurrency <n>              Parallel URL probes (default: 3, max: 20).
  --rate-limit <ms>              Per-host delay between requests (default: 300).
  --timeout <ms>                 Per-request timeout (default: 7000).

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
INTEGRATION:
  --from-httpx-pipe              Read httpx NDJSON from stdin.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
BUG BOUNTY MODE:
  --bug-bounty                   Activate full multi-tool pipeline.
  --scope-file <path>            Path to your JSON scope file (required with --bug-bounty).
  --pipeline <mode>              full | light | discovery-only | scan-only  (default: full).
  --burp-api-url <url>           Burp Suite Enterprise/Pro REST API base URL.
  --burp-api-key <key>           Burp REST API authentication key.
  --list-tools                   Print detected tool versions and availability, then exit.
  --init-scope                   Print a scope file template to stdout, then exit.

  -h, --help                     Print this help.
```

---

## Bug Bounty Mode

### Step 1 — Generate scope file

```bash
node dist/cli.js --allow-hosts x --target-urls http://x --init-scope > scope.json
```

Edit `scope.json`:

```json
{
  "program": "HackerOne — example.com",
  "platform": "HackerOne",
  "authorization": {
    "confirmed": true,
    "authorizedBy": "Example Corp Security Team",
    "date": "2026-11-28",
    "reference": "https://hackerone.com/example"
  },
  "scope": {
    "includes": ["*.example.com", "api.example.com", "10.0.1.0/24"],
    "excludes": ["legacy.example.com", "admin.example.com"]
  },
  "constraints": {
    "rateLimitRps": 10,
    "noDos": true,
    "noDataExfil": true
  }
}
```

> **The tool refuses to run if `authorization.confirmed` is not `true`.** This is enforced at runtime — not an optional check.

### Step 2 — Check available tools

```bash
node dist/cli.js --allow-hosts x --target-urls http://x \
  --bug-bounty --scope-file scope.json --list-tools
```

```json
{
  "tools": [
    { "name": "subfinder",  "available": true,  "version": "v2.6.3",  "installCmd": "go install ..." },
    { "name": "katana",     "available": true,  "version": "v1.1.0",  "installCmd": "go install ..." },
    { "name": "nuclei",     "available": true,  "version": "v3.2.0",  "installCmd": "go install ..." },
    { "name": "nikto",      "available": false, "version": null,      "installCmd": "pkg install perl ..." },
    { "name": "metasploit", "available": false, "version": null,      "installCmd": "pkg install ruby ..." },
    { "name": "burpsuite",  "available": false, "version": null,      "installCmd": "portswigger.net/burp" }
  ]
}
```

### Step 3 — Run

```bash
# Full pipeline — all 6 stages
node dist/cli.js \
  --bug-bounty \
  --scope-file scope.json \
  --pipeline full \
  --cookie "session=YOUR_TOKEN" \
  --rate-limit 300 \
  --attack-report | tee report.json

# Light — no nikto, no metasploit
node dist/cli.js --bug-bounty --scope-file scope.json --pipeline light --attack-report

# Discovery only — subfinder + katana, no probing
node dist/cli.js --bug-bounty --scope-file scope.json --pipeline discovery-only

# Scan only — skip discovery, run nuclei + maniny on seeds
node dist/cli.js \
  --bug-bounty --scope-file scope.json --pipeline scan-only \
  --target-urls "https://api.example.com,https://app.example.com"
```

### Pipeline Stages

```
Stage 1  Discovery   subfinder  → subdomains → scope filter
Stage 2  Crawl       katana     → endpoints  → scope filter
Stage 3  Scan        nuclei     → CVE templates (parallel with nikto)
         Scan        nikto      → web vulnerabilities
Stage 4  Probe       maniny     → 6-method injection + SSRF + takeover
Stage 5  Intelligence metasploit → module suggestions from tech fingerprints
         Intelligence burpsuite  → REST API active scan (if configured)
Stage 6  Correlate   hybridChains + OWASP + topRank → PipelineResult JSON
```

### With Burp Suite Enterprise

```bash
node dist/cli.js \
  --bug-bounty \
  --scope-file scope.json \
  --pipeline full \
  --burp-api-url "http://burp-enterprise:8080" \
  --burp-api-key "YOUR_API_KEY" \
  --attack-report
```

---

## Detection Engine

### SQL Injection — 3 Independent Methods

| Method | Payload | Signal | Confidence |
|--------|---------|--------|------------|
| **Error-based** | `'` `' OR ''='` | 40+ DB error patterns in body | Very High |
| **Boolean-based** | `' AND '1'='1` vs `' AND '1'='2` | Body length delta > 150 bytes | High |
| **Time-based blind** | `'; SLEEP(3)--` `'; WAITFOR DELAY '0:0:3'--` | Response time > baseline + 2500ms | High |

Covered databases: MySQL · PostgreSQL · MSSQL · Oracle · SQLite · ODBC

All three methods produce `status: "verified_exploitable"` with concrete evidence in the finding.

### XSS Reflection

```
Marker   : mnn<8-char random>  — unique per parameter per scan
Payloads : <mnnXXXX>  ·  "><mnnXXXX>  ·  '><mnnXXXX>  ·  mnnXXXX"><img src=x>
Check    : marker in body unencoded  AND  NOT as &lt;mnnXXXX&gt;
Guard    : Content-Type must be text/html or text/plain
Evidence : exact payload + unencoded marker position
```

### Path Traversal

```
Payloads : ../../../etc/passwd
           ..%2f..%2f..%2fetc%2fpasswd
           ..%252f..%252fetc%252fpasswd  (double-encoded)
           ..\..\..\windows\win.ini

Linux confirmed : body contains 'root:x:0:0'  or  '/bin/bash'
Windows confirmed: body contains '[boot loader]'  or  'for 16-bit app'
```

### SSRF

```
Payloads : http://169.254.169.254/latest/meta-data/   (AWS IMDSv1)
           http://metadata.google.internal/            (GCP)
           http://100.100.100.200/latest/meta-data/    (Alibaba)
           http://169.254.169.254/metadata/instance    (Azure)
           http://localhost/  · http://127.0.0.1/  · http://0.0.0.0/

Indicators (15): ami-id · instance-id · local-ipv4 · computeMetadata ·
                 AccessKeyId · SecretAccessKey · 10.x.x.x · 192.168.x.x
```

### Subdomain Takeover — 17 Services

GitHub Pages · AWS S3 · CloudFront · Heroku · Netlify · Vercel · Shopify · Ghost · Tumblr · WordPress.com · Zendesk · Fastly · Azure · Unbounce · Cargo · Fly.io · Render

### JWT Weakness Analysis

| Weakness | Severity | Detection |
|----------|----------|-----------|
| `alg: "none"` signature bypass | **Critical** | Header regex on base64url-decoded header |
| Symmetric algorithm (HS256/384/512) | Medium | Algorithm allow-list check |
| Expired token accepted (`exp` elapsed) | **High** | `exp < Date.now()/1000` |
| Sensitive claim in payload | **High** | Key name pattern match |

JWTs extracted from: `Authorization: Bearer <token>` header · `ey...` pattern in response body.

### Technology Fingerprinting — 30+ Signatures

| Category | Detected |
|----------|---------|
| Server | Nginx · Apache · IIS · Lighttpd · OpenResty · Caddy · Gunicorn · Kestrel · Tomcat |
| Language | PHP (with version) · ASP.NET · Mono |
| Framework | Express.js · Next.js · WordPress · Drupal · Shopify · Joomla · Magento · Laravel · Django |
| CDN | Cloudflare · CloudFront · Fastly · Akamai · Varnish |
| WAF | Sucuri · Imperva/Incapsula · ModSecurity · Fastly WAF · body-pattern detection |

Version → `low` finding. WAF → `info` finding + time-based SQL disabled downstream.

### CORS Multi-Vector

```
Tests 3 origins :  https://evil.maniny-probe.example
                   null                               ← sandbox iframe bypass
                   https://evil.example.com           ← typosquatting variant

For each origin :  ACAO reflects sent origin?
                   ACAC: true?
                   Vary: Origin present?

Exploitable (critical) :  ACAO = attacker + ACAC = true
Wildcard (high)        :  ACAO = * + ACAC = true
Missing Vary (low)     :  ACAO set but Vary: Origin absent
```

---

## hybridChains Algorithm

Findings are grouped by host. Within each group, typed chain rules detect cross-finding attack paths:

| Chain type | Group A | Group B |
|------------|---------|---------|
| `cors_to_csrf` | cors | auth, csrf |
| `cors_to_csrf` | cors | headers, auth |
| `inject_to_rce` | injection | injection, auth |
| `auth_bypass_to_data` | auth | injection, cors, headers |
| `mixed` | *(fallback: ≥ 2 critical/high findings on same host)* |

**Scoring formula:**

```
score = anchor + Σ( additionalᵢ × 0.25ⁱ ) + chainBonus

  anchor     = highest exploitability finding  (0–100)
  decay      = 0.25 per additional finding (diminishing returns)
  chainBonus = +10 for specific types  /  0 for mixed
  cap        = 100
```

---

## Integrations

### httpx pipeline

```bash
# Discovery → live hosts → MANINY
subfinder -d example.com -silent | \
  httpx -json -silent | \
  maniny --allow-hosts "*.example.com" \
         --from-httpx-pipe \
         --cookie "session=abc" \
         --attack-report | tee report.json

# Specific scope
httpx -l targets.txt -json | \
  maniny --allow-hosts "*.example.com" \
         --from-httpx-pipe \
         --elite-matrix
```

### Full recon pipeline

```bash
# 1. Enumerate
subfinder -d example.com -silent > subdomains.txt

# 2. Probe live
cat subdomains.txt | httpx -json -silent > live.jsonl

# 3. MANINY deep analysis
cat live.jsonl | maniny \
  --allow-hosts "*.example.com" \
  --from-httpx-pipe \
  --cookie "session=$SESSION" \
  --check-ssrf \
  --check-takeover \
  --attack-report > final-report.json
```

---

## Module Reference

```
src/
├── types.ts                          All shared interfaces and type aliases
├── cli.ts                            CLI entry — arg parsing, session, mode dispatch
├── runner.ts                         Standard scan orchestrator
│
├── utils/
│   ├── host-validator.ts             isHostAllowed · filterAllowedUrls · parseAllowedHosts
│   ├── deduplicator.ts               uniqueById (DJB2-XOR, O(n)) · generateFindingId · generateScanId
│   ├── http-client.ts                fetchUrl — async HTTP/HTTPS, timeout, redirect, session headers
│   └── json-output.ts                printJson · warn · errorOut · 4 format selectors
│
├── core/
│   ├── session-manager.ts            Cookie jar + Bearer + custom headers. In-memory, never on disk.
│   ├── rate-limiter.ts               Per-host throttle. Default 300ms. Set 0 for unrestricted.
│   ├── tech-fingerprinter.ts         30+ signatures. Version disclosure + WAF-detected findings.
│   ├── jwt-analyzer.ts               Extracts from headers/body. alg:none · expired · sensitive.
│   ├── live-probe-runner.ts          HEAD→GET + tech fingerprint + JWT analysis.
│   ├── http-auth-session-prober.ts   3-origin CORS + cookie attribute flags + Vary check.
│   ├── differential-injection-prober.ts  6 detection methods. All verified findings.
│   ├── ssrf-prober.ts                8 SSRF payloads × 15 indicators per parameter.
│   ├── subdomain-takeover.ts         17 service fingerprints.
│   ├── elite-attack-engine.ts        Risk escalation + reproduction matrix.
│   └── exploit-chain-verifier.ts     hybridChains · scoreChain · OWASP · agents · summary.
│
├── adapters/
│   ├── adapter-base.ts               ToolAdapter interface · runProcess · parseNdjson
│   ├── subfinder.ts                  Subdomain enumeration → scope-filtered targets
│   ├── katana.ts                     JS-aware crawler → endpoint discovery
│   ├── nuclei.ts                     Template scanner → structured Finding[]
│   ├── nikto.ts                      Web scanner → parsed Finding[]
│   ├── metasploit.ts                 CVE-to-module map + msfconsole search
│   └── burpsuite.ts                  Enterprise/Pro REST API → scan lifecycle → Finding[]
│
├── orchestrator/
│   ├── scope-validator.ts            CIDR · wildcard · exclude-list enforcement
│   ├── tool-registry.ts              Runtime tool detection → ToolInfo[]
│   ├── pipeline.ts                   6-stage worker pool with stage status tracking
│   └── report-merger.ts             Merges all tool outputs into one AttackReport
│
└── modes/
    └── bug-bounty.ts                Full pipeline entry — scope gate · banner · stage log
```

---

## Test Suite

```bash
npm test
# npm run build
# && node scripts/smoke-test.mjs         28 tests
# && node scripts/test-hybrid-chains.mjs 26 tests
# && node scripts/test-new-modules.mjs   30 tests
# && node scripts/test-bug-bounty.mjs    29 tests
#                                      ─────────
#                               Total  113 tests · 0 failed
```

| Suite | Coverage |
|-------|---------|
| `smoke-test` | Utility imports · host validator · all 4 CLI output modes · static stages |
| `test-hybrid-chains` | hybridChains behaviour · chain type detection · scoreChain formula · compliance · summary |
| `test-new-modules` | SessionManager · RateLimiter · TechFingerprinter · JWT Analyzer · CLI flags |
| `test-bug-bounty` | ScopeValidator (CIDR · wildcard · excludes) · ToolRegistry · all 6 adapters offline · Metasploit CVE map · Bug Bounty CLI flags |

---

## Termux Quick Start

```bash
# 1. Install Node.js
pkg update && pkg install nodejs

# 2. Grant storage access
termux-setup-storage

# 3. Extract the latest release
cp ~/storage/downloads/MANINY-v0.5.0.zip ~/
cd ~ && unzip -o MANINY-v0.5.0.zip && cd MANINY

# 4. Install devDeps + build
npm install && npm run build

# 5. Test
npm test

# 6. Run
node dist/cli.js \
  --allow-hosts "target.example.com" \
  --target-urls "https://target.example.com/api/v1/users?id=1" \
  --cookie "session=TOKEN" \
  --bearer-token "eyJ..." \
  --check-ssrf --check-takeover \
  --attack-report | tee report.json
```

### Install Go tools in Termux

```bash
pkg install golang

go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install    github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# Update nuclei templates
nuclei -update-templates
```

---

## Responsible Use

> **MANINY DIGITAL is an authorised-access-only security tool.**

- Run **only** against systems you own or have **explicit written permission** to test.
- Bug Bounty mode **enforces authorization at runtime** — the tool refuses to execute without `authorization.confirmed: true` in the scope file.
- Differential injection sends **non-destructive** probe payloads only. No `INSERT`, `UPDATE`, or `DELETE` statements.
- SSRF payloads target metadata endpoints — do not use against production systems where metadata access would cause data exposure.
- Inform the target system owner before running active probes.
- Results are for professional security reporting purposes only.

---

## License

MIT © 2026 MANINY DIGITAL — see [LICENSE](LICENSE).

---

<div align="center">

**Built in TypeScript · Zero runtime dependencies · Node.js ≥ 20 · Termux-ready**

`SQL injection` · `XSS` · `Path traversal` · `SSRF` · `JWT analysis`  
`CORS` · `Tech fingerprinting` · `Subdomain takeover` · `Hybrid chain correlation`  
`subfinder` · `katana` · `nuclei` · `nikto` · `metasploit` · `Burp Suite`

<br/>

[⬆ Back to top](#)

</div>
