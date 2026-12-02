<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0d1117,50:1f6feb,100:a371f7&height=220&section=header&text=MANINY&fontSize=90&fontColor=ffffff&animation=fadeIn&fontAlignY=35&desc=Elite%20Offensive%20Security%20CLI" width="100%"/>

<img src="https://raw.githubusercontent.com/lamin-16/MANINY/main/assets/hacker.svg" width="180" alt="MANINY Hacker"/>

<h1>MANINY DIGITAL</h1>

### ⚜️ Elite Offensive Security · Bug Bounty Pipeline · AI Agent

</div>

---
<div align="center">

<img src="https://img.shields.io/github/stars/lamin-16/MANINY?style=for-the-badge&logo=github&color=gold&labelColor=0d1117" />
<img src="https://img.shields.io/badge/License-MIT-a371f7?style=for-the-badge&labelColor=0d1117" />
<img src="https://img.shields.io/badge/TypeScript-100%25-3178c6?style=for-the-badge&logo=typescript&logoColor=white&labelColor=0d1117" />
<img src="https://img.shields.io/badge/Node.js-%E2%89%A5_20-339933?style=for-the-badge&logo=nodedotjs&logoColor=white&labelColor=0d1117" />
<img src="https://img.shields.io/badge/Zero-Runtime_Deps-00ff88?style=for-the-badge&labelColor=0d1117" />
<img src="https://img.shields.io/badge/Termux-Ready-ff6b35?style=for-the-badge&logo=android&logoColor=white&labelColor=0d1117" />

</div>

---
<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=700&size=22&pause=1000&color=A371F7&center=true&vCenter=true&width=800&lines=Discover+%E2%86%92+Crawl+%E2%86%92+Scan+%E2%86%92+Probe+%E2%86%92+Correlate;SQL+%C2%B7+XSS+%C2%B7+SSRF+%C2%B7+JWT+%C2%B7+CORS+%C2%B7+Takeover;LLM-Driven+Autonomous+Agent;Termux-Native" />

</div>

---


---

<div align="center">

## 🚀 What's New in v0.6.0 (The AI & API Update)

| Feature | Description |
|:---|:---|
| **Plugin System** | Extensible architecture with hooks for payload mutation, request injection, and custom finding analysis. |
| **WAF Evasion** | Dynamic payload obfuscation based on detected WAF (Cloudflare, ModSecurity, Sucuri). |
| **OpenAPI Fuzzing** | Auto-import Swagger/OpenAPI JSON specs and scan every API endpoint automatically. |
| **Web Dashboard** | Zero-dependency, dark-mode local dashboard. Visualizes attack surface and displays generated Safe PoCs. |
| **Safe PoC Generator** | Automatically generates harmless cURL commands to prove SQLi, XSS, and CORS without data exfiltration. |

</div>

---


---

<div align="center">

## 🏆 v0.8.0 — The Elite Engine

| Engine | What It Does |
|:---|:---|
| **Behavioral Differential** | Learns baseline from 7 samples, detects anomalies via z-scores |
| **Attack State Machine** | Builds multi-step paths via capability graph (BFS + derivations) |
| **HTTP Request Smuggling** | Raw TCP probing for CL.TE / TE.CL / TE.TE differentials |
| **Kill-Chain Synthesizer** | Auto-generates deployable HTML/bash PoCs per finding combo |
| **Dual-Session IDOR** | Compares User vs Admin responses for privilege escalation |
| **Safe PoC Generator** | Zero-impact cURL proof commands (no data exfiltration) |
| **Interactive Attack Graph** | SVG visualization with hybridChain edges |
| **WAF Evasion** | Plugin-based payload mutations for 5 WAF families |
| **OpenAPI Fuzzer** | Parses Swagger/OpenAPI 2/3, scans every endpoint |
| **Plugin System** | User plugins from ~/.maniny/plugins/*.js |

</div>

---

## 🎯 Why MANINY

| Capability | Traditional | MANINY |
|:---|:---|:---|
| SQL Injection | sqlmap | **3 methods** (error / boolean / time) |
| XSS | many scanners | **Unique marker + encoding check** |
| Output | text / XML | **Always-structured JSON** |
| Chain correlation | manual | **hybridChains()** auto-typed |
| Orchestration | bash | **6-adapter pipeline** |
| Termux | rarely works | **First-class** |
| AI Agent | ❌ | **✅ LLM-driven loop** |
| Persistent sessions | ❌ | **✅ SQLite resume** |

---

## 🧠 AI Agent Architecture

```mermaid
flowchart TB
  S([Seed]) --> L{{AgentLoop}}
  L --> P[Planner]
  P --> D{Decision}
  D -->|viable| SF[Safety Net]
  D -->|none| SF
  SF --> TD[Tool Dispatcher]
  TD --> SUB[subfinder]
  TD --> NUC[nuclei]
  SUB --> M[(AgentMemory)]
  NUC --> M
  M --> AGG[Aggregator]
  AGG --> PRI[Prioritizer]
  PRI --> P
  L --> DONE([Finalize])
  DONE --> OUT([JSON Report])
  style L fill:#a371f7,color:#fff
  style P fill:#1f6feb,color:#fff
  style SF fill:#ef4444,color:#fff
  style M fill:#10b981,color:#fff
  style PRI fill:#8b5cf6,color:#fff
  style DONE fill:#22c55e,color:#fff
```

---

## 📦 Module Map

| `src/agent/` | Role |
|:---|:---|
| `llm-client.ts` | SSE streaming LLM |
| `planner.ts` | Strategy planning |
| `decision-engine.ts` | Action filtering |
| `safety-net.ts` | Finalize + emergency override |
| `adapters-bridge.ts` | subfinder / nuclei |
| `aggregator.ts` | 25K → groups |
| `prioritizer.ts` | Keyword scoring |
| `memory.ts` | Session load + context |
| `persistent-store.ts` | SQLite store |
| `agent-loop.ts` | Main loop |

---

## 🚀 Quick Start

```bash
git clone https://github.com/lamin-16/MANINY.git
cd MANINY && npm install && npm run build

# AI Agent with Ollama (zero API keys)
export MANINY_LLM_PROVIDER=ollama
export MANINY_LLM_BASE_URL=http://127.0.0.1:11434/v1
export MANINY_LLM_MODEL=qwen2.5:3b

node dist/cli.js --agent-mode \
  --agent-session myrun \
  --allow-hosts "*.example.com" \
  --target-urls example.com \
  --agent-max-iterations 10
```

---

## 🎨 Agent Modes

| Mode | LLM | Use Case | Time |
|:---:|:---:|:---|:---:|
| Standard | ❌ | Single URL scan | 30s |
| Bug Bounty | ❌ | 6-stage pipeline | 5-30min |
| Agent (Mock) | ❌ | Test logic offline | 1-3min |
| Agent (Ollama) | ✅ | Free autonomous | 5-20min |
| Agent (Cloud) | ✅ | Fast + accurate | 1-5min |

---

## 🛡️ Authorization Gate

> MANINY refuses to run without `authorization.confirmed: true` in scope file.

```json
{
  "authorization": {
    "confirmed": true,
    "authorizedBy": "Example Corp"
  }
}
```

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:a371f7,50:1f6feb,100:0d1117&height=120&section=footer" width="100%"/>

**MIT © 2026 MANINY DIGITAL**

</div>

---

## 🕸️ Detection Engine

```mermaid
mindmap
  root((MANINY))
    Injection
      SQL Error Based
      SQL Boolean Based
      SQL Time Blind
      XSS Reflection
      Path Traversal
      Open Redirect
    Network
      SSRF 8x15 Indicators
      CORS 3 Origins
      Subdomain Takeover 17
      JWT 4 Checks
    Recon
      Subfinder
      Katana Crawler
      Tech Fingerprint 30plus
    AI Agent
      Planner
      Safety Net
      Prioritizer
      SQLite Memory
    Report
      hybridChains
      OWASP Map
      Elite Matrix
```

---
## 🏅 Feature Badges

<div align="center">

<img src="https://img.shields.io/badge/SQL-3_Methods-ef4444?style=for-the-badge&labelColor=0d1117" />
<img src="https://img.shields.io/badge/XSS-Marker_Verified-f59e0b?style=for-the-badge&labelColor=0d1117" />
<img src="https://img.shields.io/badge/SSRF-8x15_Indicators-a371f7?style=for-the-badge&labelColor=0d1117" />
<img src="https://img.shields.io/badge/JWT-4_Checks-06b6d4?style=for-the-badge&labelColor=0d1117" />
<img src="https://img.shields.io/badge/Takeover-17_Services-ec4899?style=for-the-badge&labelColor=0d1117" />
<img src="https://img.shields.io/badge/CORS-3_Origins-10b981?style=for-the-badge&labelColor=0d1117" />

</div>

---
## 📊 Repository Activity

<div align="center">

<img src="https://github-readme-stats.vercel.app/api?username=lamin-16&show_icons=true&theme=tokyonight&hide_border=true&bg_color=0d1117&title_color=a371f7&icon_color=1f6feb" height="165"/>
<img src="https://streak-stats.demolab.com/?user=lamin-16&theme=tokyonight&hide_border=true&background=0d1117&stroke=a371f7&ring=1f6feb&fire=ef4444" height="165"/>

<br/>

<img src="https://github-readme-activity-graph.vercel.app/graph?username=lamin-16&theme=tokyo-night&hide_border=true&bg_color=0d1117&color=a371f7&line=1f6feb&point=ef4444&area=true" width="95%"/>

</div>

---
## 🌟 Roadmap

```mermaid
gantt
    title MANINY Development Timeline
    dateFormat YYYY-MM-DD
    section Core
    Detection Engine    :done, 2026-11-01, 2026-11-15
    Active Detection    :done, 2026-11-15, 2026-11-25
    Bug Bounty Pipeline :done, 2026-11-25, 2026-11-28
    section AI Agent
    Agent Core          :done, 2026-11-28, 2026-11-29
    Prioritizer         :done, 2026-11-29, 2026-11-29
    Safety Net          :done, 2026-11-29, 2026-11-30
    Persistent Sessions :done, 2026-11-29, 2026-11-30
    section Future
    Tool Result Compression :active, 2026-12-01, 2026-12-10
    Multi Agent         : 2026-12-10, 2026-12-20
    Web Dashboard       : 2026-12-20, 2026-12-30
```

---
## 💻 Compatibility

| Platform | Status | Notes |
|:---|:---:|:---|
| Linux (Ubuntu / Debian / Arch) | ✅ | Best performance |
| Kali Linux | ✅ | Full tooling pre-installed |
| macOS | ✅ | Works with Homebrew tools |
| Termux (Android) | ✅ | First-class — hack from phone |
| WSL2 (Windows) | ✅ | Native Linux path |
| Windows (native) | ⚠️ | subfinder/nuclei need manual setup |

Minimum: Node.js ≥ 20. Some scanners (subfinder, nuclei) are Go binaries installed separately.

---



## 🕸️ Interactive Attack Graph

<div align="center">
  <img src="assets/attack-map.svg" alt="MANINY Attack Map" width="100%"/>
  <br/>
  <i>Visualize attack chains, correlated findings, and Safe PoCs in the zero-dependency Web Dashboard.</i>
</div>

---


<div align="center">

### 💜 Built with passion · Secured by design

**MIT © 2026 MANINY DIGITAL**

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:a371f7,50:1f6feb,100:0d1117&height=120&section=footer" width="100%"/>

</div>
