<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0d1117,50:a371f7,100:1f6feb&height=200&section=header&text=MANINY&fontSize=90&fontColor=ffffff&animation=fadeIn&fontAlignY=35&desc=Elite%20Offensive%20Security%20Engine&descAlign=50&descAlignY=55" width="100%"/>

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=700&size=20&pause=1000&color=A371F7&center=true&vCenter=true&width=900&lines=Behavioral+Differential+Engine+%7C+Attack+State+Machine;HTTP+Request+Smuggling+%7C+Dual-Session+IDOR;Zero-Dependency+%7C+Termux-Native+%7C+Open+Source" />

<br/>

![GitHub Stars](https://img.shields.io/github/stars/lamin-16/MANINY?style=for-the-badge&labelColor=0d1117&color=a371f7)
![Release](https://img.shields.io/github/v/release/lamin-16/MANINY?style=for-the-badge&labelColor=0d1117&color=a371f7)
![License](https://img.shields.io/badge/license-MIT-a371f7?style=for-the-badge&labelColor=0d1117)
![TypeScript](https://img.shields.io/badge/100%25-TypeScript-3178c6?style=for-the-badge&labelColor=0d1117&logo=typescript&logoColor=white)
![Zero Deps](https://img.shields.io/badge/Runtime_Deps-ZERO-00c853?style=for-the-badge&labelColor=0d1117)
![Termux Ready](https://img.shields.io/badge/Termux-First--Class-00e676?style=for-the-badge&labelColor=0d1117&logo=android&logoColor=white)

### MANINY DIGITAL
**⚜️ Elite Offensive Security · Bug Bounty Pipeline · AI Agent**

*AI-driven pentesting CLI — LLM planner, subfinder→nuclei, SQLi / XSS / SSRF / JWT, resumable sessions.*
*Cross-platform (Linux / macOS / Termux) · TypeScript · Zero Runtime Dependencies*

<img src="https://raw.githubusercontent.com/lamin-16/MANINY/main/assets/hacker.svg" width="150"/>

</div>

---

> 🧠 **MANINY doesn't throw payloads and hope.** It learns your target's baseline, derives attack paths through a capability graph, chains an LLM-driven agent loop on top of `subfinder` + `nuclei`, and synthesizes a safe, deployable PoC for every finding — from a single zero-dependency TypeScript binary that runs natively in your pocket.

## 📚 Table of Contents

- [🎯 Why MANINY](#-why-maniny)
- [🚀 What's New in v0.6.0](#-whats-new-in-v060)
- [🏆 The 10 Elite Engines — v0.8.0](#-the-10-elite-engines--v080)
- [🕸️ System Architecture](#-system-architecture)
- [🤖 AI Agent Architecture](#-ai-agent-architecture)
- [⚡ Quick Start](#-quick-start)
- [🛡️ Authorization Gate](#-authorization-gate)
- [⚖️ Responsible Use](#-responsible-use)
- [🗺️ Roadmap](#-roadmap)
- [💻 Compatibility](#-compatibility)
- [📜 License](#-license)

<div align="center">
<img src="https://raw.githubusercontent.com/lamin-16/MANINY/main/assets/attack-map.svg" width="90%"/>
<br/><sub>Visualize attack chains, correlated findings, and Safe PoCs in the zero-dependency Web Dashboard.</sub>
</div>

---

## 🎯 Why MANINY

| Capability | 🐌 Traditional Tools | ⚡ MANINY |
|---|---|---|
| SQL Injection | `sqlmap`-style, single method | 3 methods — error / boolean / time-based |
| XSS | Generic payload lists | Unique marker + encoding verification |
| Attack Paths | Manual chaining, in your head | `hybridChains()` — auto-typed, graph-derived |
| WAF Bypass | Static payload lists | Plugin-based mutation across 5 WAF families |
| IDOR | Manual token swapping | Dual-session diff — automatic, every request |
| API Fuzzing | Hand-written endpoint lists | Full OpenAPI 2/3 ingestion |
| Output | Text / XML | Always-structured JSON |
| Orchestration | Bash scripts | 6-adapter pipeline |
| Termux | Rarely works | First-class |
| AI Agent | ❌ | ✅ LLM-driven loop (Ollama or Cloud) |
| Persistent Sessions | ❌ | ✅ SQLite resume |
| PoC Generation | Manual write-up at 2 AM | Auto-synthesized, zero-impact PoC |

## 🚀 What's New in v0.6.0

| Feature | Description |
|---|---|
| Plugin System | Extensible hooks for payload mutation, request injection, custom finding analysis |
| WAF Evasion | Dynamic payload obfuscation based on detected WAF (Cloudflare, ModSecurity, Sucuri) |
| OpenAPI Fuzzing | Auto-imports Swagger/OpenAPI specs, scans every endpoint automatically |
| Web Dashboard | Zero-dependency, dark-mode local dashboard — visualizes attack surface + Safe PoCs |
| Safe PoC Generator | Harmless cURL commands proving SQLi / XSS / CORS, no data exfiltration |

## 🏆 The 10 Elite Engines — v0.8.0

```mermaid
mindmap
  root((MANINY<br/>10 Elite Engines))
    Cognitive
      Behavioral Differential
      Attack State Machine
    Analytical
      Dual-Session IDOR
      OpenAPI Fuzzer
    Protocol
      HTTP Request Smuggling
    Offensive
      Kill-Chain Synthesizer
      WAF Evasion
    Orchestration
      Safe PoC Generator
      Interactive Attack Graph
      Plugin System
```

| # | Engine | Category | Description |
|---|---|---|---|
| 01 | Behavioral Differential | Cognitive | Learns a baseline from 7 samples, flags anomalies via z-scores |
| 02 | Attack State Machine | Cognitive | Multi-step paths via capability graph — BFS + derivations |
| 03 | HTTP Request Smuggling | Protocol | Raw TCP probing for CL.TE / TE.CL / TE.TE differentials |
| 04 | Kill-Chain Synthesizer | Offensive | Auto-generates deployable HTML/Bash PoCs per finding combo |
| 05 | Dual-Session IDOR | Analytical | Diffs User vs Admin responses to surface privilege escalation |
| 06 | Safe PoC Generator | Orchestration | Zero-impact cURL proof commands — no data exfiltration |
| 07 | Interactive Attack Graph | Orchestration | SVG visualization with hybrid chain edges |
| 08 | WAF Evasion | Offensive | Plugin-based payload mutation for 5 WAF families |
| 09 | OpenAPI Fuzzer | Analytical | Parses Swagger/OpenAPI 2/3, scans every endpoint |
| 10 | Plugin System | Orchestration | User plugins from `~/.maniny/plugins/*.js` |

## 🕸️ System Architecture

```mermaid
flowchart TB
    CLI[💻 CLI Input] --> GATE{🛡️ Authorization Gate}
    GATE -->|confirmed: true| SF[Subfinder]
    GATE -.->|confirmed: false| HALT[⛔ Halt — No Packet Fired]

    subgraph PIPELINE[🔍 Scan Pipeline]
        SF --> PR[Probes]
        PR --> OA[OpenAPI Import]
    end

    PIPELINE --> BDE[🧠 Behavioral Differential]
    BDE --> FIND[📊 Findings]

    FIND --> IDOR[Dual-Session IDOR]
    FIND --> ASM[Attack State Machine]
    FIND --> KCS[Kill-Chain Synthesizer]
    FIND --> WAF[WAF Evasion]

    IDOR --> DASH[🖥️ Web Dashboard]
    ASM --> DASH
    KCS --> DASH
    WAF --> DASH
```

## 🤖 AI Agent Architecture

```mermaid
flowchart LR
    CLI[💻 node dist/cli.js --agent-mode] --> LOOP[🔁 agent-loop.ts]
    LOOP --> PLAN[🧭 planner.ts]
    PLAN --> DEC{⚖️ decision-engine.ts}
    DEC --> BRIDGE[🌉 adapters-bridge.ts]
    BRIDGE --> SF[subfinder]
    BRIDGE --> NU[nuclei]
    SF --> AGG[📥 aggregator.ts]
    NU --> AGG
    AGG --> PRI[🎯 prioritizer.ts]
    PRI --> DEC
    DEC --> SAFE[🛑 safety-net.ts]
    SAFE --> LOOP
    LOOP <--> MEM[🧠 memory.ts]
    MEM <--> STORE[(💾 persistent-store.ts)]
    LOOP --> LLMC[🤖 llm-client.ts]
```

| File | Role |
|---|---|
| `llm-client.ts` | SSE-streaming LLM client |
| `planner.ts` | Strategy planning |
| `decision-engine.ts` | Action filtering |
| `safety-net.ts` | Finalize + emergency override |
| `adapters-bridge.ts` | `subfinder` / `nuclei` bridge |
| `aggregator.ts` | 25K+ findings → groups |
| `prioritizer.ts` | Keyword-based scoring |
| `memory.ts` | Session load + context |
| `persistent-store.ts` | SQLite store |
| `agent-loop.ts` | Main loop |

## ⚡ Quick Start

```bash
# Clone & build
git clone https://github.com/lamin-16/MANINY.git
cd MANINY && npm install && npm run build

# Standard mode — single-target scan, no LLM
node dist/cli.js --target-urls example.com --allow-hosts "*.example.com"

# AI Agent mode — fully local via Ollama, zero API keys
export MANINY_LLM_PROVIDER=ollama
export MANINY_LLM_BASE_URL=http://127.0.0.1:11434/v1
export MANINY_LLM_MODEL=qwen2.5:3b

node dist/cli.js --agent-mode \
  --agent-session myrun \
  --allow-hosts "*.example.com" \
  --target-urls example.com \
  --agent-max-iterations 10
```

| Mode | LLM | Use Case | Time |
|---|:---:|---|---|
| Standard | ❌ | Single URL scan | 30s |
| Bug Bounty | ❌ | 6-stage pipeline | 5-30min |
| Agent (Mock) | ❌ | Test logic offline | 1-3min |
| Agent (Ollama) | ✅ | Free, autonomous | 5-20min |
| Agent (Cloud) | ✅ | Fast + accurate | 1-5min |

## 🛡️ Authorization Gate

MANINY refuses to run without `authorization.confirmed: true` in the scope file.

```json
{
  "authorization": {
    "confirmed": true,
    "authorizedBy": "Example Corp"
  }
}
```

## ⚖️ Responsible Use

**✅ Do**
- Scan only assets you own or are explicitly authorized to test (bug bounty scope, signed pentest agreement, CTF range)
- Keep your scope/authorization file on hand for every engagement
- Respect program-defined rate limits and `--allow-hosts` scoping
- Disclose findings through the program's official channel

**❌ Don't**
- Point MANINY at a target without written authorization
- Run WAF Evasion or the Agent loop outside your authorized scope
- Treat generated PoCs as anything but a disclosure aid
- Run unscoped, "spray and pray" mass scans

## 🗺️ Roadmap

```mermaid
gantt
    title MANINY Roadmap
    dateFormat  YYYY-MM-DD
    axisFormat  %b %Y

    section Shipped
    v0.3 - Detection Core        :done, v03, 2026-03-01, 60d
    v0.5 - AI Agent (Ollama)     :done, v05, 2026-05-15, 45d
    v0.6 - AI and API Update     :done, v06, 2026-07-15, 45d
    v0.8 - The Elite Engine      :done, v08, 2026-09-15, 60d

    section Upcoming
    Live Scan Mode                :active, live, 2026-12-01, 60d
```

## 💻 Compatibility

| Platform | Status | Notes |
|---|:---:|---|
| Linux (Ubuntu / Debian / Arch) | ✅ | Best performance |
| Kali Linux | ✅ | Full tooling pre-installed |
| macOS | ✅ | Works with Homebrew tools |
| Termux (Android) | 🥇 | First-class — hack from phone |
| WSL2 (Windows) | ✅ | Native Linux path |
| Windows (native) | ⚠️ | `subfinder`/`nuclei` need manual setup |

*Minimum: Node.js ≥ 20. `subfinder` and `nuclei` are separate Go binaries, installed independently.*

## 📜 License

Released under the **MIT License**. See [`LICENSE`](./LICENSE) for details.

---

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:1f6feb,50:a371f7,100:0d1117&height=120&section=footer" width="100%"/>

<sub>💜 Built with passion · Secured by design</sub>
<br/>
<sub>MIT © 2026 MANINY DIGITAL</sub>

</div>