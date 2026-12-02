#!/usr/bin/env node

import { parseAllowedHosts } from './utils/host-validator.js';
import { runBugBounty, createScopeTemplate } from './modes/bug-bounty.js';
import {
  printJson, errorOut, warn,
  formatAttackReport, formatTopRank, formatEliteMatrix, formatDefault,
} from './utils/json-output.js';
import { runScan } from './runner.js';
import { SessionManager } from './core/session-manager.js';
import { runAgentMode } from './modes/agent-mode.js';
import { parseOpenApiSpec } from './core/openapi-parser.js';
import { startDashboard } from './dashboard/server.js';
import { enrichFindingsWithPoC } from './core/poc-generator.js';
import { synthesizeKillChains } from './core/kill-chain.js';
import { planAttackPaths } from './core/attack-state-machine.js';
import { runSmugglingScan } from './core/smuggling-detector.js';
import { runIdorProber } from './core/idor-prober.js';
import { registerBuiltIns, loadUserPlugins } from './plugins/loader.js';
import { builtInPlugins } from './plugins/built-in/index.js';
import { registry } from './plugins/registry.js';
import type { ScanConfig, SessionConfig } from './types.js';

interface Args {
  allowHosts:          string | null;
  targetUrls:          string | null;
  topRank:             boolean;
  attackReport:        boolean;
  eliteMatrix:         boolean;
  timeoutMs:           number;
  cookies:             string[];
  bearerToken:         string | null;
  headers:             string[];
  rateLimitMs:         number;
  concurrency:         number;
  fromHttpxPipe:       boolean;
  checkSsrf:           boolean;
  checkTakeover:       boolean;
  checkIdor:           boolean;
  checkSmuggling:      boolean;
  adminCookie:         string | null;
  bugBounty:           boolean;
  scopeFile:           string | null;
  pipelineMode:        string;
  burpApiUrl:          string | null;
  burpApiKey:          string | null;
  listTools:           boolean;
  initScope:           boolean;
  agentMode:           boolean;
  agentMock:           boolean;
  agentSession:        string | null;
  agentResume:         boolean;
  agentMaxIterations:  number;
  agentMaxDurationMs:  number;
  agentMinConfidence:  number;
  agentAllowReProbing: boolean;
  listPlugins:         boolean;
  openapiSpec:         string | null;
  dashboard:           boolean;
  help:                boolean;
}

function parseArgs(argv: string[]): Args {
  const args = argv.slice(2);
  const result: Args = {
    allowHosts: null, targetUrls: null,
    topRank: false, attackReport: false, eliteMatrix: false,
    timeoutMs: 7_000, cookies: [], bearerToken: null, headers: [],
    rateLimitMs: 300, concurrency: 3,
    fromHttpxPipe: false, checkSsrf: false, checkTakeover: false, checkIdor: false, checkSmuggling: false, adminCookie: null,
    bugBounty: false, scopeFile: null, pipelineMode: 'full',
    burpApiUrl: null, burpApiKey: null, listTools: false, initScope: false,
    listPlugins: false,
    openapiSpec: null,
    dashboard: false,
    agentMode: false, agentMock: false, agentSession: null, agentResume: false, agentMaxIterations: 20, agentMaxDurationMs: 600_000,
    agentMinConfidence: 0.5, agentAllowReProbing: false,
    help: false,
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? '';

    if (arg === '-h' || arg === '--help')        { result.help          = true; continue; }
    if (arg === '--list-plugins')                { result.listPlugins   = true; continue; }
    if (arg === '--dashboard')                   { result.dashboard     = true; continue; }
    if (arg === '--attack-report')               { result.attackReport  = true; continue; }
    if (arg === '--top-exploitability-rank')     { result.topRank       = true; continue; }
    if (arg === '--elite-matrix')                { result.eliteMatrix   = true; continue; }
    if (arg === '--from-httpx-pipe')             { result.fromHttpxPipe = true; continue; }
    if (arg === '--check-ssrf')                  { result.checkSsrf     = true; continue; }
    if (arg === '--check-takeover')              { result.checkTakeover = true; continue; }
    if (arg === '--check-idor')                  { result.checkIdor     = true; continue; }
    if (arg === '--check-smuggling')             { result.checkSmuggling = true; continue; }
    if (arg === '--bug-bounty')                  { result.bugBounty     = true; continue; }
    if (arg === '--list-tools')                  { result.listTools     = true; continue; }
    if (arg === '--init-scope')                  { result.initScope     = true; continue; }
    if (arg === '--agent-mode')                  { result.agentMode     = true; continue; }
    if (arg === '--agent-allow-reprobe')         { result.agentAllowReProbing = true; continue; }
    if (arg === '--agent-mock')                  { result.agentMock     = true; continue; }
    if (arg === '--agent-resume')                { result.agentResume   = true; continue; }

    const eqIdx = arg.indexOf('=');
    const hasEq = arg.startsWith('--') && eqIdx !== -1;
    const key   = hasEq ? arg.slice(2, eqIdx) : arg.slice(2);
    const valInline = hasEq ? arg.slice(eqIdx + 1) : null;

    if (!arg.startsWith('--')) continue;

    const nextArg = args[i + 1];
    const val = valInline ?? (nextArg && !nextArg.startsWith('--') ? nextArg : null);
    if (val === null && !hasEq) continue;
    if (!hasEq && val !== null) i++;

    switch (key) {
      case 'allow-hosts':       result.allowHosts  = val;                              break;
      case 'openapi':           result.openapiSpec = val;                              break;
      case 'target-urls':       result.targetUrls  = val;                              break;
      case 'timeout':           result.timeoutMs   = clampNum(val, 500, 60_000, 7_000); break;
      case 'rate-limit':        result.rateLimitMs = clampNum(val, 0, 10_000, 300);     break;
      case 'concurrency':       result.concurrency = clampNum(val, 1, 20, 3);           break;
      case 'cookie':            if (val) result.cookies.push(val);                      break;
      case 'admin-cookie':      result.adminCookie = val;                               break;
      case 'scope-file':        result.scopeFile   = val;                              break;
      case 'pipeline':          result.pipelineMode = val ?? 'full';                    break;
      case 'burp-api-url':      result.burpApiUrl  = val;                              break;
      case 'burp-api-key':      result.burpApiKey  = val;                              break;
      case 'bearer-token':      result.bearerToken = val;                              break;
      case 'header':            if (val) result.headers.push(val);                      break;
      case 'agent-session':         result.agentSession   = val;                                     break;
      case 'agent-max-iterations':  result.agentMaxIterations = clampNum(val, 1, 200, 20);         break;
      case 'agent-max-duration':    result.agentMaxDurationMs = clampNum(val, 1, 86_400, 600) * 1000; break;
      case 'agent-min-confidence':  result.agentMinConfidence = clampFloat(val, 0, 1, 0.5);        break;
      default:                  warn(`Unknown flag: --${key}`);
    }
  }

  return result;
}

function clampNum(raw: string | null, min: number, max: number, def: number): number {
  if (!raw) return def;
  const n = parseInt(raw, 10);
  return isNaN(n) ? def : Math.max(min, Math.min(max, n));
}

function clampFloat(raw: string | null, min: number, max: number, def: number): number {
  if (!raw) return def;
  const n = parseFloat(raw);
  return isNaN(n) ? def : Math.max(min, Math.min(max, n));
}

function buildSessionConfig(args: Args): SessionConfig {
  const cookies: Record<string, string> = {};
  for (const raw of args.cookies) {
    for (const pair of raw.split(';')) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx === -1) continue;
      const name  = pair.slice(0, eqIdx).trim();
      const value = pair.slice(eqIdx + 1).trim();
      if (name) cookies[name] = value;
    }
  }

  const customHeaders: Record<string, string> = {};
  for (const raw of args.headers) {
    const colonIdx = raw.indexOf(':');
    if (colonIdx === -1) continue;
    const name  = raw.slice(0, colonIdx).trim();
    const value = raw.slice(colonIdx + 1).trim();
    if (name) customHeaders[name] = value;
  }

  return {
    cookies,
    ...(args.bearerToken ? { bearerToken: args.bearerToken } : {}),
    customHeaders,
  };
}

function printUsage(): void {
  process.stdout.write([
    '',
    'MANINY DIGITAL v0.5.0 — Elite Offensive Security CLI',
    '',
    'Usage:',
    '  maniny --allow-hosts <hosts> --target-urls <urls> [flags]',
    '  maniny --agent-mode --allow-hosts "*.example.com" --target-urls example.com',
    '',
    'Required (or --from-httpx-pipe):',
    '  --allow-hosts <hosts>          Comma-separated allow-list of target hostnames.',
    '  --target-urls <urls>           Comma-separated list of target URLs (or bare domains for --agent-mode).',
    '',
    'Output:',
    '  --attack-report                Full JSON report.',
    '  --top-exploitability-rank      Sorted verified findings by score.',
    '  --elite-matrix                 Hybrid exploit chains with reproduction steps.',
    '',
    'Session / Auth:',
    '  --cookie "name=value"          Session cookie (repeatable).',
    '  --bearer-token <token>         Authorization: Bearer <token>.',
    '  --header "Name: Value"         Custom request header (repeatable).',
    '',
    'Performance:',
    '  --concurrency <n>              Parallel URL probes (default 3, max 20).',
    '  --rate-limit <ms>              Per-host delay (default 300ms).',
    '  --timeout <ms>                 HTTP timeout (default 7000ms).',
    '',
    'Integration:',
    '  --from-httpx-pipe              Read httpx NDJSON from stdin.',
    '  --check-ssrf                   Enable SSRF detection.',
    '  --check-takeover               Enable subdomain takeover fingerprinting.',
    '',
    'Bug Bounty Mode:',
    '  --bug-bounty                   Activate full multi-tool pipeline.',
    '  --scope-file <path>            Path to JSON scope file.',
    '  --pipeline <mode>              full|light|discovery-only|scan-only.',
    '  --burp-api-url <url>           Burp REST API URL.',
    '  --burp-api-key <key>           Burp REST API key.',
    '  --list-tools                   Show detected tool versions.',
    '  --init-scope                   Print scope template.',
    '',
    'Agent Mode (LLM-driven autonomous planning):',
    '  --agent-mode                   Activate the agentic orchestrator.',
    '  --agent-max-iterations <n>     Max planning cycles (default 20).',
    '  --agent-max-duration <sec>     Total wall-clock budget in seconds (default 600).',
    '  --agent-min-confidence <f>     Min confidence to accept an action (default 0.5).',
    '  --agent-allow-reprobe          Allow re-probing hosts already tested.',
    '',
    '  LLM credentials via environment:',
    '    MANINY_LLM_PROVIDER=openai|deepseek|ollama|openrouter|custom',
    '    MANINY_LLM_BASE_URL=<url>',
    '    MANINY_LLM_API_KEY=<key>',
    '    MANINY_LLM_MODEL=<model>',
    '',
    '  -h, --help                     Print this help.',
    '',
  ].join('\n'));
}

async function main(): Promise<void> {
  registerBuiltIns(builtInPlugins());
  await loadUserPlugins();

  const args = parseArgs(process.argv);

  if (args.listPlugins) {
    printJson({ plugins: registry.list(), active: registry.count() });
    return;
  }

  if (args.help) { printUsage(); process.exit(0); }

  if (!args.allowHosts) {
    errorOut('--allow-hosts is required. Use --help for usage.');
    process.exit(1);
  }

  const allowedHosts = parseAllowedHosts(args.allowHosts);
  if (allowedHosts.length === 0) {
    errorOut('--allow-hosts produced an empty host list.');
    process.exit(1);
  }

  let targetUrls = args.fromHttpxPipe
    ? []
    : (args.targetUrls ?? '').split(',').map(u => u.trim()).filter(Boolean);

  if (args.openapiSpec) {
    try {
      process.stderr.write(`[openapi] Loading spec: ${args.openapiSpec}\n`);
      const endpoints = await parseOpenApiSpec(args.openapiSpec);
      
      const baseTarget = targetUrls.find(u => u.startsWith('http')) || 
                         (allowedHosts[0] ? `https://${allowedHosts[0].replace(/^\*\./, '')}` : '');

      const extractedUrls = endpoints.map(e => {
        if (e.url.startsWith('http')) return e.url;
        if (baseTarget) {
          try { return new URL(e.url, baseTarget).href; } catch { return e.url; }
        }
        return e.url;
      });
      
      targetUrls = [...new Set([...targetUrls, ...extractedUrls])];
      process.stderr.write(`[openapi] Extracted and resolved ${extractedUrls.length} endpoints.\n`);
    } catch (err) {
      errorOut(`OpenAPI Error: ${(err as Error).message}`);
      process.exit(1);
    }
  }

  if (!args.fromHttpxPipe && targetUrls.length === 0) {
    errorOut('--target-urls is required (or use --from-httpx-pipe). Use --help for usage.');
    process.exit(1);
  }

  if (args.initScope) {
    createScopeTemplate();
    return;
  }

  if (args.agentMode) {
    const seedTargets = targetUrls.length > 0
      ? targetUrls
      : allowedHosts.map(h => h.replace(/^\*\./, ''));
    const rateLimitRps = args.rateLimitMs > 0 ? 1000 / args.rateLimitMs : 0;
    await runAgentMode({
      seedTargets,
      scope: {
        includes: allowedHosts,
        excludes: [],
        rateLimitRps,
      },
      cfg: {
        maxIterations:  args.agentMaxIterations,
        maxDurationMs:  args.agentMaxDurationMs,
        minConfidence:  args.agentMinConfidence,
        allowReProbing: args.agentAllowReProbing,
        useMock:        args.agentMock,
      },
      ...(args.agentSession ? { session: args.agentSession } : {}),
      ...(args.agentResume ? { resume: true } : {}),
    });
    return;
  }

  const config: ScanConfig = {
    allowedHosts,
    targetUrls,
    timeoutMs:      args.timeoutMs,
    topRank:        args.topRank,
    attackReport:   args.attackReport,
    eliteMatrix:    args.eliteMatrix,
    session:        buildSessionConfig(args),
    rateLimitMs:    args.rateLimitMs,
    concurrency:    args.concurrency,
    fromHttpxPipe:  args.fromHttpxPipe,
    checkSsrf:      args.checkSsrf,
    checkTakeover:  args.checkTakeover,
  };

  if (args.bugBounty) {
    if (!args.scopeFile) {
      errorOut('--bug-bounty requires --scope-file <path>. Use --init-scope to generate a template.');
      process.exit(1);
    }
    const pMode = (['full','light','discovery-only','scan-only'].includes(args.pipelineMode)
      ? args.pipelineMode : 'full') as 'full'|'light'|'discovery-only'|'scan-only';
    await runBugBounty({
      scopeFile:   args.scopeFile,
      targets:     targetUrls,
      mode:        pMode,
      session:     buildSessionConfig(args),
      timeoutMs:   args.timeoutMs,
      rateLimit:   args.rateLimitMs,
      concurrency: args.concurrency,
      ...(args.burpApiUrl ? { burpApiUrl: args.burpApiUrl } : {}),
      ...(args.burpApiKey ? { burpApiKey: args.burpApiKey } : {}),
      listTools:   args.listTools,
    });
    return;
  }

  const report = await runScan(config);

  if (args.checkIdor) {
    if (!args.adminCookie || args.cookies.length === 0) {
      errorOut('--check-idor requires both --cookie (user) and --admin-cookie (admin).');
      process.exit(1);
    }
    process.stderr.write('[idor] Running Dual-Session IDOR Hunter...\n');
    
    const adminCookies: Record<string, string> = {};
    for (const pair of args.adminCookie.split(';')) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx !== -1) {
        const name = pair.slice(0, eqIdx).trim();
        const value = pair.slice(eqIdx + 1).trim();
        if (name) adminCookies[name] = value;
      }
    }
    const adminSession = new SessionManager({ cookies: adminCookies, customHeaders: {} });
    
    const userSession = new SessionManager(buildSessionConfig(args));

    const idorFindings = await runIdorProber({
      urls: targetUrls,
      adminSession,
      userSession,
      timeoutMs: args.timeoutMs,
    });

    report.findings.push(...idorFindings);
    report.summary.total += idorFindings.length;
    report.summary.critical += idorFindings.filter(f => f.severity === 'critical').length;
    
    process.stderr.write(`[idor] Found ${idorFindings.length} IDOR vulnerabilities.\n`);
  }

  if (args.checkSmuggling) {
    process.stderr.write('[smuggling] Running HTTP Request Smuggling probes...\n');
    const smugglingFindings = await runSmugglingScan(targetUrls, args.timeoutMs);
    report.findings.push(...smugglingFindings);
    report.summary.total += smugglingFindings.length;
    report.summary.critical += smugglingFindings.filter(f => f.severity === 'critical').length;
    process.stderr.write(`[smuggling] Found ${smugglingFindings.length} vulnerability(ies).\n`);
  }

  if (args.dashboard) {
    enrichFindingsWithPoC(report.findings);
    startDashboard(report);
    return; // Keeps the process alive
  }

  if (args.attackReport) {
    const _out = formatAttackReport(report) as unknown as Record<string, unknown>;
    _out.killChains = synthesizeKillChains(report.findings);
    _out.attackPaths = planAttackPaths(report.findings);
    printJson(_out);
    return;
  }
  if (args.topRank)       { printJson(formatTopRank(report.findings)); return; }
  if (args.eliteMatrix)   { printJson(formatEliteMatrix(report.hybridChains)); return; }
  printJson(formatDefault(report));
}

main().catch(err => {
  errorOut(`Fatal: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
