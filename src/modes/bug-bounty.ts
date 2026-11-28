import { loadScope, filterInScope, ScopeError } from '../orchestrator/scope-validator.js';
import { buildRegistry, registryReport }         from '../orchestrator/tool-registry.js';
import { runPipeline, type PipelineMode }         from '../orchestrator/pipeline.js';
import { SessionManager }                         from '../core/session-manager.js';
import { printJson, warn, errorOut }              from '../utils/json-output.js';
import type { PipelineResult, SessionConfig }     from '../types.js';

export interface BugBountyOptions {
  scopeFile:    string;
  targets:      string[];
  mode:         PipelineMode;
  session:      SessionConfig;
  timeoutMs:    number;
  rateLimit:    number;
  concurrency:  number;
  burpApiUrl?:  string | undefined;
  burpApiKey?:  string | undefined;
  listTools?:   boolean;
}

export async function runBugBounty(opts: BugBountyOptions): Promise<void> {
  // ── Load and validate scope ────────────────────────────────────────────
  let scope;
  try {
    scope = await loadScope(opts.scopeFile);
  } catch (err) {
    errorOut(err instanceof ScopeError ? err.message : String(err));
    process.exit(1);
  }

  // ── Discover available tools ───────────────────────────────────────────
  const registry = await buildRegistry();

  if (opts.listTools) {
    printJson({ tools: registryReport(registry) });
    return;
  }

  // ── Banner ─────────────────────────────────────────────────────────────
  process.stderr.write([
    '',
    '╔══════════════════════════════════════════════════════╗',
    `║  MANINY DIGITAL — Bug Bounty Mode                    ║`,
    `║  Program : ${scope.program.padEnd(42)}║`,
    `║  Mode    : ${opts.mode.padEnd(42)}║`,
    '╚══════════════════════════════════════════════════════╝',
    '',
  ].join('\n'));

  const toolsAvail = registryReport(registry)
    .filter(t => t.available)
    .map(t => t.name)
    .join(', ') || 'none';

  process.stderr.write(`[+] Available tools : ${toolsAvail}\n`);
  process.stderr.write(`[+] Seed targets    : ${opts.targets.length}\n`);

  // ── Scope filter ───────────────────────────────────────────────────────
  const { allowed, rejected } = filterInScope(opts.targets, scope);
  if (rejected.length) {
    warn(`${rejected.length} target(s) are out-of-scope and will be skipped: ${rejected.join(', ')}`);
  }
  if (allowed.length === 0) {
    errorOut('No in-scope targets. Update scope.includes[] or --target-urls.');
    process.exit(1);
  }

  // ── Run pipeline ───────────────────────────────────────────────────────
  const session = new SessionManager(opts.session);

  const result: PipelineResult = await runPipeline(allowed, {
    mode:        opts.mode,
    scope,
    registry,
    session,
    timeoutMs:   opts.timeoutMs,
    rateLimit:   opts.rateLimit,
    concurrency: opts.concurrency,
    burpApiUrl:  opts.burpApiUrl,
    burpApiKey:  opts.burpApiKey,
  });

  // ── Print stage summary to stderr ──────────────────────────────────────
  process.stderr.write('\n[+] Pipeline stages:\n');
  for (const s of result.stages) {
    const status = s.status.padEnd(8);
    const ms     = `${s.durationMs}ms`.padStart(8);
    const found  = `${s.itemsFound} items`.padStart(10);
    process.stderr.write(`    [${status}] ${s.tool.padEnd(12)} ${ms}  ${found}${s.error ? `  (${s.error})` : ''}\n`);
  }
  process.stderr.write('\n');

  // ── Output full pipeline result to stdout ──────────────────────────────
  printJson(result);
}

export function createScopeTemplate(): void {
  const template = {
    program:  'Program Name — Example Corp',
    platform: 'HackerOne',
    authorization: {
      confirmed:    false,
      authorizedBy: 'Security Team Name',
      date:         new Date().toISOString().slice(0, 10),
      reference:    'https://hackerone.com/your-program',
    },
    scope: {
      includes: ['*.example.com', 'api.example.com', '192.168.1.0/24'],
      excludes: ['legacy.example.com', 'admin.example.com'],
    },
    constraints: {
      rateLimitRps: 10,
      noDos:        true,
      noDataExfil:  true,
      testingHours: '09:00-18:00 UTC',
    },
  };
  printJson(template);
}
