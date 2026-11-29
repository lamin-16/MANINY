import { AgentLoop } from '../agent/agent-loop.js';
import { ToolDispatcher } from '../agent/tool-dispatcher.js';
import { LLMClient } from '../agent/llm-client.js';
import { MockLLMClient } from '../agent/mock-llm-client.js';
import { buildSubfinderRunner, buildNucleiRunner } from '../agent/adapters-bridge.js';
import { aggregateFindings } from '../agent/aggregator.js';
import { PersistentStore } from '../agent/persistent-store.js';
import type { AgentConfig, ScopeContext } from '../agent/types.js';
import { printJson, warn } from '../utils/json-output.js';

export interface AgentModeArgs {
  seedTargets: string[];
  scope: ScopeContext;
  cfg: AgentConfig;
  session?: string;
  resume?: boolean;
}

export async function runAgentMode(args: AgentModeArgs): Promise<void> {
  let store: PersistentStore | null = null;
  if (args.session) {
    store = await PersistentStore.open(args.session);
    if (!store) {
      warn('node:sqlite unavailable — session will NOT be persisted (Node >= 22.5 required).');
    } else {
      const mode = args.resume ? 'resume' : 'new';
      process.stderr.write(`[agent] session=${args.session} mode=${mode} db=${store.path}\n`);
      if (args.resume) {
        const s = store.stats();
        process.stderr.write(`[agent] loaded: findings=${s.findings} observations=${s.observations} tested=${s.testedTargets}\n`);
      }
    }
  }

  const llm = args.cfg.useMock ? new MockLLMClient() : LLMClient.fromEnv();
  process.stderr.write(`[agent] llm=${args.cfg.useMock ? 'mock' : llm.config.provider + '/' + llm.config.model}\n`);

  const dispatcher = new ToolDispatcher()
    .register(buildSubfinderRunner())
    .register(buildNucleiRunner());

  try {
    const loop = new AgentLoop(args.cfg, args.scope, dispatcher, llm, store ?? undefined);
    const result = await loop.run(args.seedTargets);

    const aggregated = aggregateFindings(result.verified);
    const topFindings = result.verified.filter((f) => f.severity !== 'info').slice(0, 30);

    printJson({
      mode: 'agent',
      session: args.session ?? null,
      resumed: Boolean(args.resume),
      iterations: result.iterations,
      durationMs: result.durationMs,
      totals: aggregated.totals,
      groups: aggregated.groups,
      priorityTargets: result.priorityTargets,
      topFindings,
      history: result.history.map((h) => ({
        actionId: h.actionId,
        success: h.success,
        summary: h.summary,
        durationMs: h.durationMs,
      })),
    });
  } finally {
    store?.close();
  }
}
