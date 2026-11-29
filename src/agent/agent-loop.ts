import type {
  AgentConfig,
  AgentObservation,
  ScopeContext,
} from './types.js';
import { Planner } from './planner.js';
import { DecisionEngine } from './decision-engine.js';
import { AgentMemory } from './memory.js';
import { ToolDispatcher } from './tool-dispatcher.js';
import { LLMClient } from './llm-client.js';
import type { PersistentStore } from './persistent-store.js';

export interface AgentRunResult {
  iterations: number;
  durationMs: number;
  findings: ReturnType<AgentMemory['allFindings']>;
  verified: ReturnType<AgentMemory['verifiedFindings']>;
  history: ReadonlyArray<AgentObservation>;
  priorityTargets: ReturnType<AgentMemory['priorityTargets']>;
}

export class AgentLoop {
  private readonly memory: AgentMemory;
  private readonly planner: Planner;
  private readonly decision: DecisionEngine;

  constructor(
    private readonly cfg: AgentConfig,
    private readonly scope: ScopeContext,
    private readonly dispatcher: ToolDispatcher,
    llm: LLMClient,
    store?: PersistentStore,
  ) {
    this.memory = new AgentMemory(store);
    this.planner = new Planner(llm, scope);
    this.decision = new DecisionEngine(cfg, this.memory);
  }

  async run(seedTargets: ReadonlyArray<string>): Promise<AgentRunResult> {
    const started = Date.now();
    let phase = 'recon';
    const history: AgentObservation[] = [];

    for (const target of seedTargets) {
      this.memory.markTested(target, 'seed');
    }

    for (let i = 0; i < this.cfg.maxIterations; i++) {
      if (Date.now() - started > this.cfg.maxDurationMs) {
        process.stderr.write(`[agent] total budget reached (${Math.round((Date.now() - started) / 1000)}s)\n`);
        break;
      }

      process.stderr.write(`[agent] cycle ${i + 1}/${this.cfg.maxIterations} phase=${phase} ... `);

      const proposed = await this.planner.plan(this.memory, phase);
      const chosen = this.decision.select(proposed);

      if (!chosen) {
        process.stderr.write('no viable action, stopping\n');
        break;
      }

      process.stderr.write(`chose=${chosen.type}${chosen.tool ? `/${chosen.tool}` : ''} conf=${chosen.confidence.toFixed(2)}\n`);

      if (chosen.type === 'finalize') {
        history.push({
          actionId: chosen.id,
          success: true,
          summary: 'Agent finalized.',
          findings: [],
          durationMs: 0,
        });
        break;
      }

      if (chosen.target) {
        this.memory.markTested(chosen.target, chosen.type);
      }

      const obs = await this.dispatcher.dispatch(chosen);
      history.push(obs);
      this.memory.record(obs);

      process.stderr.write(`[agent] result: ${obs.summary} (${obs.durationMs}ms)\n`);

      phase = derivePhase(phase, obs);
    }

    return {
      iterations: history.length,
      durationMs: Date.now() - started,
      findings: this.memory.allFindings(),
      verified: this.memory.verifiedFindings(),
      history,
      priorityTargets: this.memory.priorityTargets(20),
    };
  }
}

function derivePhase(current: string, obs: AgentObservation): string {
  if (obs.findings.some((f) => f.verified && (f.severity === 'high' || f.severity === 'critical'))) {
    return 'correlate';
  }
  if (current === 'recon' && obs.success) return 'scan';
  if (current === 'scan' && obs.success) return 'probe';
  return current;
}
