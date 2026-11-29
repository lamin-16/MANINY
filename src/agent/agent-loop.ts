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
import { overrideFinalizeIfNeeded } from './safety-net.js';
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
        const emergency = overrideFinalizeIfNeeded(
          {
            id: 'emergency-' + Date.now(),
            type: 'finalize',
            parameters: {},
            reasoning: 'no viable action from LLM',
            expectedOutcome: '',
            confidence: 0,
          },
          this.memory,
        );
        if (emergency) {
          process.stderr.write('[agent] safety-net emergency: ' + emergency.reasoning + '\n');
          if (emergency.target) this.memory.markTested(emergency.target, emergency.type);
          const obs = await this.dispatcher.dispatch(emergency);
          history.push(obs);
          this.memory.record(obs);
          process.stderr.write(`[agent] emergency result: ${obs.summary} (${obs.durationMs}ms)\n`);
          continue;
        }
        process.stderr.write('no viable action, stopping\n');
        break;
      }

      const override = overrideFinalizeIfNeeded(chosen, this.memory);
      if (override) {
        process.stderr.write('[agent] safety-net override: ' + override.reasoning + '\n');
        history.push({
          actionId: override.id,
          success: true,
          summary: override.reasoning,
          findings: [],
          durationMs: 0,
        });
        if (override.target) this.memory.markTested(override.target, override.type);
        const obs = await this.dispatcher.dispatch(override);
        history.push(obs);
        this.memory.record(obs);
        process.stderr.write(`[agent] override result: ${obs.summary} (${obs.durationMs}ms)\n`);
        continue;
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
