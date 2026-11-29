import type { AgentAction, AgentConfig } from './types.js';
import { AgentMemory } from './memory.js';

export class DecisionEngine {
  constructor(
    private readonly cfg: AgentConfig,
    private readonly memory: AgentMemory,
  ) {}

  select(actions: ReadonlyArray<AgentAction>): AgentAction | null {
    const viable = actions.filter((a) => {
      if (a.type === 'finalize') return true;
      if (a.confidence < this.cfg.minConfidence) return false;
      if (a.type === 're_probe_host' && !this.cfg.allowReProbing) return false;
      if (a.target && this.memory.wasTested(a.target, a.type)) return false;
      return true;
    });

    if (viable.length === 0) return null;

    viable.sort((a, b) => b.confidence - a.confidence);
    return viable[0] ?? null;
  }
}
