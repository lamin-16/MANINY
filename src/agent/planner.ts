import { randomUUID } from 'node:crypto';
import type { AgentAction, ScopeContext } from './types.js';
import { LLMClient } from './llm-client.js';
import { AgentMemory } from './memory.js';

const SYSTEM_PROMPT = `Security planner. Reply with JSON only:
{"reasoning":"<1 sentence>","actions":[{"type":"run_tool|finalize","tool":"subfinder|nuclei","target":"<host-or-domain>","parameters":{},"expectedOutcome":"<short>","confidence":0.0-1.0}]}
Rules: 1 action max. Tools: subfinder, nuclei.
Workflow rules:
- If state.totalFindings == 0: use subfinder on the root domain (target like "example.com").
- If priorityTargets is non-empty AND none have been nuclei-scanned yet: use nuclei on the TOP priorityTargets host. Set target to "https://<host>".
- Otherwise: finalize.`;

interface PlannerOutput {
  reasoning: string;
  actions: Array<{
    type: AgentAction['type'];
    tool?: string;
    target?: string;
    parameters?: Record<string, unknown>;
    expectedOutcome: string;
    confidence: number;
  }>;
}

export class Planner {
  constructor(
    private readonly llm: LLMClient,
    private readonly scope: ScopeContext,
  ) {}

  async plan(memory: AgentMemory, phase: string): Promise<AgentAction[]> {
    const userPrompt = `phase=${phase} state=${memory.toContext()}`;

    const res = await this.llm.chat([
      { role: 'system', content: SYSTEM_PROMPT },
      { role: 'user', content: userPrompt },
    ]);

    let parsed: PlannerOutput;
    try {
      const trimmed = res.content.trim();
      const first = trimmed.indexOf('{');
      const last = trimmed.lastIndexOf('}');
      if (first === -1 || last === -1) throw new Error('no-json');
      parsed = JSON.parse(trimmed.slice(first, last + 1)) as PlannerOutput;
    } catch {
      return [makeFinalize('Planner returned invalid JSON; finalizing.')];
    }

    if (!Array.isArray(parsed.actions) || parsed.actions.length === 0) {
      return [makeFinalize('Planner returned no actions; finalizing.')];
    }

    return parsed.actions
      .filter((a) => this.isInScope(a.target))
      .slice(0, 1)
      .map<AgentAction>((a) => ({
        id: randomUUID(),
        type: a.type,
        parameters: a.parameters ?? {},
        reasoning: parsed.reasoning ?? '',
        expectedOutcome: a.expectedOutcome ?? '',
        confidence: clamp01(a.confidence),
        ...(a.tool !== undefined ? { tool: a.tool } : {}),
        ...(a.target !== undefined ? { target: a.target } : {}),
      }));
  }

  private isInScope(target?: string): boolean {
    if (!target) return true;
    return !this.scope.excludes.some((ex) => target.includes(ex));
  }
}

function clamp01(n: number): number {
  return Math.max(0, Math.min(1, Number.isFinite(n) ? n : 0));
}

function makeFinalize(reason: string): AgentAction {
  return {
    id: randomUUID(),
    type: 'finalize',
    parameters: {},
    reasoning: reason,
    expectedOutcome: 'Emit report.',
    confidence: 0,
  };
}
