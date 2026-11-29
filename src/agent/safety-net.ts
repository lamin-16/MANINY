import { randomUUID } from 'node:crypto';
import type { AgentAction } from './types.js';
import type { AgentMemory } from './memory.js';

export function overrideFinalizeIfNeeded(
  action: AgentAction,
  memory: AgentMemory,
): AgentAction | null {
  if (action.type !== 'finalize') return null;
  if (memory.verifiedFindings().length === 0) return null;

  const unscanned = memory.priorityTargets(10).find((t) => {
    const withHttps = `https://${t.host}`;
    return (
      !memory.wasTested(withHttps, 'run_tool') &&
      !memory.wasTested(t.host, 'run_tool')
    );
  });

  if (!unscanned) return null;

  return {
    id: randomUUID(),
    type: 'run_tool',
    tool: 'nuclei',
    target: `https://${unscanned.host}`,
    parameters: {},
    reasoning: `Override: LLM chose finalize but ${unscanned.host} (score=${unscanned.score}) is unscanned.`,
    expectedOutcome: `scan ${unscanned.host} for CVEs`,
    confidence: 0.75,
  };
}
