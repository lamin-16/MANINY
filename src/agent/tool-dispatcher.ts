import { randomUUID } from 'node:crypto';
import type { AgentAction, AgentObservation, AgentFinding } from './types.js';

export interface ToolRunner {
  name: string;
  available(): Promise<boolean>;
  run(target: string, params: Record<string, unknown>): Promise<AgentFinding[]>;
}

export class ToolDispatcher {
  private readonly runners = new Map<string, ToolRunner>();

  register(runner: ToolRunner): this {
    this.runners.set(runner.name, runner);
    return this;
  }

  async dispatch(action: AgentAction): Promise<AgentObservation> {
    const started = Date.now();

    if (action.type !== 'run_tool' || !action.tool) {
      return {
        actionId: action.id,
        success: false,
        summary: `Unsupported action type: ${action.type}`,
        findings: [],
        durationMs: Date.now() - started,
      };
    }

    const runner = this.runners.get(action.tool);
    if (!runner) {
      return {
        actionId: action.id,
        success: false,
        summary: `Tool not registered: ${action.tool}`,
        findings: [],
        durationMs: Date.now() - started,
      };
    }

    if (!(await runner.available())) {
      return {
        actionId: action.id,
        success: false,
        summary: `Tool unavailable at runtime: ${action.tool}`,
        findings: [],
        durationMs: Date.now() - started,
      };
    }

    try {
      const findings = await runner.run(action.target ?? '', action.parameters);
      return {
        actionId: action.id,
        success: true,
        summary: `${action.tool} produced ${findings.length} finding(s).`,
        findings: findings.map((f) => ({ ...f, id: f.id || randomUUID() })),
        durationMs: Date.now() - started,
      };
    } catch (err) {
      return {
        actionId: action.id,
        success: false,
        summary: `${action.tool} failed: ${(err as Error).message}`,
        findings: [],
        durationMs: Date.now() - started,
      };
    }
  }
}
