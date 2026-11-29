export type AgentPhase = 'recon' | 'crawl' | 'scan' | 'probe' | 'correlate' | 'report';

export type AgentActionType =
  | 'run_tool'
  | 'analyze_finding'
  | 'correlate_chains'
  | 're_probe_host'
  | 'finalize';

export interface AgentAction {
  readonly id: string;
  readonly type: AgentActionType;
  readonly tool?: string;
  readonly target?: string;
  readonly parameters: Readonly<Record<string, unknown>>;
  readonly reasoning: string;
  readonly expectedOutcome: string;
  readonly confidence: number;
}

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface AgentFinding {
  readonly id: string;
  readonly type: string;
  readonly severity: Severity;
  readonly host: string;
  readonly url: string;
  readonly evidence: string;
  readonly verified: boolean;
}

export interface AgentObservation {
  readonly actionId: string;
  readonly success: boolean;
  readonly summary: string;
  readonly findings: ReadonlyArray<AgentFinding>;
  readonly durationMs: number;
  readonly rawOutput?: unknown;
}

export interface LLMConfig {
  readonly provider: 'openai' | 'deepseek' | 'ollama' | 'openrouter' | 'custom';
  readonly baseUrl: string;
  readonly apiKey?: string;
  readonly model: string;
  readonly temperature: number;
  readonly maxTokens: number;
  readonly idleTimeoutMs: number;
  readonly totalTimeoutMs: number;
}

export interface AgentConfig {
  readonly maxIterations: number;
  readonly maxDurationMs: number;
  readonly minConfidence: number;
  readonly allowReProbing: boolean;
  readonly useMock: boolean;
}

export interface ScopeContext {
  readonly includes: ReadonlyArray<string>;
  readonly excludes: ReadonlyArray<string>;
  readonly rateLimitRps: number;
}
