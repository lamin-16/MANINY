import type { ChatMessage, ChatResult } from './llm-client.js';
import { LLMClient } from './llm-client.js';
import type { LLMConfig } from './types.js';

interface ScriptStep {
  type: 'run_tool' | 'finalize';
  tool?: string;
  target?: string;
  confidence: number;
}

const SCRIPT: ScriptStep[] = [
  { type: 'run_tool', tool: 'subfinder', target: 'example.com', confidence: 0.9 },
  { type: 'run_tool', tool: 'subfinder', target: 'test.example.com', confidence: 0.8 },
  { type: 'run_tool', tool: 'subfinder', target: 'deep.example.com', confidence: 0.7 },
  { type: 'finalize', confidence: 1 },
];

export class MockLLMClient extends LLMClient {
  private callCount = 0;

  constructor() {
    const cfg: LLMConfig = {
      provider: 'custom',
      baseUrl: 'mock://local',
      model: 'mock',
      temperature: 0,
      maxTokens: 256,
      idleTimeoutMs: 1000,
      totalTimeoutMs: 2000,
    };
    super(cfg);
  }

  override async chat(_messages: ReadonlyArray<ChatMessage>): Promise<ChatResult> {
    const step = SCRIPT[this.callCount] ?? SCRIPT[SCRIPT.length - 1]!;
    this.callCount += 1;

    const action = step.type === 'finalize'
      ? { type: 'finalize', parameters: {}, expectedOutcome: 'done', confidence: 1 }
      : {
          type: 'run_tool',
          tool: step.tool,
          target: step.target,
          parameters: {},
          expectedOutcome: `run ${step.tool} on ${step.target}`,
          confidence: step.confidence,
        };

    return {
      content: JSON.stringify({
        reasoning: `Mock step ${this.callCount}: ${step.type}`,
        actions: [action],
      }),
      promptTokens: 0,
      completionTokens: 0,
    };
  }
}
