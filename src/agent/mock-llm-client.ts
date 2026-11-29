import type { ChatMessage, ChatResult } from './llm-client.js';
import { LLMClient } from './llm-client.js';
import type { LLMConfig } from './types.js';

export class MockLLMClient extends LLMClient {
  private nucleiAttempted = new Set<string>();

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

  override async chat(messages: ReadonlyArray<ChatMessage>): Promise<ChatResult> {
    const userPrompt = messages.find((m) => m.role === 'user')?.content ?? '';

    const totalMatch = userPrompt.match(/"totalFindings":\s*(\d+)/);
    const total = totalMatch ? parseInt(totalMatch[1] ?? '0', 10) : 0;

    const priorityMatch = userPrompt.match(/"priorityTargets":\s*\[([\s\S]*?)\]/);
    const priorityBlob = priorityMatch?.[1] ?? '';
    const priorityHosts = [...priorityBlob.matchAll(/"host":\s*"([^"]+)"/g)]
      .map((m) => m[1] ?? '')
      .filter(Boolean);

    const testedMatch = userPrompt.match(/"tested":\s*\[([\s\S]*?)\]/);
    const testedBlob = testedMatch?.[1] ?? '';
    const testedEntries = [...testedBlob.matchAll(/"([^"]+)"/g)].map((m) => m[1] ?? '');
    const testedSet = new Set(testedEntries);

    const isScanned = (host: string): boolean =>
      this.nucleiAttempted.has(host) ||
      testedSet.has(`run_tool::https://${host}`) ||
      testedSet.has(`run_tool::${host}`) ||
      testedSet.has(`seed::${host}`);

    const next = priorityHosts.find((h) => !isScanned(h));

    let action: Record<string, unknown>;

    if (total === 0) {
      action = {
        type: 'run_tool',
        tool: 'subfinder',
        target: 'example.com',
        parameters: {},
        expectedOutcome: 'discover subdomains',
        confidence: 0.9,
      };
    } else if (next) {
      this.nucleiAttempted.add(next);
      action = {
        type: 'run_tool',
        tool: 'nuclei',
        target: `https://${next}`,
        parameters: {},
        expectedOutcome: `scan ${next}`,
        confidence: 0.85,
      };
    } else {
      action = {
        type: 'finalize',
        parameters: {},
        expectedOutcome: 'done',
        confidence: 1,
      };
    }

    return {
      content: JSON.stringify({
        reasoning: `Mock: total=${total}, candidates=${priorityHosts.length}, next=${next ?? 'none'}`,
        actions: [action],
      }),
      promptTokens: 0,
      completionTokens: 0,
    };
  }
}
