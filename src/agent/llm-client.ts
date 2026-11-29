import type { LLMConfig } from './types.js';

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface ChatResult {
  content: string;
  promptTokens: number;
  completionTokens: number;
}

export class LLMClient {
  protected readonly cfg: LLMConfig;

  constructor(cfg: LLMConfig) {
    this.cfg = cfg;
  }

  get config(): LLMConfig {
    return this.cfg;
  }

  async chat(messages: ReadonlyArray<ChatMessage>): Promise<ChatResult> {
    let content = '';
    let promptTokens = 0;
    let completionTokens = 0;

    for await (const chunk of this.streamChat(messages)) {
      content += chunk.delta;
      if (chunk.promptTokens !== undefined) promptTokens = chunk.promptTokens;
      if (chunk.completionTokens !== undefined) completionTokens = chunk.completionTokens;
    }

    return { content, promptTokens, completionTokens };
  }

  async *streamChat(
    messages: ReadonlyArray<ChatMessage>,
  ): AsyncGenerator<{ delta: string; promptTokens?: number; completionTokens?: number }> {
    const started = Date.now();
    const controller = new AbortController();

    let idleTimer: NodeJS.Timeout = setTimeout(
      () => controller.abort(new Error('idle-timeout')),
      this.cfg.idleTimeoutMs,
    );
    const totalTimer = setTimeout(
      () => controller.abort(new Error('total-timeout')),
      this.cfg.totalTimeoutMs,
    );

    const resetIdle = () => {
      clearTimeout(idleTimer);
      idleTimer = setTimeout(
        () => controller.abort(new Error('idle-timeout')),
        this.cfg.idleTimeoutMs,
      );
    };

    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (this.cfg.apiKey) headers['Authorization'] = `Bearer ${this.cfg.apiKey}`;

    const url = `${this.cfg.baseUrl}/chat/completions`;

    try {
      const res = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: this.cfg.model,
          messages,
          temperature: this.cfg.temperature,
          max_tokens: this.cfg.maxTokens,
          stream: true,
        }),
        signal: controller.signal,
      });

      if (!res.ok) {
        throw new Error(`LLM HTTP ${res.status} from ${url}: ${await res.text()}`);
      }

      const reader = res.body?.getReader();
      if (!reader) throw new Error('LLM response has no body');

      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        resetIdle();

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';

        for (const rawLine of lines) {
          const line = rawLine.trim();
          if (!line.startsWith('data:')) continue;
          const data = line.slice(5).trim();
          if (data === '[DONE]') return;
          try {
            const json = JSON.parse(data) as {
              choices?: Array<{ delta?: { content?: string } }>;
              usage?: { prompt_tokens?: number; completion_tokens?: number };
            };
            const delta = json.choices?.[0]?.delta?.content;
            if (delta) {
              const chunk: { delta: string; promptTokens?: number; completionTokens?: number } = { delta };
              if (json.usage?.prompt_tokens !== undefined) chunk.promptTokens = json.usage.prompt_tokens;
              if (json.usage?.completion_tokens !== undefined) chunk.completionTokens = json.usage.completion_tokens;
              yield chunk;
            }
          } catch {
            continue;
          }
        }
      }
    } catch (err) {
      const e = err as Error;
      const cause = (e as { cause?: { code?: string; message?: string } }).cause;
      const detail = cause?.code ?? cause?.message ?? e.message;
      const elapsed = Math.round((Date.now() - started) / 1000);
      throw new Error(
        `LLM call failed at ${url} after ${elapsed}s (${detail}). ` +
        `provider=${this.cfg.provider} model=${this.cfg.model}`,
      );
    } finally {
      clearTimeout(idleTimer);
      clearTimeout(totalTimer);
    }
  }

  static fromEnv(): LLMClient {
    const provider = (process.env.MANINY_LLM_PROVIDER ?? 'ollama') as LLMConfig['provider'];
    const defaults: Record<string, string> = {
      openai: 'https://api.openai.com/v1',
      deepseek: 'https://api.deepseek.com/v1',
      openrouter: 'https://openrouter.ai/api/v1',
      ollama: 'http://127.0.0.1:11434/v1',
      custom: 'http://127.0.0.1:8080/v1',
    };
    const baseUrl =
      process.env.MANINY_LLM_BASE_URL ??
      defaults[provider] ??
      'http://127.0.0.1:11434/v1';
    const apiKey = process.env.MANINY_LLM_API_KEY;

    const cfg: LLMConfig = {
      provider,
      baseUrl,
      model: process.env.MANINY_LLM_MODEL ?? 'qwen2.5:0.5b',
      temperature: Number(process.env.MANINY_LLM_TEMPERATURE ?? 0.1),
      maxTokens: Number(process.env.MANINY_LLM_MAX_TOKENS ?? 256),
      idleTimeoutMs: Number(process.env.MANINY_LLM_IDLE_TIMEOUT_MS ?? 180000),
      totalTimeoutMs: Number(process.env.MANINY_LLM_TOTAL_TIMEOUT_MS ?? 900000),
      ...(apiKey !== undefined ? { apiKey } : {}),
    };
    return new LLMClient(cfg);
  }
}
