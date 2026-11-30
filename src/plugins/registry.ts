import type {
  Plugin,
  PluginContext,
  HttpRequest,
  HttpResponse,
  Finding,
  PluginMeta,
} from './types.js';

export class PluginRegistry {
  private readonly plugins: Plugin[] = [];
  private readonly sources = new Map<string, 'built-in' | 'user'>();
  private readonly paths = new Map<string, string>();
  private readonly disabled = new Set<string>();

  register(plugin: Plugin, source: 'built-in' | 'user' = 'built-in', path?: string): void {
    if (this.plugins.some((p) => p.name === plugin.name)) {
      process.stderr.write(`[plugins] duplicate ignored: ${plugin.name}\n`);
      return;
    }
    this.plugins.push(plugin);
    this.sources.set(plugin.name, source);
    if (path) this.paths.set(plugin.name, path);
  }

  disable(name: string): void {
    this.disabled.add(name);
  }

  enable(name: string): void {
    this.disabled.delete(name);
  }

  list(): PluginMeta[] {
    return this.plugins.map((p) => {
      const meta: PluginMeta = {
        name: p.name,
        version: p.version,
        description: p.description ?? '',
        source: this.sources.get(p.name) ?? 'built-in',
      };
      const path = this.paths.get(p.name);
      if (path) meta.path = path;
      return meta;
    });
  }

  count(): number {
    return this.active().length;
  }

  private active(): Plugin[] {
    return this.plugins.filter((p) => !this.disabled.has(p.name));
  }

  applyBeforeRequest(req: HttpRequest, ctx: PluginContext): HttpRequest {
    let current = req;
    for (const p of this.active()) {
      if (!p.hooks.beforeRequest) continue;
      try {
        const next = p.hooks.beforeRequest(current, ctx);
        if (next) current = next;
      } catch (err) {
        process.stderr.write(`[plugins] ${p.name}.beforeRequest: ${(err as Error).message}\n`);
      }
    }
    return current;
  }

  applyAfterResponse(res: HttpResponse, ctx: PluginContext): void {
    for (const p of this.active()) {
      if (!p.hooks.afterResponse) continue;
      try {
        p.hooks.afterResponse(res, ctx);
      } catch (err) {
        process.stderr.write(`[plugins] ${p.name}.afterResponse: ${(err as Error).message}\n`);
      }
    }
  }

  applyMutatePayload(payload: string, ctx: PluginContext): string[] {
    const out: string[] = [];
    for (const p of this.active()) {
      if (!p.hooks.mutatePayload) continue;
      try {
        out.push(...p.hooks.mutatePayload(payload, ctx));
      } catch (err) {
        process.stderr.write(`[plugins] ${p.name}.mutatePayload: ${(err as Error).message}\n`);
      }
    }
    return out;
  }

  applyAnalyzeFinding(finding: Finding, ctx: PluginContext): Finding | null {
    let current: Finding | null = finding;
    for (const p of this.active()) {
      if (!current) break;
      if (!p.hooks.analyzeFinding) continue;
      try {
        current = p.hooks.analyzeFinding(current, ctx);
      } catch (err) {
        process.stderr.write(`[plugins] ${p.name}.analyzeFinding: ${(err as Error).message}\n`);
      }
    }
    return current;
  }
}

export const registry = new PluginRegistry();
