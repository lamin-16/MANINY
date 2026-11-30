import { readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';
import { pathToFileURL } from 'node:url';
import type { Plugin } from './types.js';
import { registry } from './registry.js';

export function registerBuiltIns(plugins: Plugin[]): void {
  for (const p of plugins) registry.register(p, 'built-in');
}

export async function loadUserPlugins(): Promise<void> {
  const dir = join(homedir(), '.maniny', 'plugins');
  if (!existsSync(dir)) return;

  let files: string[];
  try {
    files = readdirSync(dir).filter((f) => f.endsWith('.js') || f.endsWith('.mjs'));
  } catch {
    return;
  }

  for (const file of files) {
    const full = join(dir, file);
    try {
      const mod = (await import(pathToFileURL(full).href)) as Record<string, unknown>;
      const candidate = mod.default ?? mod.plugin;
      const plugin = validatePlugin(candidate);
      if (!plugin) {
        process.stderr.write(`[plugins] invalid ${file}: missing name/version/hooks\n`);
        continue;
      }
      registry.register(plugin, 'user', full);
    } catch (err) {
      process.stderr.write(`[plugins] load failed ${file}: ${(err as Error).message}\n`);
    }
  }
}

function validatePlugin(p: unknown): Plugin | null {
  if (!p || typeof p !== 'object') return null;
  const o = p as Record<string, unknown>;
  if (typeof o.name !== 'string' || typeof o.version !== 'string') return null;
  if (!o.hooks || typeof o.hooks !== 'object') return null;
  const plugin: Plugin = {
    name: o.name,
    version: o.version,
    hooks: o.hooks as Plugin['hooks'],
  };
  if (typeof o.description === 'string') plugin.description = o.description;
  return plugin;
}
