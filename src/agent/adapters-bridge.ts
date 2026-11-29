import { runProcess, parseNdjson } from '../adapters/adapter-base.js';
import type { ToolRunner } from './tool-dispatcher.js';
import type { AgentFinding } from './types.js';
import { randomUUID } from 'node:crypto';

async function binaryExists(name: string): Promise<boolean> {
  try {
    await runProcess(name, ['-version']);
    return true;
  } catch {
    return false;
  }
}

export function buildSubfinderRunner(): ToolRunner {
  return {
    name: 'subfinder',
    async available() {
      return binaryExists('subfinder');
    },
    async run(target): Promise<AgentFinding[]> {
      const { stdout } = await runProcess('subfinder', ['-d', target, '-silent']);
      const subs = stdout.split('\n').map((s) => s.trim()).filter(Boolean);
      return subs.map<AgentFinding>((sub) => ({
        id: randomUUID(),
        type: 'subdomain',
        severity: 'info',
        host: sub,
        url: `https://${sub}`,
        evidence: `Discovered subdomain: ${sub}`,
        verified: true,
      }));
    },
  };
}

export function buildNucleiRunner(): ToolRunner {
  return {
    name: 'nuclei',
    async available() {
      return binaryExists('nuclei');
    },
    async run(target): Promise<AgentFinding[]> {
      const { stdout } = await runProcess('nuclei', ['-u', target, '-jsonl', '-silent']);
      type NucleiRow = {
        'template-id': string;
        info: { severity: string };
        'matched-at': string;
        host: string;
      };
      return parseNdjson<NucleiRow>(stdout).map<AgentFinding>((r) => ({
        id: randomUUID(),
        type: r['template-id'],
        severity: (r.info.severity as AgentFinding['severity']) ?? 'info',
        host: r.host,
        url: r['matched-at'],
        evidence: `Template ${r['template-id']} matched`,
        verified: true,
      }));
    },
  };
}
