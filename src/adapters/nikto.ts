import { buildFinding } from '../stages/stage-utils.js';
import {
  runProcess, detectBinary, EMPTY_RESULT,
  type ToolAdapter, type AdapterOptions, type AdapterResult,
} from './adapter-base.js';

const NIKTO_FINDING_PATTERN = /^\+\s+(.+):\s+(.+)$/;

export class NiktoAdapter implements ToolAdapter {
  readonly name   = 'nikto';
  readonly binary = 'nikto';
  available       = false;
  version: string | null = null;

  async detect(): Promise<void> {
    this.version   = await detectBinary(this.binary);
    this.available = this.version !== null;
  }

  async run(targets: string[], opts: AdapterOptions = {}): Promise<AdapterResult> {
    if (!this.available) return { ...EMPTY_RESULT, errors: ['nikto not installed'] };

    const findings = [];
    const errors   = [];
    let   raw      = '';

    for (const target of targets) {
      let host = target;
      try { host = new URL(target).hostname; } catch { /* ok */ }

      const args = [
        '-h', target,
        '-nointeractive', '-no404',
        '-Format', 'txt',
        ...(opts.extraArgs ?? []),
      ];

      const result = await runProcess(this.binary, args, opts.timeoutMs ?? 180_000);
      raw += result.stdout;

      if (result.code !== 0 && !result.stdout) {
        errors.push(`nikto(${target}): ${result.stderr.slice(0, 200)}`);
        continue;
      }

      for (const line of result.stdout.split('\n')) {
        const match = NIKTO_FINDING_PATTERN.exec(line.trim());
        if (!match) continue;

        const [, key, detail] = match as unknown as [string, string, string];
        const isCritical = /xss|sql|rce|traversal|injection|remote code/i.test(detail);
        const isHigh     = /header.*missing|misconfiguration|outdated|vulnerable/i.test(detail);

        findings.push(buildFinding({
          host, path: '/', url: target,
          severity:       isCritical ? 'high' : isHigh ? 'medium' : 'low',
          category:       'nikto',
          title:          `[nikto] ${key.trim()}`,
          description:    detail.trim(),
          evidence:       `nikto output line: ${line.trim()}`,
          exploitability: isCritical ? 55 : isHigh ? 30 : 15,
          remediationHint: 'Review the nikto finding and apply the appropriate security control.',
          source: 'live',
        }));
      }
    }

    return { findings, targets, raw, errors };
  }
}
