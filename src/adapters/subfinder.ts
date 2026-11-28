import { buildFinding } from '../stages/stage-utils.js';
import {
  runProcess, detectBinary, EMPTY_RESULT,
  type ToolAdapter, type AdapterOptions, type AdapterResult,
} from './adapter-base.js';

export class SubfinderAdapter implements ToolAdapter {
  readonly name   = 'subfinder';
  readonly binary = 'subfinder';
  available       = false;
  version: string | null = null;

  async detect(): Promise<void> {
    this.version  = await detectBinary(this.binary);
    this.available = this.version !== null;
  }

  async run(targets: string[], opts: AdapterOptions = {}): Promise<AdapterResult> {
    if (!this.available) return { ...EMPTY_RESULT, errors: ['subfinder not installed'] };

    const domains = targets.map(t => {
      try { return new URL(t).hostname; } catch { return t; }
    }).filter(Boolean);

    const discovered: string[] = [];
    const errors:     string[] = [];

    for (const domain of domains) {
      const args = ['-d', domain, '-silent', '-o', '-'];
      if (opts.rateLimit) args.push('-rate-limit', String(opts.rateLimit));
      args.push(...(opts.extraArgs ?? []));

      const result = await runProcess(this.binary, args, opts.timeoutMs ?? 120_000);

      if (result.code !== 0 && result.stderr) {
        errors.push(`subfinder(${domain}): ${result.stderr.slice(0, 200)}`);
        continue;
      }

      const lines = result.stdout.split('\n').map(l => l.trim()).filter(Boolean);
      discovered.push(...lines.map(d => `https://${d}`));
    }

    const findings = discovered.map(url => {
      let host = url;
      try { host = new URL(url).hostname; } catch { /* ok */ }
      return buildFinding({
        host, path: '/', url,
        severity: 'info', category: 'discovery',
        title:    `Subdomain Discovered: ${host}`,
        description: `subfinder enumerated the subdomain '${host}' as alive and resolvable.`,
        evidence:    `Found by: subfinder`,
        exploitability: 0,
        remediationHint: 'Review subdomain exposure; ensure unused subdomains are removed.',
        source: 'live',
      });
    });

    return { findings, targets: discovered, raw: discovered.join('\n'), errors };
  }
}
