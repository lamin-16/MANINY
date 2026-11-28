import { buildFinding } from '../stages/stage-utils.js';
import {
  runProcess, detectBinary, parseNdjson, EMPTY_RESULT,
  type ToolAdapter, type AdapterOptions, type AdapterResult,
} from './adapter-base.js';

interface KatanaEntry {
  request?: { endpoint?: string; url?: string };
  endpoint?: string;
}

export class KatanaAdapter implements ToolAdapter {
  readonly name   = 'katana';
  readonly binary = 'katana';
  available       = false;
  version: string | null = null;

  async detect(): Promise<void> {
    this.version   = await detectBinary(this.binary);
    this.available = this.version !== null;
  }

  async run(targets: string[], opts: AdapterOptions = {}): Promise<AdapterResult> {
    if (!this.available) return { ...EMPTY_RESULT, errors: ['katana not installed'] };

    const args = [
      ...targets.flatMap(t => ['-u', t]),
      '-json', '-silent', '-no-color',
      '-depth', '3',
      '-js-crawl',
    ];

    if (opts.rateLimit) args.push('-rate-limit', String(opts.rateLimit));
    if (opts.extraArgs) args.push(...opts.extraArgs);

    const result = await runProcess(this.binary, args, opts.timeoutMs ?? 180_000);

    const entries = parseNdjson<KatanaEntry>(result.stdout);
    const urls = [...new Set(
      entries
        .map(e => e.request?.endpoint ?? e.request?.url ?? e.endpoint)
        .filter((u): u is string => !!u)
    )];

    const findings = urls.map(url => {
      let host = url;
      try { host = new URL(url).hostname; } catch { /* ok */ }
      return buildFinding({
        host, path: (() => { try { return new URL(url).pathname; } catch { return '/'; } })(),
        url,
        severity: 'info', category: 'discovery',
        title:    `Endpoint Crawled: ${url}`,
        description: `katana crawled this endpoint during JavaScript-aware spider pass.`,
        evidence:    `Crawled URL: ${url}`,
        exploitability: 0,
        remediationHint: 'Review all discovered endpoints for unintended exposure.',
        source: 'live',
      });
    });

    return {
      findings,
      targets:  urls,
      raw:      result.stdout,
      errors:   result.code !== 0 ? [result.stderr.slice(0, 300)] : [],
    };
  }
}
