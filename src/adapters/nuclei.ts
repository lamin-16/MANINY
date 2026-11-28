import { generateFindingId } from '../utils/deduplicator.js';
import {
  runProcess, detectBinary, parseNdjson, EMPTY_RESULT,
  type ToolAdapter, type AdapterOptions, type AdapterResult,
} from './adapter-base.js';
import type { Finding, Severity } from '../types.js';

interface NucleiEntry {
  'template-id':  string;
  info: {
    name:         string;
    severity:     string;
    description?: string;
    tags?:        string[];
    reference?:   string[];
  };
  'matched-at':   string;
  host?:          string;
  matched?:       string;
  'curl-command'?: string;
}

const SEVERITY_MAP: Record<string, Severity> = {
  critical: 'critical',
  high:     'high',
  medium:   'medium',
  low:      'low',
  info:     'info',
  unknown:  'info',
};

const EXPLOITABILITY_MAP: Record<Severity, number> = {
  critical: 90, high: 68, medium: 42, low: 20, info: 5,
};

export class NucleiAdapter implements ToolAdapter {
  readonly name   = 'nuclei';
  readonly binary = 'nuclei';
  available       = false;
  version: string | null = null;

  async detect(): Promise<void> {
    this.version   = await detectBinary(this.binary);
    this.available = this.version !== null;
  }

  async run(targets: string[], opts: AdapterOptions = {}): Promise<AdapterResult> {
    if (!this.available) return { ...EMPTY_RESULT, errors: ['nuclei not installed'] };

    const args = [
      ...targets.flatMap(t => ['-u', t]),
      '-json', '-silent', '-no-color',
      '-severity', 'critical,high,medium,low',
    ];

    if (opts.rateLimit) args.push('-rate-limit', String(opts.rateLimit));
    if (opts.extraArgs) args.push(...opts.extraArgs);

    const result = await runProcess(this.binary, args, opts.timeoutMs ?? 300_000);

    const entries  = parseNdjson<NucleiEntry>(result.stdout);
    const findings: Finding[] = entries.map(e => {
      const severity  = SEVERITY_MAP[e.info.severity.toLowerCase()] ?? 'info';
      const matchedAt = e['matched-at'];
      let host = matchedAt;
      let path = '/';
      try {
        const u = new URL(matchedAt);
        host = u.hostname;
        path = u.pathname;
      } catch { /* ok */ }

      const steps: string[] = [];
      if (e['curl-command']) steps.push(`Reproduce: ${e['curl-command']}`);

      return {
        id:                generateFindingId(host, path, 'nuclei', e['template-id']),
        host, path, url:   matchedAt,
        severity,
        category:          'nuclei',
        title:             `[nuclei] ${e.info.name}`,
        description:       e.info.description ?? e.info.name,
        evidence:          `Template: ${e['template-id']} | Matched at: ${matchedAt}`,
        status:            severity === 'critical' || severity === 'high'
                             ? 'verified_exploitable'
                             : 'potential',
        exploitability:    EXPLOITABILITY_MAP[severity],
        reproductionSteps: steps,
        remediationHint:   e.info.reference?.[0]
                             ? `See: ${e.info.reference[0]}`
                             : 'Review and patch the identified vulnerability.',
        source:    'live',
        timestamp: new Date().toISOString(),
      };
    });

    return {
      findings,
      targets:  targets,
      raw:      result.stdout,
      errors:   result.code !== 0 && result.stderr
                  ? [result.stderr.slice(0, 300)]
                  : [],
    };
  }
}
