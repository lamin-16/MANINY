import { fetchUrl } from '../utils/http-client.js';
import { generateFindingId } from '../utils/deduplicator.js';
import { EMPTY_RESULT, type ToolAdapter, type AdapterOptions, type AdapterResult } from './adapter-base.js';
import type { Finding, Severity } from '../types.js';

export interface BurpConfig {
  apiUrl:   string;   // e.g. http://localhost:1337
  apiKey:   string;
}

interface BurpIssue {
  issue_type:    { type_index: number; name: string; description: string; };
  severity:      string;
  confidence:    string;
  origin:        string;
  path:          string;
  evidence?:     Array<{ request_response?: { request?: { request_raw?: string } } }>;
}

interface BurpScanResult {
  id:       string;
  status:   string;
  issue_events: Array<{ issue: BurpIssue }>;
}

const SEV_MAP: Record<string, Severity> = {
  high: 'high', medium: 'medium', low: 'low', info: 'info', critical: 'critical',
};

const EXPL_MAP: Record<Severity, number> = {
  critical: 88, high: 65, medium: 40, low: 18, info: 3,
};

export class BurpSuiteAdapter implements ToolAdapter {
  readonly name   = 'burpsuite';
  readonly binary = 'burpsuite';
  available       = false;
  version: string | null = null;

  private config: BurpConfig | null = null;

  withConfig(cfg: BurpConfig): this {
    this.config  = cfg;
    return this;
  }

  async detect(): Promise<void> {
    if (!this.config) return;
    const resp = await fetchUrl(`${this.config.apiUrl}/v0.1/`, {
      headers: { 'X-Collaborator-Auth-Token': this.config.apiKey },
      timeoutMs: 5_000,
    });
    this.available = !resp.error && resp.status < 400;
    if (this.available) this.version = 'Burp Enterprise REST API';
  }

  async run(targets: string[], opts: AdapterOptions = {}): Promise<AdapterResult> {
    if (!this.available || !this.config) {
      return { ...EMPTY_RESULT, errors: ['Burp Suite REST API not configured or unreachable'] };
    }

    const scanIds: string[] = [];
    const errors:  string[] = [];

    for (const target of targets) {
      const created = await this.createScan(target, opts);
      if (created) scanIds.push(created);
      else errors.push(`Failed to start Burp scan for: ${target}`);
    }

    if (scanIds.length === 0) return { ...EMPTY_RESULT, errors };

    await this.waitForScans(scanIds, opts.timeoutMs ?? 600_000);

    const findings: Finding[] = [];
    for (const id of scanIds) {
      findings.push(...await this.fetchIssues(id));
    }

    return { findings, targets, raw: JSON.stringify(scanIds), errors };
  }

  private async createScan(target: string, opts: AdapterOptions): Promise<string | null> {
    if (!this.config) return null;

    const body = JSON.stringify({
      scope: { include: [{ rule: target }] },
      scan_configurations: [{ name: 'Crawl and Audit - Lightweight' }],
    });

    const resp = await fetchUrl(`${this.config.apiUrl}/v0.1/scan`, {
      method:  'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Collaborator-Auth-Token': this.config.apiKey,
      },
      body,
      timeoutMs: 15_000,
    });

    if (resp.error || resp.status >= 400) return null;

    try {
      const data = JSON.parse(resp.body) as { id?: string };
      return data.id ?? null;
    } catch {
      return null;
    }
  }

  private async waitForScans(ids: string[], timeoutMs: number): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    const pending  = new Set(ids);

    while (pending.size > 0 && Date.now() < deadline) {
      await new Promise(r => setTimeout(r, 10_000));

      for (const id of [...pending]) {
        const status = await this.getScanStatus(id);
        if (status === 'succeeded' || status === 'failed') pending.delete(id);
      }
    }
  }

  private async getScanStatus(id: string): Promise<string> {
    if (!this.config) return 'failed';
    const resp = await fetchUrl(`${this.config.apiUrl}/v0.1/scan/${id}`, {
      headers: { 'X-Collaborator-Auth-Token': this.config.apiKey },
      timeoutMs: 10_000,
    });
    if (resp.error) return 'failed';
    try {
      const data = JSON.parse(resp.body) as BurpScanResult;
      return data.status;
    } catch {
      return 'failed';
    }
  }

  private async fetchIssues(id: string): Promise<Finding[]> {
    if (!this.config) return [];
    const resp = await fetchUrl(`${this.config.apiUrl}/v0.1/scan/${id}`, {
      headers: { 'X-Collaborator-Auth-Token': this.config.apiKey },
      timeoutMs: 15_000,
    });
    if (resp.error || resp.status >= 400) return [];

    try {
      const data = JSON.parse(resp.body) as BurpScanResult;
      return (data.issue_events ?? []).map(({ issue }) => {
        const severity = SEV_MAP[issue.severity.toLowerCase()] ?? 'info';
        const url      = `${issue.origin}${issue.path}`;
        let host = issue.origin;
        let path = issue.path;
        try { const u = new URL(url); host = u.hostname; path = u.pathname; } catch { /* ok */ }

        const finding: Finding = {
          id:                generateFindingId(host, path, 'burp', issue.issue_type.name),
          host, path, url,
          severity,
          category:          'burpsuite',
          title:             `[Burp] ${issue.issue_type.name}`,
          description:       issue.issue_type.description,
          evidence:          `Confidence: ${issue.confidence} | Origin: ${issue.origin}`,
          status:            severity === 'critical' || severity === 'high'
                               ? 'verified_exploitable'
                               : 'potential',
          exploitability:    EXPL_MAP[severity],
          reproductionSteps: [],
          remediationHint:   'Review the Burp Suite issue details for remediation guidance.',
          source:            'live',
          timestamp:         new Date().toISOString(),
        };
        return finding;
      });
    } catch {
      return [];
    }
  }
}
