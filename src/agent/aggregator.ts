import type { AgentFinding } from './types.js';

export interface AggregatedGroup {
  readonly type: string;
  readonly severity: string;
  readonly count: number;
  readonly hosts: ReadonlyArray<string>;
  readonly sampleEvidence: string;
}

export interface AggregatedReport {
  readonly groups: ReadonlyArray<AggregatedGroup>;
  readonly totals: {
    readonly raw: number;
    readonly uniqueTypes: number;
    readonly bySeverity: Readonly<Record<string, number>>;
  };
}

export function aggregateFindings(findings: ReadonlyArray<AgentFinding>): AggregatedReport {
  const byKey = new Map<string, AgentFinding[]>();
  const bySeverity: Record<string, number> = {};

  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
    const key = `${f.severity}::${f.type}`;
    const arr = byKey.get(key);
    if (arr) arr.push(f);
    else byKey.set(key, [f]);
  }

  const groups: AggregatedGroup[] = [];
  for (const [, arr] of byKey) {
    const first = arr[0];
    if (!first) continue;
    const hosts = [...new Set(arr.map((f) => f.host))];
    groups.push({
      type: first.type,
      severity: first.severity,
      count: arr.length,
      hosts: hosts.slice(0, 20),
      sampleEvidence: first.evidence,
    });
  }

  groups.sort((a, b) => severityRank(b.severity) - severityRank(a.severity));

  return {
    groups,
    totals: {
      raw: findings.length,
      uniqueTypes: byKey.size,
      bySeverity,
    },
  };
}

function severityRank(s: string): number {
  return ({ critical: 5, high: 4, medium: 3, low: 2, info: 1 } as Record<string, number>)[s] ?? 0;
}
