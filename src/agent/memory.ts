import type { AgentFinding, AgentObservation } from './types.js';
import { aggregateFindings } from './aggregator.js';
import type { PersistentStore } from './persistent-store.js';
import { prioritizeSubdomains, type PrioritizedTarget } from './prioritizer.js';

export class AgentMemory {
  private readonly observations: AgentObservation[] = [];
  private readonly findingsById = new Map<string, AgentFinding>();
  private readonly testedTargets = new Set<string>();

  constructor(private readonly store?: PersistentStore) {
    if (store) {
      for (const f of store.loadFindings()) this.findingsById.set(f.id, f);
      for (const o of store.loadObservations()) this.observations.push(o);
      for (const [action, target] of store.loadTestedTargets()) {
        this.testedTargets.add(`${action}::${target}`);
      }
    }
  }

  record(obs: AgentObservation): void {
    this.observations.push(obs);
    for (const f of obs.findings) this.findingsById.set(f.id, f);
    if (this.store) {
      this.store.saveObservation(obs);
      this.store.saveFindings(obs.actionId, obs.findings);
    }
  }

  markTested(target: string, action: string): void {
    this.testedTargets.add(`${action}::${target}`);
    this.store?.saveTestedTarget(action, target);
  }

  wasTested(target: string, action: string): boolean {
    return this.testedTargets.has(`${action}::${target}`);
  }

  allFindings(): AgentFinding[] {
    return [...this.findingsById.values()];
  }

  verifiedFindings(): AgentFinding[] {
    return this.allFindings().filter((f) => f.verified);
  }

  findingsForHost(host: string): AgentFinding[] {
    return this.allFindings().filter((f) => f.host === host);
  }

  distinctHosts(): string[] {
    return [...new Set(this.allFindings().map((f) => f.host))];
  }

  recentObservations(n = 3): AgentObservation[] {
    return this.observations.slice(-n);
  }

  observationCount(): number {
    return this.observations.length;
  }

  priorityTargets(limit = 20): PrioritizedTarget[] {
    const subs = this.allFindings()
      .filter((f) => f.type === 'subdomain')
      .map((f) => f.host);
    return prioritizeSubdomains(subs, limit);
  }

  toContext(maxGroups = 10): string {
    const agg = aggregateFindings(this.verifiedFindings());
    const recent = this.recentObservations().map((o) => ({
      action: o.actionId,
      success: o.success,
      summary: o.summary.slice(0, 80),
    }));

    return JSON.stringify({
      totalFindings: agg.totals.raw,
      bySeverity: agg.totals.bySeverity,
      groups: agg.groups.slice(0, maxGroups).map((g) => ({
        type: g.type,
        severity: g.severity,
        count: g.count,
        sampleHosts: g.hosts.slice(0, 3),
      })),
      priorityTargets: this.priorityTargets(15).map((t) => ({
        host: t.host,
        score: t.score,
        reasons: t.reasons,
      })),
      recent,
      tested: [...this.testedTargets].slice(-50),
    });
  }
}
