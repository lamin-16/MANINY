import type { Finding } from '../types.js';

export type Capability =
  | 'auth:user_session'
  | 'auth:admin_session'
  | 'auth:forge_tokens'
  | 'data:cross_origin_read'
  | 'data:other_user_data'
  | 'data:database_read'
  | 'data:database_write'
  | 'net:internal_network'
  | 'net:internal_ports'
  | 'cloud:iam_credentials'
  | 'cloud:cloud_resources'
  | 'fs:read_files'
  | 'infra:subdomain_control'
  | 'compromise:full_app'
  | 'compromise:full_cloud'
  | 'compromise:data_exfil';

interface FindingRole {
  requires: Capability[];
  provides: Capability[];
  step: string;
}

interface GraphNode {
  finding: Finding;
  role: FindingRole;
}

export interface AttackChainStep {
  findingId: string;
  title: string;
  severity: string;
  stepDescription: string;
}

export interface AttackPath {
  id: string;
  goal: Capability;
  goalSeverity: 'critical' | 'high' | 'medium';
  steps: AttackChainStep[];
  estimatedImpact: string;
  duration: 'minutes' | 'hours' | 'days';
}

const GOAL_SEVERITY: Record<Capability, 'critical' | 'high' | 'medium' | null> = {
  'compromise:full_cloud': 'critical',
  'compromise:full_app': 'critical',
  'compromise:data_exfil': 'high',
  'cloud:iam_credentials': 'critical',
  'fs:read_files': 'high',
  'net:internal_ports': 'medium',
  'auth:admin_session': 'critical',
  'data:database_write': 'critical',
  'data:database_read': 'high',
  'data:other_user_data': 'high',
  'data:cross_origin_read': 'medium',
  'auth:forge_tokens': 'critical',
  'auth:user_session': 'high',
  'net:internal_network': 'medium',
  'cloud:cloud_resources': 'critical',
  'infra:subdomain_control': 'high',
};

function classifyFinding(f: Finding): FindingRole | null {
  const t = (f.title || '').toLowerCase();
  const c = (f.category || '').toLowerCase();

  if (c === 'injection' && (t.includes('sql') || t.includes('behavioral'))) {
    return {
      requires: [],
      provides: ['data:database_read'],
      step: `Extract data via injection on ${new URL(f.url).pathname}`,
    };
  }

  if (c === 'injection' && t.includes('xss')) {
    return {
      requires: [],
      provides: ['auth:user_session'],
      step: `Steal user session via XSS at ${new URL(f.url).pathname}`,
    };
  }

  if (c === 'ssrf') {
    return {
      requires: [],
      provides: ['net:internal_network', 'cloud:iam_credentials'],
      step: `Pivot to internal network via SSRF at ${new URL(f.url).pathname}`,
    };
  }

  if (c === 'traversal') {
    return {
      requires: [],
      provides: ['fs:read_files'],
      step: `Read sensitive files via path traversal`,
    };
  }

  if (c === 'auth' && t.includes('idor')) {
    return {
      requires: ['auth:user_session'],
      provides: ['data:other_user_data'],
      step: `Access other users' data via IDOR`,
    };
  }

  if (c === 'cors' && t.includes('permissive') && !t.includes('vary')) {
    return {
      requires: ['auth:user_session'],
      provides: ['data:cross_origin_read'],
      step: `Cross-origin read of authenticated data`,
    };
  }

  if (c === 'auth' && (t.includes('jwt') || t.includes('token'))) {
    return {
      requires: [],
      provides: ['auth:forge_tokens'],
      step: `Forge authentication tokens`,
    };
  }

  if (t.includes('takeover') || t.includes('subdomain takeover')) {
    return {
      requires: [],
      provides: ['infra:subdomain_control'],
      step: `Take control of subdomain`,
    };
  }

  return null;
}


const DERIVATION_RULES: Array<{ produces: Capability; from: Capability[] }> = [
  { produces: 'net:internal_ports', from: ['net:internal_network'] },
  { produces: 'cloud:cloud_resources', from: ['cloud:iam_credentials'] },
  { produces: 'compromise:full_cloud', from: ['cloud:iam_credentials'] },
  { produces: 'compromise:full_app', from: ['auth:forge_tokens'] },
  { produces: 'compromise:full_app', from: ['auth:admin_session'] },
  { produces: 'compromise:data_exfil', from: ['data:database_read'] },
  { produces: 'compromise:data_exfil', from: ['data:other_user_data'] },
  { produces: 'compromise:data_exfil', from: ['data:cross_origin_read', 'auth:user_session'] },
  { produces: 'compromise:data_exfil', from: ['fs:read_files'] },
];

function applyDerivations(available: Set<Capability>): boolean {
  let changed = false;
  for (const rule of DERIVATION_RULES) {
    if (available.has(rule.produces)) continue;
    if (!rule.from.every((r) => available.has(r))) continue;
    available.add(rule.produces);
    changed = true;
  }
  return changed;
}

function expandCapabilities(
  available: Set<Capability>,
  nodes: GraphNode[],
): { newCapabilities: Set<Capability>; newlyUsable: GraphNode[] } {
  const newCaps = new Set<Capability>();
  const usable: GraphNode[] = [];

  for (const node of nodes) {
    if (!node.role.requires.every((req) => available.has(req))) continue;
    let added = false;
    for (const cap of node.role.provides) {
      if (!available.has(cap)) {
        newCaps.add(cap);
        added = true;
      }
    }
    if (added || node.role.requires.length === 0) usable.push(node);
  }

  return { newCapabilities: newCaps, newlyUsable: usable };
}

function buildPaths(
  findings: Finding[],
): AttackPath[] {
  const nodes: GraphNode[] = [];
  for (const f of findings) {
    const role = classifyFinding(f);
    if (role) nodes.push({ finding: f, role });
  }

  const paths: AttackPath[] = [];
  let pathCounter = 0;

  for (const startNode of nodes) {

    const available = new Set<Capability>();
    for (const cap of startNode.role.provides) available.add(cap);

    const steps: AttackChainStep[] = [
      {
        findingId: startNode.finding.id,
        title: startNode.finding.title,
        severity: startNode.finding.severity,
        stepDescription: startNode.role.step,
      },
    ];

    const used = new Set<string>([startNode.finding.id]);
    while (applyDerivations(available)) {}
    let changed = true;

    while (changed) {
      changed = false;
      for (const node of nodes) {
        if (used.has(node.finding.id)) continue;
        if (!node.role.requires.every((req) => available.has(req))) continue;

        let addsNew = false;
        for (const cap of node.role.provides) {
          if (!available.has(cap)) {
            available.add(cap);
            addsNew = true;
          }
        }
        if (!addsNew) continue;

        used.add(node.finding.id);
        steps.push({
          findingId: node.finding.id,
          title: node.finding.title,
          severity: node.finding.severity,
          stepDescription: node.role.step,
        });
        while (applyDerivations(available)) {}
        changed = true;
      }
    }

    const reachedGoals: Capability[] = [];
    for (const cap of available) {
      const sev = GOAL_SEVERITY[cap];
      if (sev && cap.startsWith('compromise:')) reachedGoals.push(cap);
    }

    if (reachedGoals.length === 0) continue;

    const topGoal = reachedGoals.sort((a, b) => {
      const sa = GOAL_SEVERITY[a] === 'critical' ? 3 : GOAL_SEVERITY[a] === 'high' ? 2 : 1;
      const sb = GOAL_SEVERITY[b] === 'critical' ? 3 : GOAL_SEVERITY[b] === 'high' ? 2 : 1;
      return sb - sa;
    })[0]!;

    const goalSeverity = GOAL_SEVERITY[topGoal] ?? 'medium';

    let impact = 'Limited data exposure';
    let duration: AttackPath['duration'] = 'hours';
    if (topGoal === 'compromise:full_cloud') {
      impact = 'Full cloud account takeover (IAM role assumed)';
      duration = 'minutes';
    } else if (topGoal === 'compromise:full_app') {
      impact = 'Full application compromise (admin access)';
      duration = 'minutes';
    } else if (topGoal === 'compromise:data_exfil') {
      impact = 'Exfiltration of sensitive user data';
      duration = 'hours';
    }

    pathCounter++;
    paths.push({
      id: `path-${pathCounter}-${startNode.finding.id.slice(0, 6)}`,
      goal: topGoal,
      goalSeverity,
      steps,
      estimatedImpact: impact,
      duration,
    });
  }

  return paths
    .sort((a, b) => {
      const sa = a.goalSeverity === 'critical' ? 3 : a.goalSeverity === 'high' ? 2 : 1;
      const sb = b.goalSeverity === 'critical' ? 3 : b.goalSeverity === 'high' ? 2 : 1;
      if (sa !== sb) return sb - sa;
      return b.steps.length - a.steps.length;
    })
    .slice(0, 10);
}

export function planAttackPaths(findings: Finding[]): AttackPath[] {
  if (!findings || findings.length === 0) return [];
  const paths = buildPaths(findings);
  if (paths.length > 0) {
    process.stderr.write(`[state-machine] Found ${paths.length} attack path(s)\n`);
    for (const p of paths) {
      process.stderr.write(
        `[state-machine]   ${p.goalSeverity.toUpperCase()} -> ${p.goal} (${p.steps.length} steps)\n`,
      );
    }
  }
  return paths;
}
