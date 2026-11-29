export interface PrioritizedTarget {
  host: string;
  score: number;
  reasons: string[];
}

const HIGH_VALUE_KEYWORDS: ReadonlyArray<{ kw: string; weight: number }> = [
  { kw: 'admin', weight: 10 },
  { kw: 'jenkins', weight: 10 },
  { kw: 'gitlab', weight: 10 },
  { kw: 'api', weight: 9 },
  { kw: 'internal', weight: 9 },
  { kw: 'intranet', weight: 9 },
  { kw: 'dev', weight: 8 },
  { kw: 'staging', weight: 8 },
  { kw: 'jira', weight: 8 },
  { kw: 'database', weight: 8 },
  { kw: 'ssh', weight: 8 },
  { kw: 'stage', weight: 7 },
  { kw: 'vpn', weight: 7 },
  { kw: 'sso', weight: 7 },
  { kw: 'auth', weight: 7 },
  { kw: 'backup', weight: 7 },
  { kw: 'cpanel', weight: 7 },
  { kw: 'whm', weight: 7 },
  { kw: 'confluence', weight: 7 },
  { kw: 'test', weight: 6 },
  { kw: 'qa', weight: 6 },
  { kw: 'uat', weight: 6 },
  { kw: 'portal', weight: 6 },
  { kw: 'login', weight: 6 },
  { kw: 'redis', weight: 6 },
  { kw: 'mongo', weight: 6 },
  { kw: 'webmail', weight: 6 },
  { kw: 'beta', weight: 5 },
  { kw: 'dashboard', weight: 5 },
  { kw: 'mail', weight: 5 },
  { kw: 'smtp', weight: 5 },
  { kw: 'prod', weight: 4 },
];

const NOISE_KEYWORDS: ReadonlyArray<string> = [
  'autodiscover', 'autoconfig', 'lyncdiscover', 'sip', 'wpad', 'isatap',
];

export function prioritizeSubdomains(
  hosts: ReadonlyArray<string>,
  limit = 40,
): PrioritizedTarget[] {
  const scored = hosts.map((host) => {
    const lower = host.toLowerCase();
    let score = 0;
    const reasons: string[] = [];

    for (const { kw, weight } of HIGH_VALUE_KEYWORDS) {
      if (lower.includes(kw)) {
        score += weight;
        reasons.push(kw);
      }
    }

    for (const noise of NOISE_KEYWORDS) {
      if (lower.includes(noise)) {
        score -= 5;
        reasons.push(`noise:${noise}`);
      }
    }

    const sub = lower.split('.')[0] ?? '';
    if (/^ip-/.test(sub)) {
      score -= 2;
      reasons.push('ip-prefix');
    }
    if (/^[0-9a-f-]{10,}$/.test(sub)) {
      score -= 3;
      reasons.push('hash-like');
    }

    return { host, score, reasons };
  });

  return scored
    .filter((t) => t.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, limit);
}
