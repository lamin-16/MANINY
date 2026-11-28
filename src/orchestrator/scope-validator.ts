import { readFile } from 'node:fs/promises';
import type { BountyScope } from '../types.js';

export class ScopeError extends Error {}

export async function loadScope(filePath: string): Promise<BountyScope> {
  let raw: string;
  try {
    raw = await readFile(filePath, 'utf-8');
  } catch {
    throw new ScopeError(`Cannot read scope file: ${filePath}`);
  }

  let scope: BountyScope;
  try {
    scope = JSON.parse(raw) as BountyScope;
  } catch {
    throw new ScopeError(`Scope file is not valid JSON: ${filePath}`);
  }

  if (!scope.authorization?.confirmed) {
    throw new ScopeError(
      'Bug bounty mode requires explicit authorization.\n' +
      'Set "authorization.confirmed": true in your scope file.\n' +
      'Only run against systems you are authorised to test.'
    );
  }

  if (!scope.scope?.includes?.length) {
    throw new ScopeError('Scope file must define at least one entry in scope.includes[]');
  }

  return scope;
}

export function isInScope(target: string, scope: BountyScope): boolean {
  const host = extractHost(target);
  if (!host) return false;
  const included = scope.scope.includes.some(p => matchesPattern(host, p));
  const excluded  = (scope.scope.excludes ?? []).some(p => matchesPattern(host, p));
  return included && !excluded;
}

export function filterInScope(targets: string[], scope: BountyScope): {
  allowed:  string[];
  rejected: string[];
} {
  const allowed:  string[] = [];
  const rejected: string[] = [];
  for (const t of targets) {
    (isInScope(t, scope) ? allowed : rejected).push(t);
  }
  return { allowed, rejected };
}

function extractHost(input: string): string {
  try { return new URL(input).hostname; } catch { /* ok */ }
  if (!input.includes('/') && !input.includes(':')) return input;
  return '';
}

function matchesPattern(host: string, pattern: string): boolean {
  const lh = host.toLowerCase();
  const lp = pattern.toLowerCase().replace(/^https?:\/\//, '');

  if (lp.startsWith('*.')) {
    const domain = lp.slice(2);
    return lh === domain || lh.endsWith('.' + domain);
  }

  if (lp.includes('/')) return isInCidr(lh, lp);

  return lh === lp;
}

function isInCidr(ip: string, cidr: string): boolean {
  const [network, bitsStr] = cidr.split('/');
  if (!network || !bitsStr) return false;
  const bits = parseInt(bitsStr, 10);
  if (isNaN(bits)) return false;
  const mask   = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  const ipNum  = ipToInt(ip);
  const netNum = ipToInt(network);
  if (ipNum === 0 || netNum === 0) return false;
  return (ipNum & mask) === (netNum & mask);
}

function ipToInt(ip: string): number {
  const parts = ip.split('.');
  if (parts.length !== 4) return 0;
  return parts.reduce((acc, oct) => {
    const n = parseInt(oct, 10);
    return isNaN(n) ? 0 : (acc << 8) | n;
  }, 0) >>> 0;
}
