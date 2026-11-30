import type { Plugin, PluginContext } from '../types.js';

function wrapComment(p: string): string {
  return p.replace(/\s+/g, '/**/');
}

function doubleUrlEncode(p: string): string {
  return encodeURIComponent(encodeURIComponent(p));
}

function mixedCase(p: string): string {
  return p.split('').map((c, i) => (i % 2 === 0 ? c.toLowerCase() : c.toUpperCase())).join('');
}

function nullByteSplit(p: string): string {
  return p.replace(/(SELECT|UNION|FROM|WHERE|AND|OR)/gi, '$1%00');
}

const MUTATORS: Record<string, (p: string) => string[]> = {
  cloudflare: (p) => [wrapComment(p), p.replace(/ /g, '%20'), p.replace(/'/g, '%27')],
  modsecurity: (p) => [nullByteSplit(p), mixedCase(p), wrapComment(p)],
  sucuri: (p) => [mixedCase(p), doubleUrlEncode(p)],
  imperva: (p) => [wrapComment(p), doubleUrlEncode(p)],
  akamai: (p) => [doubleUrlEncode(p), p.replace(/</g, '%3C').replace(/>/g, '%3E')],
  unknown: (p) => [doubleUrlEncode(p), mixedCase(p)],
};

export function wafMutatorPlugin(): Plugin {
  return {
    name: 'waf-mutator',
    version: '1.0.0',
    description: 'WAF-specific payload mutations based on detected WAF fingerprint.',
    hooks: {
      mutatePayload: (payload: string, ctx: PluginContext): string[] => {
        const fn = MUTATORS[ctx.waf] ?? MUTATORS.unknown;
        const results = fn ? fn(payload) : [];
        return results.filter((r) => r !== payload);
      },
    },
  };
}
