import type { Plugin } from '../types.js';
import { wafMutatorPlugin } from './waf-mutator.js';

export function builtInPlugins(): Plugin[] {
  return [wafMutatorPlugin()];
}
