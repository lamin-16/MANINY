import { spawn } from 'node:child_process';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { AdapterResult, Finding } from '../types.js';
export type { AdapterResult };

const execFileAsync = promisify(execFile);

export interface AdapterOptions {
  timeoutMs?:  number;
  rateLimit?:  number;
  extraArgs?:  string[];
  session?:    Record<string, string>;
}

export interface ToolAdapter {
  readonly name:    string;
  readonly binary:  string;
  available:        boolean;
  version:          string | null;
  detect():         Promise<void>;
  run(targets: string[], opts: AdapterOptions): Promise<AdapterResult>;
}

export const EMPTY_RESULT: AdapterResult = {
  findings: [], targets: [], raw: '', errors: [],
};

// ---------------------------------------------------------------------------
// Process runner
// ---------------------------------------------------------------------------

export interface RunResult {
  stdout: string;
  stderr: string;
  code:   number;
}

export async function runProcess(
  binary:    string,
  args:      string[],
  timeoutMs: number = 120_000
): Promise<RunResult> {
  return new Promise(resolve => {
    let stdout = '';
    let stderr = '';

    const proc = spawn(binary, args, {
      stdio:   'pipe',
      timeout: timeoutMs,
    });

    proc.stdout.on('data', (d: Buffer) => { stdout += d.toString(); });
    proc.stderr.on('data', (d: Buffer) => { stderr += d.toString(); });

    proc.on('close', code => resolve({ stdout, stderr, code: code ?? 0 }));
    proc.on('error', err  => resolve({ stdout: '', stderr: err.message, code: 1 }));
  });
}

export async function detectBinary(binary: string): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync(binary, ['--version'], { timeout: 5_000 })
      .catch(() => execFileAsync(binary, ['-version'], { timeout: 5_000 }))
      .catch(() => execFileAsync('which', [binary], { timeout: 3_000 }));
    return stdout.trim().split('\n')[0]?.trim() ?? null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// NDJSON parser
// ---------------------------------------------------------------------------

export function parseNdjson<T>(raw: string): T[] {
  return raw
    .split('\n')
    .map(line => line.trim())
    .filter(line => line.startsWith('{'))
    .flatMap(line => {
      try { return [JSON.parse(line) as T]; }
      catch { return []; }
    });
}
