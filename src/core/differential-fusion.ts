import type { Finding } from '../types.js';
import { buildFinding } from '../stages/stage-utils.js';
import { buildBaseline, scoreResponse, normalizeHeaders } from './baseline-engine.js';
import { fetchUrl } from '../utils/http-client.js';
import type { SessionManager } from './session-manager.js';

export interface FusionOptions {
  url: string;
  param: string;
  payloads: string[];
  session: SessionManager;
  timeoutMs: number;
  host: string;
  path: string;
}

export async function runDifferentialFusion(opts: FusionOptions): Promise<Finding[]> {
  const baseline = await buildBaseline(opts.url, opts.session, opts.timeoutMs, 7);
  if (!baseline) return [];

  const findings: Finding[] = [];

  for (const payload of opts.payloads) {
    const probeUrl = injectParam(opts.url, opts.param, payload);
    const t0 = Date.now();
    const resp = await fetchUrl(probeUrl, {
      method: 'GET',
      headers: opts.session.buildHeaders(),
      timeoutMs: opts.timeoutMs,
    });
    const elapsed = Date.now() - t0;

    if (resp.error || resp.status === 0) continue;

    const score = scoreResponse(
      baseline,
      { status: resp.status, body: resp.body, headers: normalizeHeaders(resp.headers as unknown as Record<string, string | string[] | undefined>) },
      elapsed,
    );

    if (!score.anomalyDetected) continue;

    const isCritical = score.compositeScore > 5 || score.zScoreLength > 4;
    const isHigh = score.compositeScore > 3.5;

    findings.push(
      buildFinding({
        host: opts.host,
        path: opts.path,
        url: opts.url,
        severity: isCritical ? 'critical' : isHigh ? 'high' : 'medium',
        category: 'injection',
        title: `Behavioral Anomaly — Param: ${opts.param}`,
        description:
          `Response deviated ${score.compositeScore.toFixed(2)}σ from baseline. ` +
          `Length z-score: ${score.zScoreLength.toFixed(2)}, timing z-score: ` +
          `${score.zScoreTiming.toFixed(2)}, hash changed: ${score.hashChanged}.`,
        evidence:
          `Payload: ${payload} | Status: ${resp.status} (baseline ${baseline.statusMode}) | ` +
          `Length Δσ: ${score.zScoreLength.toFixed(2)} | Timing Δσ: ${score.zScoreTiming.toFixed(2)}`,
        exploitability: isCritical ? 85 : isHigh ? 70 : 50,
        reproductionSteps: [
          `1. Baseline learned from ${baseline.sampleCount} samples (mean ${baseline.bodyLengthMean.toFixed(0)}B).`,
          `2. Inject: ${opts.param}=${payload}`,
          `3. Observe statistical deviation (composite ${score.compositeScore.toFixed(2)}).`,
        ],
        remediationHint:
          'Investigate the injected parameter. Even without a known payload signature, ' +
          'behavioral deviation indicates unsafe input handling.',
        source: 'differential',
        verified: true,
      }),
    );

    if (isCritical) break;
  }

  return findings;
}

function injectParam(url: string, param: string, value: string): string {
  try {
    const u = new URL(url);
    u.searchParams.set(param, value);
    return u.toString();
  } catch {
    return url;
  }
}

