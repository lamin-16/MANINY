import { createHash } from 'node:crypto';
import { fetchUrl } from '../utils/http-client.js';
import type { SessionManager } from './session-manager.js';

export interface BaselineSignature {
  sampleCount: number;
  statusMode: number;
  bodyLengthMean: number;
  bodyLengthStdDev: number;
  bodyHashSet: Set<string>;
  timingMeanMs: number;
  timingStdDev: number;
  headerKeySet: Set<string>;
  contentType: string;
}

export function normalizeHeaders(
  h: Record<string, string | string[] | undefined> | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!h) return out;
  for (const k of Object.keys(h)) {
    const v = h[k];
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
  }
  return out;
}

export interface ResponseScore {
  zScoreLength: number;
  zScoreTiming: number;
  hashChanged: boolean;
  statusChanged: boolean;
  headerDelta: number;
  compositeScore: number;
  anomalyDetected: boolean;
}

function mean(arr: number[]): number {
  return arr.reduce((a, b) => a + b, 0) / (arr.length || 1);
}

function stddev(arr: number[], m: number): number {
  if (arr.length < 2) return 1;
  const variance = arr.reduce((s, v) => s + (v - m) ** 2, 0) / (arr.length - 1);
  return Math.sqrt(variance) || 1;
}

function hashBody(body: string): string {
  return createHash('sha256').update(body).digest('hex').slice(0, 16);
}

export async function buildBaseline(
  url: string,
  session: SessionManager,
  timeoutMs: number,
  samples = 7,
): Promise<BaselineSignature | null> {
  const lengths: number[] = [];
  const timings: number[] = [];
  const hashes = new Set<string>();
  const statuses: number[] = [];
  const headerKeys = new Set<string>();
  let contentType = '';

  for (let i = 0; i < samples; i++) {
    const t0 = Date.now();
    const resp = await fetchUrl(url, {
      method: 'GET',
      headers: session.buildHeaders(),
      timeoutMs,
    });
    const elapsed = Date.now() - t0;

    if (resp.error || resp.status === 0) continue;

    lengths.push(resp.body.length);
    timings.push(elapsed);
    hashes.add(hashBody(resp.body));
    statuses.push(resp.status);
    const norm = normalizeHeaders(resp.headers as unknown as Record<string, string | string[] | undefined>);
    if (!contentType && norm['content-type']) {
      contentType = norm['content-type'];
    }
    for (const k of Object.keys(norm)) headerKeys.add(k);
  }

  if (lengths.length < 3) return null;

  const statusCount: Record<number, number> = {};
  for (const s of statuses) statusCount[s] = (statusCount[s] ?? 0) + 1;
  const statusMode = Number(
    Object.entries(statusCount).sort((a, b) => b[1] - a[1])[0]?.[0] ?? 200,
  );

  const bodyLengthMean = mean(lengths);
  const timingMeanMs = mean(timings);

  return {
    sampleCount: lengths.length,
    statusMode,
    bodyLengthMean,
    bodyLengthStdDev: stddev(lengths, bodyLengthMean),
    bodyHashSet: hashes,
    timingMeanMs,
    timingStdDev: stddev(timings, timingMeanMs),
    headerKeySet: headerKeys,
    contentType,
  };
}

export function scoreResponse(
  baseline: BaselineSignature,
  response: { status: number; body: string; headers: Record<string, string> },
  elapsedMs: number,
): ResponseScore {
  const zScoreLength = Math.abs(
    (response.body.length - baseline.bodyLengthMean) /
      Math.max(baseline.bodyLengthStdDev, 1),
  );

  const zScoreTiming = Math.abs(
    (elapsedMs - baseline.timingMeanMs) / Math.max(baseline.timingStdDev, 1),
  );

  const hashChanged = !baseline.bodyHashSet.has(hashBody(response.body));
  const statusChanged = response.status !== baseline.statusMode;

  const respHeaderKeys = new Set(Object.keys(response.headers ?? {}));
  let missing = 0;
  for (const k of baseline.headerKeySet) if (!respHeaderKeys.has(k)) missing++;
  const headerDelta = baseline.headerKeySet.size
    ? missing / baseline.headerKeySet.size
    : 0;

  const compositeScore =
    zScoreLength * 0.3 +
    zScoreTiming * 0.3 +
    (hashChanged ? 2 : 0) +
    (statusChanged ? 2 : 0) +
    headerDelta * 3;

  return {
    zScoreLength,
    zScoreTiming,
    hashChanged,
    statusChanged,
    headerDelta,
    compositeScore,
    anomalyDetected: compositeScore >= 2.5,
  };
}
