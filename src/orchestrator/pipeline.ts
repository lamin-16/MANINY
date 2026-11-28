import { warn }              from '../utils/json-output.js';
import { filterInScope }     from './scope-validator.js';
import { RateLimiter }       from '../core/rate-limiter.js';
import { SessionManager }    from '../core/session-manager.js';
import { probeAndAnalyse }   from '../core/live-probe-runner.js';
import { probeAuthSession }  from '../core/http-auth-session-prober.js';
import { runDifferentialProbe } from '../core/differential-injection-prober.js';
import { runSsrfProbe }      from '../core/ssrf-prober.js';
import { runEliteEngine }    from '../core/elite-attack-engine.js';
import { mergeIntoReport }   from './report-merger.js';
import type { AdapterOptions } from '../adapters/adapter-base.js';
import type {
  BountyScope, PipelineResult, StageStatus,
  Finding, TechFingerprint, PipelineStageId,
} from '../types.js';
import type { Registry } from './tool-registry.js';

export type PipelineMode = 'full' | 'light' | 'discovery-only' | 'scan-only';

export interface PipelineOptions {
  mode:       PipelineMode;
  scope:      BountyScope;
  registry:   Registry;
  session:    SessionManager;
  timeoutMs:  number;
  rateLimit:  number;
  concurrency: number;
  burpApiUrl?: string | undefined;
  burpApiKey?: string | undefined;
}

function makeStatus(
  stage: PipelineStageId, tool: string,
  status: StageStatus['status'],
  durationMs: number, itemsFound: number, error?: string
): StageStatus {
  const base = { stage, tool, status, durationMs, itemsFound };
  return error !== undefined ? { ...base, error } : base;
}

async function timed<T>(fn: () => Promise<T>): Promise<{ result: T; ms: number }> {
  const t = Date.now();
  const result = await fn();
  return { result, ms: Date.now() - t };
}

export async function runPipeline(
  seedTargets: string[],
  opts: PipelineOptions
): Promise<PipelineResult> {
  const { mode, scope, registry, session, timeoutMs, rateLimit } = opts;
  const stages:  StageStatus[] = [];
  const findings: Finding[]    = [];
  const prints:   TechFingerprint[] = [];
  const rl = new RateLimiter(rateLimit);

  const adapterOpts: AdapterOptions = {
    timeoutMs, rateLimit, session: session.buildHeaders(),
  };

  // ── Stage 1: Discovery ──────────────────────────────────────────────────
  let discoveredUrls: string[] = [...seedTargets];

  if (mode === 'full' || mode === 'light') {
    if (registry.subfinder.available) {
      const { result, ms } = await timed(() =>
        registry.subfinder.run(seedTargets, adapterOpts)
      );
      findings.push(...result.findings);
      const { allowed, rejected } = filterInScope(result.targets, scope);
      if (rejected.length) warn(`Discovery: ${rejected.length} out-of-scope subdomains skipped`);
      discoveredUrls = [...new Set([...discoveredUrls, ...allowed])];
      stages.push(makeStatus('discovery', 'subfinder', 'done', ms, result.targets.length));
    } else {
      stages.push(makeStatus('discovery', 'subfinder', 'skipped', 0, 0, 'not installed'));
    }
  }

  // ── Stage 2: Crawl ──────────────────────────────────────────────────────
  let crawledUrls: string[] = [...discoveredUrls];

  if (mode === 'full' || mode === 'light') {
    if (registry.katana.available) {
      const { result, ms } = await timed(() =>
        registry.katana.run(discoveredUrls, adapterOpts)
      );
      findings.push(...result.findings);
      const { allowed } = filterInScope(result.targets, scope);
      crawledUrls = [...new Set([...crawledUrls, ...allowed])];
      stages.push(makeStatus('crawl', 'katana', 'done', ms, result.targets.length));
    } else {
      stages.push(makeStatus('crawl', 'katana', 'skipped', 0, 0, 'not installed'));
    }
  }

  // ── Stage 3: External Scan (nuclei + nikto in parallel) ─────────────────
  if (mode === 'full' || mode === 'scan-only') {
    const scanTargets = crawledUrls.slice(0, 50);

    const [nucleiRun, niktoRun] = await Promise.all([
      registry.nuclei.available
        ? timed(() => registry.nuclei.run(scanTargets, adapterOpts))
        : Promise.resolve({ result: { findings: [], targets: [], raw: '', errors: ['not installed'] }, ms: 0 }),
      mode === 'full' && registry.nikto.available
        ? timed(() => registry.nikto.run(scanTargets, adapterOpts))
        : Promise.resolve({ result: { findings: [], targets: [], raw: '', errors: ['not installed'] }, ms: 0 }),
    ]);

    findings.push(...nucleiRun.result.findings, ...niktoRun.result.findings);
    stages.push(makeStatus('scan', 'nuclei', registry.nuclei.available ? 'done' : 'skipped', nucleiRun.ms, nucleiRun.result.findings.length));
    if (mode === 'full') stages.push(makeStatus('scan', 'nikto', registry.nikto.available ? 'done' : 'skipped', niktoRun.ms, niktoRun.result.findings.length));
  }

  // ── Stage 4: MANINY deep probe ──────────────────────────────────────────
  if (mode !== 'discovery-only') {
    const probeTargets = crawledUrls.slice(0, 30);
    let probeCount = 0;

    for (const url of probeTargets) {
      let host = url;
      try { host = new URL(url).hostname; } catch { /* ok */ }
      await rl.throttle(host);

      const [liveR, authR, diffR, ssrfR] = await Promise.allSettled([
        probeAndAnalyse(url, { timeoutMs, session }),
        probeAuthSession(url, { timeoutMs, session }),
        runDifferentialProbe(url, { timeoutMs, session }),
        runSsrfProbe(url, { timeoutMs, session }),
      ]);

      if (liveR.status === 'fulfilled') {
        findings.push(...liveR.value.findings);
        if (liveR.value.fingerprint) prints.push(liveR.value.fingerprint);
      }
      if (authR.status === 'fulfilled') findings.push(...authR.value.findings);
      if (diffR.status === 'fulfilled') findings.push(...diffR.value.findings);
      if (ssrfR.status === 'fulfilled') findings.push(...ssrfR.value);
      probeCount++;
    }

    stages.push(makeStatus('probe', 'maniny', 'done', 0, probeCount));
  }

  // ── Stage 5: Metasploit module suggestions ──────────────────────────────
  if (mode === 'full' && prints.length > 0) {
    const msf = registry.metasploit.withTechPrints(prints);
    const { result, ms } = await timed(() => msf.run(crawledUrls, adapterOpts));
    findings.push(...result.findings);
    stages.push(makeStatus('correlate', 'metasploit', 'done', ms, result.findings.length));
  }

  // ── Stage 6: Burp Suite ─────────────────────────────────────────────────
  if (mode === 'full' && opts.burpApiUrl && opts.burpApiKey) {
    registry.burpsuite.withConfig({ apiUrl: opts.burpApiUrl, apiKey: opts.burpApiKey });
    await registry.burpsuite.detect();
    if (registry.burpsuite.available) {
      const { result, ms } = await timed(() =>
        registry.burpsuite.run(crawledUrls.slice(0, 10), adapterOpts)
      );
      findings.push(...result.findings);
      stages.push(makeStatus('correlate', 'burpsuite', 'done', ms, result.findings.length));
    }
  }

  // ── Elite enrichment ────────────────────────────────────────────────────
  const enriched = runEliteEngine(findings);

  // ── Final report ────────────────────────────────────────────────────────
  const report = mergeIntoReport({
    program:      scope.program,
    allowedHosts: scope.scope.includes,
    scannedUrls:  crawledUrls,
    allFindings:  enriched,
    techPrints:   prints,
  });

  return {
    scanId:    report.scanId,
    timestamp: report.timestamp,
    version:   report.version,
    program:   scope.program,
    stages,
    report,
  };
}
