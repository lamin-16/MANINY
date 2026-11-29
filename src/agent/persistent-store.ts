import { mkdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import type { AgentFinding, AgentObservation } from './types.js';

interface StatementLike {
  run(...params: unknown[]): { changes: number };
  all(...params: unknown[]): unknown[];
}

interface DatabaseLike {
  exec(sql: string): void;
  prepare(sql: string): StatementLike;
  close(): void;
}

interface SqliteModule {
  DatabaseSync: new (path: string) => DatabaseLike;
}

let cached: SqliteModule | null | undefined;

async function loadSqlite(): Promise<SqliteModule | null> {
  if (cached !== undefined) return cached;
  try {
    const mod = (await import('node:sqlite')) as SqliteModule;
    cached = mod;
  } catch {
    cached = null;
  }
  return cached;
}

export interface StoreStats {
  findings: number;
  observations: number;
  testedTargets: number;
}

function sanitize(name: string): string {
  return name.replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 64) || 'default';
}

export class PersistentStore {
  private constructor(
    private readonly db: DatabaseLike,
    private readonly session: string,
    readonly path: string,
  ) {}

  static async open(session: string): Promise<PersistentStore | null> {
    const sqlite = await loadSqlite();
    if (!sqlite) return null;

    const dir = join(homedir(), '.maniny', 'sessions');
    mkdirSync(dir, { recursive: true });
    const path = join(dir, `${sanitize(session)}.db`);

    const db = new sqlite.DatabaseSync(path);
    db.exec(
      'PRAGMA journal_mode = WAL;' +
      'CREATE TABLE IF NOT EXISTS findings (' +
      ' id TEXT PRIMARY KEY,' +
      ' session TEXT NOT NULL,' +
      ' type TEXT NOT NULL,' +
      ' severity TEXT NOT NULL,' +
      ' host TEXT NOT NULL,' +
      ' url TEXT NOT NULL,' +
      ' evidence TEXT NOT NULL,' +
      ' verified INTEGER NOT NULL,' +
      ' created_at INTEGER NOT NULL);' +
      'CREATE INDEX IF NOT EXISTS idx_findings_session ON findings(session);' +
      'CREATE TABLE IF NOT EXISTS observations (' +
      ' action_id TEXT PRIMARY KEY,' +
      ' session TEXT NOT NULL,' +
      ' success INTEGER NOT NULL,' +
      ' summary TEXT NOT NULL,' +
      ' duration_ms INTEGER NOT NULL,' +
      ' created_at INTEGER NOT NULL);' +
      'CREATE INDEX IF NOT EXISTS idx_obs_session ON observations(session);' +
      'CREATE TABLE IF NOT EXISTS tested_targets (' +
      ' session TEXT NOT NULL,' +
      ' action TEXT NOT NULL,' +
      ' target TEXT NOT NULL,' +
      ' created_at INTEGER NOT NULL,' +
      ' PRIMARY KEY (session, action, target));'
    );

    return new PersistentStore(db, session, path);
  }

  saveFindings(_actionId: string, findings: ReadonlyArray<AgentFinding>): void {
    if (findings.length === 0) return;
    const stmt = this.db.prepare(
      'INSERT OR REPLACE INTO findings (id, session, type, severity, host, url, evidence, verified, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    );
    const now = Date.now();
    this.db.exec('BEGIN');
    try {
      for (const f of findings) {
        stmt.run(f.id, this.session, f.type, f.severity, f.host, f.url, f.evidence, f.verified ? 1 : 0, now);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  saveObservation(obs: AgentObservation): void {
    const stmt = this.db.prepare(
      'INSERT OR REPLACE INTO observations (action_id, session, success, summary, duration_ms, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    );
    stmt.run(obs.actionId, this.session, obs.success ? 1 : 0, obs.summary, obs.durationMs, Date.now());
  }

  saveTestedTarget(action: string, target: string): void {
    const stmt = this.db.prepare(
      'INSERT OR IGNORE INTO tested_targets (session, action, target, created_at) VALUES (?, ?, ?, ?)',
    );
    stmt.run(this.session, action, target, Date.now());
  }

  loadFindings(): AgentFinding[] {
    type Row = { id: string; type: string; severity: string; host: string; url: string; evidence: string; verified: number };
    const rows = this.db
      .prepare('SELECT id, type, severity, host, url, evidence, verified FROM findings WHERE session = ?')
      .all(this.session) as Row[];
    return rows.map((r) => ({
      id: r.id,
      type: r.type,
      severity: r.severity as AgentFinding['severity'],
      host: r.host,
      url: r.url,
      evidence: r.evidence,
      verified: Boolean(r.verified),
    }));
  }

  loadObservations(): AgentObservation[] {
    type Row = { action_id: string; success: number; summary: string; duration_ms: number };
    const rows = this.db
      .prepare('SELECT action_id, success, summary, duration_ms FROM observations WHERE session = ? ORDER BY created_at ASC')
      .all(this.session) as Row[];
    return rows.map((r) => ({
      actionId: r.action_id,
      success: Boolean(r.success),
      summary: r.summary,
      findings: [],
      durationMs: r.duration_ms,
    }));
  }

  loadTestedTargets(): Array<[string, string]> {
    type Row = { action: string; target: string };
    const rows = this.db
      .prepare('SELECT action, target FROM tested_targets WHERE session = ?')
      .all(this.session) as Row[];
    return rows.map((r) => [r.action, r.target]);
  }

  stats(): StoreStats {
    const f = this.db.prepare('SELECT COUNT(*) AS c FROM findings WHERE session = ?').all(this.session) as Array<{ c: number }>;
    const o = this.db.prepare('SELECT COUNT(*) AS c FROM observations WHERE session = ?').all(this.session) as Array<{ c: number }>;
    const t = this.db.prepare('SELECT COUNT(*) AS c FROM tested_targets WHERE session = ?').all(this.session) as Array<{ c: number }>;
    return {
      findings: f[0]?.c ?? 0,
      observations: o[0]?.c ?? 0,
      testedTargets: t[0]?.c ?? 0,
    };
  }

  close(): void {
    this.db.close();
  }
}
