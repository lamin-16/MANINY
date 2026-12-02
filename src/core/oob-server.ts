import { createServer, IncomingMessage, ServerResponse } from 'node:http';
import { randomBytes } from 'node:crypto';

export interface OobHit {
  token: string;
  ip: string;
  userAgent: string;
  timestamp: number;
  path: string;
}

export class OobServer {
  private readonly hits = new Map<string, OobHit>();
  private server: any;

  public generateToken(): string {
    const token = randomBytes(8).toString('hex');
    return token;
  }

  public start(port = 8888): string {
    this.server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const ip = req.socket.remoteAddress || 'unknown';
      const ua = req.headers['user-agent'] || 'unknown';
      const url = new URL(req.url || '/', `http://${req.headers.host}`);
      const token = url.searchParams.get('token') || 'unknown';

      const hit: OobHit = {
        token,
        ip,
        userAgent: ua,
        timestamp: Date.now(),
        path: url.pathname,
      };

      this.hits.set(token, hit);
      process.stderr.write(`\n[OOB HIT] Token: ${token} | IP: ${ip} | UA: ${ua.substring(0, 30)}...\n`);

      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('OK');
    });

    this.server.listen(port, () => {
      process.stderr.write(`[OOB] Interaction Server listening on port ${port}\n`);
    });

    return `http://127.0.0.1:${port}`;
  }

  public getHit(token: string): OobHit | null {
    return this.hits.get(token) || null;
  }

  public stop(): void {
    if (this.server) this.server.close();
  }
}
