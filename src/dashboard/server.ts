import { createServer } from 'node:http';
import type { AttackReport } from '../types.js';
import { DASHBOARD_HTML } from './ui.js';
import { synthesizeKillChains } from '../core/kill-chain.js';

export function startDashboard(report: AttackReport, initialPort = 8080): void {
  let currentPort = initialPort;

  const server = createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(DASHBOARD_HTML);
      return;
    }

    if (req.url === '/api/report') {
      const payload = {
        ...(report as any),
        killChains: synthesizeKillChains(report.findings || []),
      };
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
  });

  server.on('error', (err: NodeJS.ErrnoException) => {
    if (err.code === 'EADDRINUSE' && currentPort < initialPort + 10) {
      process.stderr.write(`[DASHBOARD] Port ${currentPort} in use, trying ${currentPort + 1}...\n`);
      currentPort++;
      server.listen(currentPort);
    } else {
      process.stderr.write(`[DASHBOARD] Failed to start server: ${err.message}\n`);
      process.exit(1);
    }
  });

  server.listen(currentPort, () => {
    process.stderr.write(`\n[DASHBOARD] Server running at http://localhost:${currentPort}\n`);
    process.stderr.write(`[DASHBOARD] Press Ctrl+C to stop.\n\n`);
  });
}
