export const DASHBOARD_HTML = `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>MANINY DIGITAL - Attack Surface</title>
  <style>
    :root {
      --bg: #0d1117;
      --panel: #161b22;
      --border: #30363d;
      --text: #c9d1d9;
      --accent: #a371f7;
      --critical: #ff7b72;
      --high: #d2a8ff;
      --medium: #f0883e;
      --low: #58a6ff;
      --info: #8b949e;
    }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
      background-color: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 20px;
    }
    .header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--border);
      padding-bottom: 20px;
      margin-bottom: 20px;
    }
    h1 { margin: 0; font-size: 24px; color: #fff; }
    .stats {
      display: flex;
      gap: 15px;
    }
    .stat-box {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px 20px;
      text-align: center;
      font-weight: bold;
    }
    .stat-box.critical { border-color: var(--critical); color: var(--critical); }
    .stat-box.high { border-color: var(--high); color: var(--high); }
    .stat-box.medium { border-color: var(--medium); color: var(--medium); }
    .finding-card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 6px;
      margin-bottom: 15px;
      overflow: hidden;
    }
    .finding-header {
      padding: 15px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--border);
      background: rgba(255,255,255,0.02);
    }
    .severity-badge {
      padding: 4px 8px;
      border-radius: 4px;
      font-size: 12px;
      font-weight: bold;
      text-transform: uppercase;
    }
    .severity-critical { background: rgba(255,123,114,0.2); color: var(--critical); }
    .severity-high { background: rgba(210,168,255,0.2); color: var(--high); }
    .severity-medium { background: rgba(240,136,62,0.2); color: var(--medium); }
    .severity-low { background: rgba(88,166,255,0.2); color: var(--low); }
    .finding-body {
      padding: 15px;
      font-size: 14px;
      line-height: 1.5;
    }
    .poc-box {
      background: #000;
      border: 1px solid var(--border);
      border-radius: 4px;
      padding: 10px;
      font-family: monospace;
      margin-top: 10px;
      color: #7ee787;
      white-space: pre-wrap;
    }
    .tag { color: var(--accent); font-weight: bold; }
    a { color: var(--low); text-decoration: none; }
  </style>
</head>
<body>
  <div class="header">
    <h1>🐺 MANINY DIGITAL <span style="font-size:14px; color:var(--text); font-weight:normal;">/ Attack Surface</span></h1>
    <div class="stats" id="stats">
      <!-- Stats injected here -->
    </div>
  </div>
  <div id="findings">
    <!-- Findings injected here -->
  </div>

  <script>
    async function loadReport() {
      try {
        const res = await fetch('/api/report');
        const data = await res.json();
        
        const summary = data.summary || {};
        document.getElementById('stats').innerHTML = \`
          <div class="stat-box critical">Critical: \${summary.critical || 0}</div>
          <div class="stat-box high">High: \${summary.high || 0}</div>
          <div class="stat-box medium">Medium: \${summary.medium || 0}</div>
        \`;

        const container = document.getElementById('findings');
        if (!data.findings || data.findings.length === 0) {
          container.innerHTML = '<p style="text-align:center;">No findings detected.</p>';
          return;
        }

        container.innerHTML = data.findings.map(f => \`
          <div class="finding-card">
            <div class="finding-header">
              <div><span class="tag">\${f.category || 'Vulnerability'}</span>: \${f.title}</div>
              <div class="severity-badge severity-\${(f.severity || 'info').toLowerCase()}">\${f.severity}</div>
            </div>
            <div class="finding-body">
              <div><strong>URL:</strong> <a href="\${f.url}" target="_blank">\${f.url}</a></div>
              <div style="margin-top:8px;"><strong>Evidence:</strong> \${f.evidence}</div>
              \${f.safePoC ? \`<div class="poc-box"><strong>Safe PoC (cURL):</strong><br>\${f.safePoC}</div>\` : ''}
            </div>
          </div>
        \`).join('');
      } catch (err) {
        console.error('Failed to load report', err);
      }
    }
    loadReport();
  </script>
</body>
</html>
`;
