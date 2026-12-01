export const DASHBOARD_HTML = `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>MANINY DIGITAL - Attack Surface</title>
  <style>
    :root {
      --bg: #0d1117; --panel: #161b22; --border: #30363d; --text: #c9d1d9;
      --accent: #a371f7; --critical: #ff7b72; --high: #d2a8ff;
      --medium: #f0883e; --low: #58a6ff; --info: #8b949e;
    }
    * { box-sizing: border-box; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
      background: var(--bg); color: var(--text); margin: 0; padding: 20px;
    }
    .header {
      display: flex; justify-content: space-between; align-items: center;
      border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 20px;
      flex-wrap: wrap; gap: 15px;
    }
    h1 { margin: 0; font-size: 22px; color: #fff; }
    .stats { display: flex; gap: 10px; flex-wrap: wrap; }
    .stat-box {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 6px; padding: 8px 16px; font-weight: bold; font-size: 14px;
    }
    .stat-box.critical { border-color: var(--critical); color: var(--critical); }
    .stat-box.high { border-color: var(--high); color: var(--high); }
    .stat-box.medium { border-color: var(--medium); color: var(--medium); }
    .tabs {
      display: flex; margin-bottom: 20px; border-bottom: 1px solid var(--border);
    }
    .tab {
      padding: 12px 20px; cursor: pointer; color: var(--text);
      border: none; border-bottom: 2px solid transparent;
      background: transparent; font-size: 14px; font-weight: 500;
    }
    .tab.active { color: var(--accent); border-bottom-color: var(--accent); }
    .tab-panel { display: none; }
    .tab-panel.active { display: block; }
    .graph-container {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 6px; padding: 20px;
    }
    #attackGraph {
      width: 100%; height: auto; max-height: 500px;
      background: #050810; border-radius: 4px; display: block;
    }
    .graph-legend {
      display: flex; gap: 15px; margin-top: 15px;
      flex-wrap: wrap; font-size: 12px; justify-content: center;
    }
    .legend-item { display: flex; align-items: center; gap: 6px; }
    .legend-dot { width: 12px; height: 12px; border-radius: 50%; border: 1px solid #000; }
    .finding-card {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 6px; margin-bottom: 15px; overflow: hidden;
    }
    .finding-header {
      padding: 15px; display: flex; justify-content: space-between;
      align-items: center; border-bottom: 1px solid var(--border);
      background: rgba(255,255,255,0.02);
    }
    .severity-badge { padding: 4px 8px; border-radius: 4px; font-size: 12px; font-weight: bold; text-transform: uppercase; }
    .severity-critical { background: rgba(255,123,114,0.2); color: var(--critical); }
    .severity-high { background: rgba(210,168,255,0.2); color: var(--high); }
    .severity-medium { background: rgba(240,136,62,0.2); color: var(--medium); }
    .severity-low { background: rgba(88,166,255,0.2); color: var(--low); }
    .severity-info { background: rgba(139,148,158,0.2); color: var(--info); }
    .finding-body { padding: 15px; font-size: 14px; line-height: 1.5; }
    .poc-box {
      background: #000; border: 1px solid var(--border); border-radius: 4px;
      padding: 10px; font-family: monospace; margin-top: 10px;
      color: #7ee787; white-space: pre-wrap; font-size: 12px;
    }
    .tag { color: var(--accent); font-weight: bold; }
    a { color: var(--low); text-decoration: none; }
  </style>
</head>
<body>
  <div class="header">
    <h1>🐺 MANINY DIGITAL <span style="font-size:14px; color:var(--text); font-weight:normal;">/ Attack Surface</span></h1>
    <div class="stats" id="stats"></div>
  </div>

  <div class="tabs">
    <button class="tab active" data-tab="graph">🕸️ Attack Graph</button>
    <button class="tab" data-tab="findings">📋 Findings</button>
  </div>

  <div class="tab-panel active" id="panel-graph">
    <div class="graph-container">
      <svg id="attackGraph" viewBox="0 0 800 500" preserveAspectRatio="xMidYMid meet"></svg>
      <div class="graph-legend" id="legend"></div>
    </div>
  </div>

  <div class="tab-panel" id="panel-findings">
    <div id="findings"></div>
  </div>

  <script>
    const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
    const SEV_COLORS = { critical: '#ff7b72', high: '#d2a8ff', medium: '#f0883e', low: '#58a6ff', info: '#8b949e' };

    function switchTab(name) {
      document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === name));
      document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === 'panel-' + name));
    }
    document.querySelectorAll('.tab').forEach(t => t.addEventListener('click', () => switchTab(t.dataset.tab)));

    function renderStats(summary) {
      document.getElementById('stats').innerHTML = SEV_ORDER.slice(0, 3).map(sev => {
        const count = summary[sev] || 0;
        return '<div class="stat-box ' + sev + '">' + sev.charAt(0).toUpperCase() + sev.slice(1) + ': ' + count + '</div>';
      }).join('');
    }

    function renderFindings(findings) {
      const container = document.getElementById('findings');
      if (!findings || findings.length === 0) {
        container.innerHTML = '<p style="text-align:center; color:var(--info);">No findings detected.</p>';
        return;
      }
      container.innerHTML = findings.map(f => {
        const sev = (f.severity || 'info').toLowerCase();
        return '<div class="finding-card" data-finding-id="' + f.id + '">' +
          '<div class="finding-header">' +
          '<div><span class="tag">' + (f.category || 'Vulnerability') + '</span>: ' + (f.title || '') + '</div>' +
          '<div class="severity-badge severity-' + sev + '">' + sev + '</div></div>' +
          '<div class="finding-body">' +
          '<div><strong>URL:</strong> <a href="' + (f.url || '#') + '" target="_blank">' + (f.url || '') + '</a></div>' +
          '<div style="margin-top:8px;"><strong>Evidence:</strong> ' + (f.evidence || '') + '</div>' +
          (f.safePoC ? '<div class="poc-box"><strong>Safe PoC (cURL):</strong><br>' + f.safePoC + '</div>' : '') +
          '</div></div>';
      }).join('');
    }

    function renderGraph(findings, chains) {
      const svg = document.getElementById('attackGraph');
      const legend = document.getElementById('legend');
      svg.innerHTML = ''; legend.innerHTML = '';

      if (!findings || findings.length === 0) {
        svg.innerHTML = '<text x="400" y="250" text-anchor="middle" fill="#8b949e" font-size="14">No findings to graph</text>';
        return;
      }

      const W = 800, H = 500;
      const unique = Array.from(new Map(findings.map(f => [f.id, f])).values());
      const display = unique.slice(0, 60);
      const colWidth = W / SEV_ORDER.length;
      const nodes = [];

      SEV_ORDER.forEach((sev, colIdx) => {
        const sevFindings = display.filter(f => (f.severity || 'info').toLowerCase() === sev);
        const maxPerCol = Math.max(sevFindings.length, 1);
        const cellHeight = Math.min(45, (H - 60) / maxPerCol);
        const startY = 40 + (H - 60 - cellHeight * sevFindings.length) / 2;

        sevFindings.forEach((f, i) => {
          nodes.push({
            id: f.id, finding: f,
            x: colWidth * colIdx + colWidth / 2,
            y: startY + cellHeight * i + cellHeight / 2,
            color: SEV_COLORS[sev]
          });
        });
      });

      const nodeMap = new Map(nodes.map(n => [n.id, n]));

      if (chains && chains.length > 0) {
        chains.forEach(chain => {
          const cf = (chain.findings || []).map(f => typeof f === 'string' ? { id: f } : f);
          for (let i = 0; i < cf.length - 1; i++) {
            const a = nodeMap.get(cf[i].id);
            const b = nodeMap.get(cf[i + 1].id);
            if (a && b) {
              const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
              const midX = (a.x + b.x) / 2;
              const midY = (a.y + b.y) / 2 - 40;
              path.setAttribute('d', 'M ' + a.x + ' ' + a.y + ' Q ' + midX + ' ' + midY + ' ' + b.x + ' ' + b.y);
              path.setAttribute('stroke', '#a371f7');
              path.setAttribute('stroke-width', '1.5');
              path.setAttribute('fill', 'none');
              path.setAttribute('opacity', '0.5');
              path.setAttribute('stroke-dasharray', '5 3');
              svg.appendChild(path);
            }
          }
        });
      }

      nodes.forEach(n => {
        const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
        circle.setAttribute('cx', n.x); circle.setAttribute('cy', n.y);
        circle.setAttribute('r', '9'); circle.setAttribute('fill', n.color);
        circle.setAttribute('stroke', '#000'); circle.setAttribute('stroke-width', '2');
        circle.style.cursor = 'pointer';

        circle.addEventListener('mouseenter', () => circle.setAttribute('r', '14'));
        circle.addEventListener('mouseleave', () => circle.setAttribute('r', '9'));
        circle.addEventListener('click', () => {
          const card = document.querySelector('[data-finding-id="' + n.id + '"]');
          if (card) {
            switchTab('findings');
            setTimeout(() => card.scrollIntoView({ behavior: 'smooth', block: 'center' }), 100);
          }
        });

        const title = document.createElementNS('http://www.w3.org/2000/svg', 'title');
        title.textContent = '[' + (n.finding.severity || '').toUpperCase() + '] ' + (n.finding.title || '') + ' | ' + (n.finding.url || '');
        circle.appendChild(title); svg.appendChild(circle);
      });

      SEV_ORDER.forEach((sev, i) => {
        const label = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        label.setAttribute('x', colWidth * i + colWidth / 2); label.setAttribute('y', '22');
        label.setAttribute('text-anchor', 'middle'); label.setAttribute('fill', SEV_COLORS[sev]);
        label.setAttribute('font-size', '12'); label.setAttribute('font-weight', 'bold');
        label.textContent = sev.toUpperCase(); svg.appendChild(label);
      });

      legend.innerHTML = SEV_ORDER.map(sev => {
        const count = display.filter(f => (f.severity || 'info').toLowerCase() === sev).length;
        return '<div class="legend-item"><div class="legend-dot" style="background:' + SEV_COLORS[sev] + '"></div>' +
          '<span>' + sev.toUpperCase() + ': ' + count + '</span></div>';
      }).join('');
    }

    async function loadReport() {
      try {
        const res = await fetch('/api/report');
        const data = await res.json();
        renderStats(data.summary || {});
        renderFindings(data.findings || []);
        renderGraph(data.findings || [], data.hybridChains || []);
      } catch (err) { console.error('Failed to load report', err); }
    }
    loadReport();
  </script>
</body>
</html>
`;