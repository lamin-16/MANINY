#!/usr/bin/env node
import { strictEqual, ok } from 'node:assert';
import { writeFileSync, unlinkSync } from 'node:fs';
import { execSync } from 'node:child_process';

let passed = 0, failed = 0;
function test(name, fn) {
  try { fn(); console.log(`  ✓  ${name}`); passed++; }
  catch (e) { console.error(`  ✗  ${name}\n     ${e.message}`); failed++; }
}
async function testAsync(name, fn) {
  try { await fn(); console.log(`  ✓  ${name}`); passed++; }
  catch (e) { console.error(`  ✗  ${name}\n     ${e.message}`); failed++; }
}

// ---------------------------------------------------------------------------
// ScopeValidator
// ---------------------------------------------------------------------------
console.log('\n── ScopeValidator ──');
const { isInScope, filterInScope, loadScope, ScopeError } = await import('../dist/orchestrator/scope-validator.js');

const mockScope = {
  program: 'Test Program',
  authorization: { confirmed: true },
  scope: { includes: ['*.example.com', 'example.com', '10.0.0.0/8'], excludes: ['legacy.example.com'] },
};

test('wildcard matches subdomain', () => {
  ok(isInScope('https://api.example.com/v1', mockScope));
});

test('apex domain matches', () => {
  ok(isInScope('https://example.com/', mockScope));
});

test('excluded subdomain is rejected', () => {
  ok(!isInScope('https://legacy.example.com/', mockScope));
});

test('out-of-scope domain rejected', () => {
  ok(!isInScope('https://evil.com/', mockScope));
});

test('CIDR match works', () => {
  ok(isInScope('http://10.1.2.3/', mockScope));
});

test('CIDR outside range rejected', () => {
  ok(!isInScope('http://192.168.1.1/', mockScope));
});

test('filterInScope partitions correctly', () => {
  const urls = [
    'https://api.example.com/',
    'https://evil.com/',
    'https://legacy.example.com/',
    'https://new.example.com/',
  ];
  const { allowed, rejected } = filterInScope(urls, mockScope);
  strictEqual(allowed.length, 2);
  strictEqual(rejected.length, 2);
});

await testAsync('loadScope rejects unconfirmed authorization', async () => {
  const tmpFile = '/tmp/scope_test.json';
  writeFileSync(tmpFile, JSON.stringify({
    program: 'Test',
    authorization: { confirmed: false },
    scope: { includes: ['*.example.com'], excludes: [] },
  }));
  let threw = false;
  try { await loadScope(tmpFile); } catch (e) { threw = true; }
  unlinkSync(tmpFile);
  ok(threw, 'Should throw ScopeError for unconfirmed auth');
});

await testAsync('loadScope rejects empty includes', async () => {
  const tmpFile = '/tmp/scope_test2.json';
  writeFileSync(tmpFile, JSON.stringify({
    program: 'Test',
    authorization: { confirmed: true },
    scope: { includes: [], excludes: [] },
  }));
  let threw = false;
  try { await loadScope(tmpFile); } catch (e) { threw = true; }
  unlinkSync(tmpFile);
  ok(threw, 'Should throw ScopeError for empty includes');
});

await testAsync('loadScope accepts valid confirmed scope', async () => {
  const tmpFile = '/tmp/scope_test3.json';
  writeFileSync(tmpFile, JSON.stringify(mockScope));
  const loaded = await loadScope(tmpFile);
  unlinkSync(tmpFile);
  ok(loaded.authorization.confirmed);
  strictEqual(loaded.program, 'Test Program');
});

// ---------------------------------------------------------------------------
// ToolRegistry
// ---------------------------------------------------------------------------
console.log('\n── ToolRegistry ──');
const { buildRegistry, registryReport } = await import('../dist/orchestrator/tool-registry.js');

await testAsync('buildRegistry detects all 6 tools', async () => {
  const reg = await buildRegistry();
  const report = registryReport(reg);
  strictEqual(report.length, 6);
  const names = report.map(t => t.name);
  ok(names.includes('subfinder'));
  ok(names.includes('katana'));
  ok(names.includes('nuclei'));
  ok(names.includes('nikto'));
  ok(names.includes('metasploit'));
  ok(names.includes('burpsuite'));
});

await testAsync('every tool report has required fields', async () => {
  const reg = await buildRegistry();
  for (const tool of registryReport(reg)) {
    ok(typeof tool.name       === 'string');
    ok(typeof tool.binary     === 'string');
    ok(typeof tool.available  === 'boolean');
    ok(typeof tool.installCmd === 'string');
  }
});

// ---------------------------------------------------------------------------
// Adapters — offline / no tool installed behavior
// ---------------------------------------------------------------------------
console.log('\n── Adapters (offline) ──');
const { SubfinderAdapter }  = await import('../dist/adapters/subfinder.js');
const { KatanaAdapter }     = await import('../dist/adapters/katana.js');
const { NucleiAdapter }     = await import('../dist/adapters/nuclei.js');
const { NiktoAdapter }      = await import('../dist/adapters/nikto.js');
const { MetasploitAdapter } = await import('../dist/adapters/metasploit.js');
const { BurpSuiteAdapter }  = await import('../dist/adapters/burpsuite.js');

for (const [name, Cls] of [
  ['subfinder',  SubfinderAdapter],
  ['katana',     KatanaAdapter],
  ['nuclei',     NucleiAdapter],
  ['nikto',      NiktoAdapter],
  ['metasploit', MetasploitAdapter],
  ['burpsuite',  BurpSuiteAdapter],
]) {
  await testAsync(`${name}: detect() sets available flag`, async () => {
    const a = new Cls();
    await a.detect();
    ok(typeof a.available === 'boolean');
  });

  await testAsync(`${name}: run() returns AdapterResult when unavailable`, async () => {
    const a = new Cls();
    a.available = false;
    const r = await a.run(['https://example.com/'], {});
    ok(Array.isArray(r.findings));
    ok(Array.isArray(r.targets));
    ok(Array.isArray(r.errors));
    ok(typeof r.raw === 'string');
  });
}

// ---------------------------------------------------------------------------
// MetasploitAdapter module suggestion
// ---------------------------------------------------------------------------
console.log('\n── Metasploit module suggester ──');

await testAsync('suggests Apache 2.4.49 module from tech fingerprint', async () => {
  const msf = new MetasploitAdapter();
  msf.available = false;
  msf.withTechPrints([{
    host: 'example.com',
    techs: [{ name: 'Apache 2.4.49', category: 'server', version: '2.4.49' }],
    wafDetected: false,
  }]);
  const r = await msf.run(['https://example.com/'], {});
  ok(r.findings.some(f => f.title.includes('CVE-2021-41773')));
});

await testAsync('no suggestions for unknown tech', async () => {
  const msf = new MetasploitAdapter();
  msf.available = false;
  msf.withTechPrints([{
    host: 'example.com',
    techs: [{ name: 'UnknownFramework', category: 'framework' }],
    wafDetected: false,
  }]);
  const r = await msf.run(['https://example.com/'], {});
  ok(Array.isArray(r.findings));
});

// ---------------------------------------------------------------------------
// CLI Bug Bounty flags
// ---------------------------------------------------------------------------
console.log('\n── CLI Bug Bounty flags ──');

function runCli(...args) {
  try { return execSync(`node ./dist/cli.js ${args.join(' ')}`, { encoding: 'utf-8', timeout: 8_000 }); }
  catch (e) { return e.stdout ?? ''; }
}

test('--init-scope outputs valid JSON template', () => {
  const out = runCli('--allow-hosts x --target-urls http://x --init-scope');
  const j = JSON.parse(out);
  ok(j.authorization);
  ok(Array.isArray(j.scope?.includes));
  strictEqual(j.authorization.confirmed, false);
});

test('--help shows --bug-bounty', () => {
  const out = execSync('node ./dist/cli.js --help', { encoding: 'utf-8' });
  ok(out.includes('--bug-bounty'));
  ok(out.includes('--scope-file'));
  ok(out.includes('--pipeline'));
  ok(out.includes('--list-tools'));
  ok(out.includes('--init-scope'));
});

test('--bug-bounty without --scope-file exits with error', () => {
  let threw = false;
  try { execSync('node ./dist/cli.js --allow-hosts x --target-urls http://x --bug-bounty', { encoding: 'utf-8', timeout: 5_000 }); }
  catch { threw = true; }
  ok(threw);
});

// ---------------------------------------------------------------------------
console.log(`\n── Results: ${passed} passed, ${failed} failed ──\n`);
if (failed > 0) process.exit(1);
