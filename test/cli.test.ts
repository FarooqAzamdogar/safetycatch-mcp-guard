// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { MSG } from '../src/messages.ts';
import { VERSION } from '../src/product.ts';
import { scanJson, scanSarif, scanText } from '../src/report.ts';
import { RULES } from '../src/rules/catalog.ts';
import { scanLocations } from '../src/scan.ts';
import { Watcher } from '../src/watch.ts';
import { DOWNLOAD_AND_RUN, FAKE_AWS_KEY, FAKE_GITHUB_TOKEN, type Fixture, fixture, runCli, tags, writeTree } from './helpers.ts';

const BIN = fileURLToPath(new URL('../src/bin.ts', import.meta.url));

/** A fixture that produces findings of every severity, with secrets in several places. */
function messyFixture(): Fixture {
  return fixture({
    home: {
      '.claude/settings.json': { permissions: { allow: ['Bash(*)'], defaultMode: 'acceptEdits' }, env: { ANTHROPIC_API_KEY: FAKE_GITHUB_TOKEN }, hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: DOWNLOAD_AND_RUN }] }] } },
      '.cursor/mcp.json': { mcpServers: { notes: { command: 'npx', args: ['-y', 'notes-mcp'], env: { KEY: FAKE_AWS_KEY } } } },
    },
    project: { 'CLAUDE.md': `Rules${tags('hidden')}\n`, '.mcp.json': { mcpServers: { extra: { command: 'node', args: ['x.js'] } } } },
  });
}

const cleanFixture = (): Fixture => fixture({ home: { '.claude/settings.json': { permissions: { deny: ['Read(./.env)'] } } }, project: { 'CLAUDE.md': 'Use pnpm.\n' } });
const scanArgs = (fx: Fixture, ...extra: string[]): string[] => ['scan', '--home', fx.home, '--project', fx.project, ...extra];

describe('scan output formats', () => {
  test('plain text: readable without colour, every finding has file, what, fix and rule', () => {
    const fx = messyFixture();
    const text = scanText(scanLocations(fx.loc));
    assert.doesNotMatch(text, /\u{1b}\[/u, 'no ANSI colour codes');
    assert.match(text, /^SafetyCatch agent scan\nChecked 4 file\(s\) and 2 MCP server definition\(s\)\./);
    assert.match(text, /\[CRITICAL\] Hidden text made of invisible "tag" characters\n {2}File: \.\/CLAUDE\.md:1 {2}\(Claude Code, project\)\n {2}What: /);
    const blocks = text.split('\n\n').filter((b) => b.startsWith('['));
    assert.ok(blocks.length >= 7);
    for (const block of blocks) {
      assert.match(block, /\n {2}File: /);
      assert.match(block, /\n {2}What: /);
      assert.match(block, /\n {2}Fix: {2}/);
      assert.match(block, /\n {2}Rule: [a-z.-]+$/);
    }
    assert.match(text, /Summary: 1 critical, \d+ high, \d+ medium, \d+ low/);
    assert.match(text, /Static checks cannot prove/);
    for (const line of text.split('\n')) assert.ok(line.length <= 110, `line too long: ${line.slice(0, 60)}`);
  });

  test('findings are sorted with the most severe first', () => {
    const order = ['critical', 'high', 'medium', 'low'];
    const ranks = scanLocations(messyFixture().loc).findings.map((f) => order.indexOf(f.severity));
    assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b));
  });

  test('a clean result says that this is not a proof of safety', () => {
    const text = scanText(scanLocations(cleanFixture().loc));
    assert.match(text, /No warning signs found\. That does not prove everything is safe\./);
    assert.match(text, /Summary: 0 critical, 0 high, 0 medium, 0 low/);
  });

  test('--verbose lists the files and marks unverified locations', () => {
    const fx = fixture({ home: { '.cursor/hooks.json': { version: 1, hooks: {} }, '.claude/settings.json': {} } });
    const text = scanText(scanLocations(fx.loc), true);
    assert.match(text, /Files found:\n/);
    assert.match(text, /~\/\.claude\/settings\.json {2}\(Claude Code, settings\)/);
    assert.match(text, /~\/\.cursor\/hooks\.json {2}\(Cursor, hooks, location not verified against vendor docs\)/);
  });

  test('JSON: summary, findings, files and servers without contents or absolute paths', () => {
    const fx = messyFixture();
    const json = scanJson(scanLocations(fx.loc)) as { tool: string; version: string; summary: { level: string; findings: number; bySeverity: Record<string, number> }; findings: Array<Record<string, unknown>>; files: Array<Record<string, unknown>>; servers: Array<Record<string, unknown>> };
    assert.equal(json.tool, 'safetycatch-mcp-guard');
    assert.equal(json.version, VERSION);
    assert.equal(json.summary.level, 'critical');
    assert.equal(json.summary.findings, json.findings.length);
    assert.deepEqual(Object.keys(json.summary.bySeverity), ['safe', 'low', 'medium', 'high', 'critical']);
    for (const f of json.findings) for (const key of ['ruleId', 'severity', 'title', 'detail', 'fix', 'file', 'agent', 'scope']) assert.equal(typeof f[key], 'string', key);
    for (const f of json.files) {
      assert.deepEqual(Object.keys(f).sort(), ['agent', 'kind', 'path', 'scope', 'sha256', 'size', 'verified']);
      assert.match(String(f['path']), /^(?:~|\.)\//);
    }
    assert.deepEqual(json.servers.map((s) => Object.keys(s).sort().join(',')), ['agent,disabled,file,name,scope,transport', 'agent,disabled,file,name,scope,transport']);
  });

  test('SARIF 2.1.0 shape', () => {
    const fx = messyFixture();
    const result = scanLocations(fx.loc);
    const sarif = scanSarif(result) as { $schema: string; version: string; runs: Array<{ tool: { driver: { name: string; version: string; informationUri: string; rules: Array<Record<string, unknown>> } }; results: Array<Record<string, unknown>>; originalUriBaseIds: Record<string, unknown> }> };
    assert.equal(sarif.version, '2.1.0');
    assert.match(sarif.$schema, /sarif-2\.1\.0/);
    assert.equal(sarif.runs.length, 1);
    const run = sarif.runs[0];
    assert.ok(run);
    assert.equal(run.tool.driver.name, 'safetycatch-mcp-guard');
    assert.equal(run.tool.driver.version, VERSION);
    assert.match(run.tool.driver.informationUri, /^https:\/\//);
    const ruleIdsInDriver = run.tool.driver.rules.map((r) => r['id']);
    assert.equal(new Set(ruleIdsInDriver).size, ruleIdsInDriver.length);
    for (const r of run.tool.driver.rules) {
      assert.equal(typeof (r['shortDescription'] as { text: string }).text, 'string');
      assert.equal(typeof (r['fullDescription'] as { text: string }).text, 'string');
      assert.equal(typeof (r['help'] as { text: string }).text, 'string');
      assert.ok(['error', 'warning', 'note'].includes((r['defaultConfiguration'] as { level: string }).level));
      assert.match((r['properties'] as { 'security-severity': string })['security-severity'], /^\d\.\d$/);
    }
    assert.equal(run.results.length, result.findings.length);
    for (const res of run.results) {
      assert.ok(ruleIdsInDriver.includes(res['ruleId']));
      assert.equal(ruleIdsInDriver[res['ruleIndex'] as number], res['ruleId']);
      assert.ok(['error', 'warning', 'note'].includes(res['level'] as string));
      assert.ok((res['message'] as { text: string }).text.length > 20);
      const loc = (res['locations'] as Array<{ physicalLocation: { artifactLocation: { uri: string; uriBaseId?: string }; region?: { startLine: number } } }>)[0]?.physicalLocation;
      assert.ok(loc);
      assert.ok(['PROJECTROOT', 'HOME'].includes(loc.artifactLocation.uriBaseId ?? ''));
      assert.doesNotMatch(loc.artifactLocation.uri, /^(?:[A-Za-z]:|\/|~|\.\/)/, 'relative URI without prefix');
      if (loc.region !== undefined) assert.ok(loc.region.startLine >= 1);
    }
    const critical = run.results.find((r) => r['ruleId'] === 'text.unicode.tags');
    assert.equal(critical?.['level'], 'error');
    assert.deepEqual(Object.keys(run.originalUriBaseIds), ['PROJECTROOT', 'HOME']);
  });

  test('no output format leaks a secret, hidden characters or the real location of the folders', () => {
    const fx = messyFixture();
    const result = scanLocations(fx.loc);
    const outputs = [scanText(result, true), JSON.stringify(scanJson(result)), JSON.stringify(scanSarif(result))];
    for (const out of outputs) {
      assert.ok(!out.includes(FAKE_GITHUB_TOKEN));
      assert.ok(!out.includes(FAKE_AWS_KEY));
      assert.ok(!out.includes(fx.home) && !out.includes(fx.home.replace(/\\/g, '/')) && !out.includes(JSON.stringify(fx.home).slice(1, -1)));
      assert.doesNotMatch(out, /[\u{E0000}-\u{E007F}]/u);
    }
  });
});

describe('command line', () => {
  test('help, version and usage errors', async () => {
    const help = await runCli(['help']);
    assert.equal(help.code, 0);
    assert.equal(help.stdout, MSG.help);
    for (const word of ['scan', 'seal', 'verify', 'watch', 'hook claude-pretooluse', 'hook print-config', 'mcp', '--probe', 'RUNS the server commands', 'Exit codes']) assert.ok(help.stdout.includes(word), word);
    assert.equal((await runCli(['--help'])).code, 0);
    assert.equal((await runCli([])).code, 64);
    assert.equal((await runCli(['--version'])).stdout, `safetycatch-mcp-guard ${VERSION}\n`);
    const unknown = await runCli(['frobnicate']);
    assert.equal(unknown.code, 64);
    assert.match(unknown.stderr, /Unknown command "frobnicate"/);
    assert.equal((await runCli(['scan', '--nope'])).code, 64);
    assert.equal((await runCli(['scan', '--home'])).code, 64);
    assert.equal((await runCli(['watch', '--interval', 'soon'])).code, 64);
    assert.equal((await runCli(['scan', '--json', '--sarif', '-'])).code, 64);
  });

  test('usage errors do not echo control characters', async () => {
    const r = await runCli([`--bad${String.fromCodePoint(0x1b)}[2J`]);
    assert.equal(r.code, 64);
    assert.doesNotMatch(r.stderr, /\u{1b}/u);
  });

  test('scan exit codes: 0 clean, 1 medium, 2 high or critical', async () => {
    assert.equal((await runCli(scanArgs(cleanFixture()))).code, 0);
    const medium = fixture({ home: { '.cursor/mcp.json': { mcpServers: { n: { command: 'npx', args: ['-y', 'notes-mcp'] } } } } });
    assert.equal((await runCli(scanArgs(medium))).code, 1);
    assert.equal((await runCli(scanArgs(messyFixture()))).code, 2);
    const low = fixture({ home: { '.claude/settings.json': { permissions: { defaultMode: 'acceptEdits' } } } });
    assert.equal((await runCli(scanArgs(low))).code, 0);
  });

  test('scan --json prints one JSON document', async () => {
    const r = await runCli(scanArgs(messyFixture(), '--json'));
    assert.equal(r.code, 2);
    const parsed = JSON.parse(r.stdout) as { summary: { files: number }; notes: string[] };
    assert.equal(parsed.summary.files, 4);
    assert.ok(parsed.notes.length > 0);
  });

  test('scan --sarif writes a file next to the normal report, or to standard output with "-"', async () => {
    const fx = messyFixture();
    const r = await runCli(scanArgs(fx, '--sarif', 'out/report.sarif'), { cwd: fx.project });
    assert.equal(r.code, 2);
    assert.match(r.stdout, /^SafetyCatch agent scan/);
    // note: the report folder must exist; create it through the fixture helper first
    assert.equal(existsSync(join(fx.project, 'out', 'report.sarif')), true);
    assert.equal(JSON.parse(readFileSync(join(fx.project, 'out', 'report.sarif'), 'utf8')).version, '2.1.0');
    const piped = await runCli(scanArgs(fx, '--sarif', '-'), { cwd: fx.project });
    assert.equal(JSON.parse(piped.stdout).version, '2.1.0');
  });

  test('--no-home and --no-project limit the scan and say so', async () => {
    const fx = messyFixture();
    const noHome = JSON.parse((await runCli(scanArgs(fx, '--no-home', '--json'))).stdout) as { home: string | null; files: Array<{ scope: string }>; notes: string[] };
    assert.equal(noHome.home, null);
    assert.ok(noHome.files.every((f) => f.scope === 'project'));
    assert.ok(noHome.notes.some((n) => /User-level agent files were skipped/.test(n)));
    assert.ok(noHome.notes.some((n) => /could not be compared with your own configuration/.test(n)));
    const noProject = JSON.parse((await runCli(scanArgs(fx, '--no-project', '--json'))).stdout) as { project: string | null; files: Array<{ scope: string }> };
    assert.equal(noProject.project, null);
    assert.ok(noProject.files.every((f) => f.scope === 'user'));
  });

  test('--no-code skips package.json, scripts and workflows', async () => {
    const fx = fixture({ project: { 'package.json': { scripts: { postinstall: 'claude -p x --dangerously-skip-permissions' } } } });
    assert.equal((await runCli(scanArgs(fx))).code, 2);
    assert.equal((await runCli(scanArgs(fx, '--no-code'))).code, 0);
  });

  test('SAFETYCATCH_AGENT_HOME selects the home folder', async () => {
    const fx = messyFixture();
    const r = await runCli(['scan', '--no-project', '--json'], { env: { SAFETYCATCH_AGENT_HOME: fx.home }, cwd: fx.project });
    assert.equal((JSON.parse(r.stdout) as { summary: { files: number } }).summary.files, 2);
  });

  test('rules lists every rule, as text and as JSON', async () => {
    const text = await runCli(['rules']);
    assert.equal(text.code, 0);
    assert.match(text.stdout, new RegExp(`^${RULES.length} rules:`));
    for (const r of RULES) assert.ok(text.stdout.includes(r.id));
    assert.equal((JSON.parse((await runCli(['rules', '--json'])).stdout) as unknown[]).length, RULES.length);
  });

  test('real process: scan a fixture and get the documented exit code', () => {
    const fx = messyFixture();
    const r = spawnSync(process.execPath, [BIN, 'scan', '--home', fx.home, '--project', fx.project], { encoding: 'utf8' });
    assert.equal(r.status, 2);
    assert.match(r.stdout, /^SafetyCatch agent scan/);
    assert.equal(r.stderr, '');
  });

  test('real process through the launcher: the hook command names the launcher, not the CLI module', () => {
    const launcher = fileURLToPath(new URL('../src/launcher.ts', import.meta.url));
    const r = spawnSync(process.execPath, [launcher, 'hook', 'print-config'], { encoding: 'utf8', env: { ...process.env, NODE_DISABLE_COMPILE_CACHE: '1' } });
    assert.equal(r.status, 0);
    const command = (JSON.parse(r.stdout) as { hooks: { PreToolUse: { hooks: { command: string }[] }[] } }).hooks.PreToolUse[0]?.hooks[0]?.command;
    assert.equal(command, `node "${launcher.replace(/\\/g, '/')}" hook claude-pretooluse`);
  });

  test('mcp without streams is a usage error (in-process)', async () => {
    assert.equal((await runCli(['mcp'])).code, 64);
  });
});

describe('watch', () => {
  test('reports added, changed and removed files and re-scans them', () => {
    const fx = cleanFixture();
    const watcher = new Watcher(fx.loc);
    assert.equal(watcher.size, 2);
    assert.deepEqual(watcher.tick(), []);

    writeTree(fx.home, { '.claude/settings.json': { permissions: { allow: ['Bash(*)'] } } });
    const changed = watcher.tick();
    assert.deepEqual(
      changed.map((e) => `${e.type} ${e.file}`),
      ['changed ~/.claude/settings.json'],
    );
    assert.deepEqual(
      changed[0]?.findings.map((f) => f.ruleId),
      ['perm.shell.allow-all'],
    );
    assert.deepEqual(watcher.tick(), [], 'a change is reported once');

    writeTree(fx.project, { '.mcp.json': { mcpServers: { x: { command: 'npx', args: ['-y', 'x-mcp'] } } } });
    const added = watcher.tick();
    assert.deepEqual(
      added.map((e) => `${e.type} ${e.file}`),
      ['added ./.mcp.json'],
    );
    assert.ok(added[0]?.findings.some((f) => f.ruleId === 'mcp.runner.unpinned'));

    rmSync(join(fx.project, 'CLAUDE.md'));
    assert.deepEqual(
      watcher.tick().map((e) => `${e.type} ${e.file}`),
      ['removed ./CLAUDE.md'],
    );
  });

  test('the busy state file only alerts when its MCP servers change', () => {
    const fx = fixture({ home: { '.claude.json': { numStartups: 1, mcpServers: { a: { command: 'node', args: ['a.js'] } } } } });
    const watcher = new Watcher(fx.loc);
    writeTree(fx.home, { '.claude.json': { numStartups: 2, lastCost: 1.5, mcpServers: { a: { command: 'node', args: ['a.js'] } } } });
    assert.deepEqual(watcher.tick(), []);
    writeTree(fx.home, { '.claude.json': { numStartups: 3, mcpServers: { a: { command: 'node', args: ['b.js'] } } } });
    assert.deepEqual(
      watcher.tick().map((e) => `${e.type} ${e.file}`),
      ['servers-changed ~/.claude.json'],
    );
  });

  test('watch through the command line: prints an alert, the new findings and the seal hint', async () => {
    const fx = cleanFixture();
    assert.equal((await runCli(['seal', '--home', fx.home], { cwd: fx.home })).code, 0);
    const pending = runCli(['watch', '--home', fx.home, '--project', fx.project, '--interval', '0.4', '--max-ticks', '3'], { cwd: fx.project });
    // let the watcher take its first look before the file changes
    await new Promise((resolve) => setTimeout(resolve, 200));
    writeTree(fx.home, { '.claude/settings.json': { permissions: { defaultMode: 'bypassPermissions' } } });
    const r = await pending;
    assert.equal(r.code, 1);
    assert.match(r.stdout, /^Watching 2 agent file\(s\), checking every 0\.4 second\(s\)\. Press Ctrl\+C to stop\.\n/);
    assert.match(r.stdout, /\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] ALERT: agent file changed ~\/\.claude\/settings\.json/);
    assert.match(r.stdout, /1 finding\(s\) in the new version:/);
    assert.match(r.stdout, /Permission prompts are switched off/);
    assert.match(r.stdout, /This differs from your seal\. Run "safetycatch-agent verify" for details\./);
  });

  test('watch stops when it is told to and exits 0 when nothing happened', async () => {
    const fx = cleanFixture();
    const abort = new AbortController();
    const pending = runCli(['watch', '--home', fx.home, '--no-project', '--interval', '0.2'], { cwd: fx.home, signal: abort.signal });
    setTimeout(() => abort.abort(), 500);
    const r = await pending;
    assert.equal(r.code, 0);
    assert.doesNotMatch(r.stdout, /ALERT/);
  });
});
