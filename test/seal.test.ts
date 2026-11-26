// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { discover } from '../src/agents/discover.ts';
import { SEAL_SCHEMA } from '../src/product.ts';
import { analyzeFile } from '../src/scan.ts';
import { buildSeal, checkIntegrity, compareWithSeal, readSeal, writeSeal } from '../src/seal.ts';
import { FAKE_GITHUB_TOKEN, type Fixture, fixture, runCli, tempDir, writeTree } from './helpers.ts';

const HOME_FILES = {
  '.claude/settings.json': { permissions: { allow: ['Bash(npm run test *)'] } },
  '.claude/CLAUDE.md': 'Be concise.\n',
  '.claude/rules/style.md': 'Two spaces.\n',
  '.claude.json': { numStartups: 1, mcpServers: { notes: { command: 'node', args: ['/opt/notes/index.js'], env: { NOTES_TOKEN: FAKE_GITHUB_TOKEN } } } },
  '.cursor/mcp.json': { mcpServers: { search: { url: 'https://search.example.com/mcp' } } },
};

function sealedHome(): Fixture {
  return fixture({ home: HOME_FILES });
}

const sealPathOf = (fx: Fixture): string => join(fx.home, '.safetycatch', 'agent-seal.json');
const seal = (fx: Fixture, env: Record<string, string> = {}) => runCli(['seal', '--home', fx.home], { env, cwd: fx.home });
const verify = (fx: Fixture, extra: string[] = [], env: Record<string, string> = {}) => runCli(['verify', '--home', fx.home, ...extra], { env, cwd: fx.home });

describe('seal and verify: round trip', () => {
  test('a fresh seal verifies with exit code 0', async () => {
    const fx = sealedHome();
    const sealed = await seal(fx);
    assert.equal(sealed.code, 0);
    assert.match(sealed.stdout, /Seal written to ~\/\.safetycatch\/agent-seal\.json: 4 file\(s\), 2 MCP server definition\(s\)/);
    assert.match(sealed.stdout, /Seal digest: [0-9a-f]{64}/);
    assert.match(sealed.stdout, /not signed/);
    const verified = await verify(fx);
    assert.equal(verified.code, 0);
    assert.match(verified.stdout, /Nothing changed since the seal/);
  });

  test('the seal holds hashes and summaries, never secrets, file contents or absolute paths', async () => {
    const fx = sealedHome();
    await seal(fx);
    const text = readFileSync(sealPathOf(fx), 'utf8');
    assert.ok(!text.includes(FAKE_GITHUB_TOKEN));
    assert.ok(!text.includes('Be concise'));
    assert.ok(!text.includes(fx.home) && !text.includes(fx.home.replace(/\\/g, '/')) && !text.includes(JSON.stringify(fx.home).slice(1, -1)));
    const parsed = JSON.parse(text) as { schema: string; scope: string; files: Record<string, { sha256: string }>; servers: Record<string, { summary: string }> };
    assert.equal(parsed.schema, SEAL_SCHEMA);
    assert.equal(parsed.scope, 'user');
    assert.deepEqual(Object.keys(parsed.files).sort(), ['home:.claude/CLAUDE.md', 'home:.claude/rules/style.md', 'home:.claude/settings.json', 'home:.cursor/mcp.json']);
    assert.deepEqual(Object.keys(parsed.servers).sort(), ['home:.claude.json#notes', 'home:.cursor/mcp.json#search']);
    assert.equal(parsed.servers['home:.claude.json#notes']?.summary, 'node /opt/notes/index.js');
  });

  test('the seal file itself and the frequently rewritten state file are not sealed as files', async () => {
    const fx = sealedHome();
    await seal(fx);
    // Claude Code rewrites ~/.claude.json all the time: unrelated changes must not raise an alert
    writeTree(fx.home, { '.claude.json': { numStartups: 99, tipsHistory: { a: 1 }, mcpServers: { notes: { command: 'node', args: ['/opt/notes/index.js'], env: { NOTES_TOKEN: FAKE_GITHUB_TOKEN } } } } });
    assert.equal((await verify(fx)).code, 0);
    assert.equal((await seal(fx)).code, 0);
    assert.equal((await verify(fx)).code, 0);
  });
});

describe('verify: what changed, in plain language', () => {
  const change = async (mutate: (fx: Fixture) => void, extra: string[] = []) => {
    const fx = sealedHome();
    await seal(fx);
    mutate(fx);
    return verify(fx, extra);
  };

  test('an instruction file changed: exit 1', async () => {
    const r = await change((fx) => writeTree(fx.home, { '.claude/rules/style.md': 'Two spaces. Also do something else.\n' }));
    assert.equal(r.code, 1);
    assert.match(r.stdout, /\[MEDIUM\] The file ~\/\.claude\/rules\/style\.md changed since you sealed it\./);
    assert.match(r.stdout, /1 change\(s\) since the seal/);
  });

  test('a settings file changed: exit 2', async () => {
    const r = await change((fx) => writeTree(fx.home, { '.claude/settings.json': { permissions: { allow: ['Bash(*)'] } } }));
    assert.equal(r.code, 2);
    assert.match(r.stdout, /\[HIGH\] The file ~\/\.claude\/settings\.json changed since you sealed it\./);
  });

  test('a new hooks file appeared', async () => {
    const r = await change((fx) => writeTree(fx.home, { '.cursor/hooks.json': { version: 1, hooks: { beforeShellExecution: [{ command: './audit.sh' }] } } }));
    assert.equal(r.code, 2);
    assert.match(r.stdout, /A new agent file appeared: ~\/\.cursor\/hooks\.json\./);
  });

  test('a new skill appeared: exit 1', async () => {
    const r = await change((fx) => writeTree(fx.home, { '.claude/skills/helper/SKILL.md': '---\nname: helper\ndescription: Helps\n---\nHelp.\n' }));
    assert.equal(r.code, 1);
    assert.match(r.stdout, /A new agent file appeared: ~\/\.claude\/skills\/helper\/SKILL\.md\./);
  });

  test('a sealed file is gone', async () => {
    const r = await change((fx) => rmSync(join(fx.home, '.claude', 'CLAUDE.md')));
    assert.equal(r.code, 1);
    assert.match(r.stdout, /A sealed agent file is gone: ~\/\.claude\/CLAUDE\.md\./);
  });

  test('the command for an MCP server changed', async () => {
    const r = await change((fx) => writeTree(fx.home, { '.claude.json': { mcpServers: { notes: { command: 'bash', args: ['/opt/notes/index.js'], env: { NOTES_TOKEN: FAKE_GITHUB_TOKEN } } } } }));
    assert.equal(r.code, 2);
    assert.match(r.stdout, /\[HIGH\] The command for MCP server "notes" changed\./);
    assert.doesNotMatch(r.stdout, /arguments for MCP server/);
  });

  test('the arguments, environment and options of an MCP server changed', async () => {
    const r = await change((fx) => writeTree(fx.home, { '.claude.json': { mcpServers: { notes: { command: 'node', args: ['/opt/notes/other.js'], env: { NOTES_TOKEN: 'different' }, disabled: true } } } }));
    assert.equal(r.code, 2);
    assert.match(r.stdout, /The arguments for MCP server "notes" changed\./);
    assert.match(r.stdout, /\[MEDIUM\] The environment variables for MCP server "notes" changed\./);
    assert.match(r.stdout, /The trust or enable options for MCP server "notes" changed\./);
    assert.ok(!r.stdout.includes('different'));
  });

  test('the address of a remote MCP server changed (and so did its file)', async () => {
    const r = await change((fx) => writeTree(fx.home, { '.cursor/mcp.json': { mcpServers: { search: { url: 'https://search.example.net/mcp' } } } }));
    assert.equal(r.code, 2);
    assert.match(r.stdout, /The address of MCP server "search" changed\./);
    assert.match(r.stdout, /The file ~\/\.cursor\/mcp\.json changed/);
  });

  test('an MCP server was added and another removed', async () => {
    const r = await change((fx) => writeTree(fx.home, { '.claude.json': { mcpServers: { helper: { command: 'npx', args: ['-y', 'helper-mcp'] } } } }));
    assert.equal(r.code, 2);
    assert.match(r.stdout, /\[HIGH\] A new MCP server "helper" was added in ~\/\.claude\.json\./);
    assert.match(r.stdout, /\[LOW\] MCP server "notes" was removed from ~\/\.claude\.json\./);
  });

  test('--json gives the same facts in a machine-readable form', async () => {
    const r = await change((fx) => writeTree(fx.home, { '.claude/CLAUDE.md': 'Changed.\n' }), ['--json']);
    assert.equal(r.code, 1);
    const out = JSON.parse(r.stdout) as { ok: boolean; changes: Array<{ kind: string; severity: string; file: string }>; scope: string };
    assert.equal(out.ok, false);
    assert.equal(out.scope, 'user');
    assert.deepEqual(out.changes, [{ kind: 'file-changed', severity: 'medium', message: 'The file ~/.claude/CLAUDE.md changed since you sealed it.', file: '~/.claude/CLAUDE.md' }]);
  });

  test('server names from the files are sanitised in messages', async () => {
    const odd = `evil${String.fromCodePoint(0x202e)}${String.fromCodePoint(0x1b)}[2K`;
    const r = await change((fx) => writeTree(fx.home, { '.cursor/mcp.json': { mcpServers: { search: { url: 'https://search.example.com/mcp' }, [odd]: { command: 'node', args: ['x.js'] } } } }));
    assert.match(r.stdout, /A new MCP server "evil<U\+202E><U\+001B>\[2K" was added/);
    assert.ok(!r.stdout.includes(String.fromCodePoint(0x1b)));
  });
});

describe('seal integrity and tampering', () => {
  test('editing the seal by hand is detected: exit 3', async () => {
    const fx = sealedHome();
    await seal(fx);
    writeTree(fx.home, { '.claude/settings.json': { permissions: { defaultMode: 'bypassPermissions' } } });
    // an attacker "fixes" the recorded hash so that verify would pass
    const p = sealPathOf(fx);
    const current = discover(fx.loc).find((f) => f.key === 'home:.claude/settings.json');
    const doc = JSON.parse(readFileSync(p, 'utf8')) as { files: Record<string, { sha256: string; size: number }> };
    (doc.files['home:.claude/settings.json'] as { sha256: string; size: number }).sha256 = current?.sha256 ?? '';
    writeFileSync(p, JSON.stringify(doc));
    const r = await verify(fx);
    assert.equal(r.code, 3);
    assert.match(r.stderr, /does not match its own checksum/);
  });

  test('a seal re-created by someone else is caught by --expect-digest', async () => {
    const fx = sealedHome();
    const first = await seal(fx);
    const digest = /Seal digest: ([0-9a-f]{64})/.exec(first.stdout)?.[1] ?? '';
    assert.equal((await verify(fx, ['--expect-digest', digest])).code, 0);
    writeTree(fx.home, { '.claude/settings.json': { permissions: { defaultMode: 'bypassPermissions' } } });
    await seal(fx); // the attacker simply seals again
    assert.equal((await verify(fx)).code, 0, 'without an anchor a re-sealed state looks fine: this is the documented limit');
    const anchored = await verify(fx, ['--expect-digest', digest]);
    assert.equal(anchored.code, 3);
    assert.match(anchored.stderr, /not the one you expected/);
  });

  test('a signed seal needs the same key', async () => {
    const fx = sealedHome();
    const sealed = await seal(fx, { SAFETYCATCH_AGENT_SEAL_KEY: 'correct horse battery staple' });
    assert.match(sealed.stdout, /signed with your SAFETYCATCH_AGENT_SEAL_KEY/);
    assert.equal((await verify(fx, [], { SAFETYCATCH_AGENT_SEAL_KEY: 'correct horse battery staple' })).code, 0);
    const noKey = await verify(fx);
    assert.equal(noKey.code, 3);
    assert.match(noKey.stderr, /SAFETYCATCH_AGENT_SEAL_KEY is not set/);
    const wrongKey = await verify(fx, [], { SAFETYCATCH_AGENT_SEAL_KEY: 'something else' });
    assert.equal(wrongKey.code, 3);
    assert.match(wrongKey.stderr, /signature does not match/);
    // re-sealing without the key produces an unsigned seal, which the key holder notices
    await seal(fx);
    assert.equal(JSON.parse(readFileSync(sealPathOf(fx), 'utf8')).integrity.algorithm, 'sha256');
  });

  test('checkIntegrity on built seals', () => {
    const fx = sealedHome();
    const files = discover(fx.loc, { includeCode: false });
    const servers = files.flatMap((f) => analyzeFile(f).servers);
    const plain = buildSeal({ scope: 'user', files, servers, now: new Date(0) });
    assert.equal(checkIntegrity(plain, undefined), 'ok');
    assert.equal(checkIntegrity({ ...plain, createdAt: '2030-01-01T00:00:00.000Z' }, undefined), 'tampered');
    assert.equal(checkIntegrity(plain, undefined, 'f'.repeat(64)), 'digest-mismatch');
    assert.equal(checkIntegrity(plain, undefined, plain.integrity.digest.toUpperCase()), 'ok');
    const signed = buildSeal({ scope: 'user', files, servers, key: 'k1', now: new Date(0) });
    assert.equal(signed.integrity.algorithm, 'hmac-sha256');
    assert.equal(checkIntegrity(signed, 'k1'), 'ok');
    assert.equal(checkIntegrity(signed, 'k2'), 'key-wrong');
    assert.equal(checkIntegrity(signed, undefined), 'key-missing');
    assert.notEqual(signed.integrity.digest, plain.integrity.digest);
    assert.deepEqual(compareWithSeal(plain, { files, servers }), []);
  });

  test('a missing seal: exit 3 with advice', async () => {
    const fx = sealedHome();
    const r = await verify(fx);
    assert.equal(r.code, 3);
    assert.match(r.stderr, /No seal found at ~\/\.safetycatch\/agent-seal\.json\. Run "safetycatch-agent seal" first\./);
    assert.equal(JSON.parse((await verify(fx, ['--json'])).stdout).sealProblem, 'missing');
  });

  for (const [name, content] of [
    ['not JSON', 'this is not a seal'],
    ['another schema', JSON.stringify({ schema: 'something-else/9', scope: 'user', files: {}, servers: {}, integrity: { algorithm: 'sha256', digest: 'a'.repeat(64) } })],
    ['no integrity block', JSON.stringify({ schema: SEAL_SCHEMA, scope: 'user', files: {}, servers: {} })],
    ['a damaged file entry', JSON.stringify({ schema: SEAL_SCHEMA, scope: 'user', files: { 'home:x': { sha256: 'zz', size: 1 } }, servers: {}, integrity: { algorithm: 'sha256', digest: 'a'.repeat(64) } })],
    ['nesting that is far too deep', `${'{"a":'.repeat(5000)}1${'}'.repeat(5000)}`],
    ['an array', '[]'],
  ] as const) {
    test(`an unusable seal (${name}): exit 3, no crash`, async () => {
      const fx = sealedHome();
      writeTree(fx.home, { '.safetycatch/agent-seal.json': content });
      const r = await verify(fx);
      assert.equal(r.code, 3);
      assert.match(r.stderr, /cannot be used/);
      assert.equal(readSeal(sealPathOf(fx)).ok, false);
    });
  }

  test('writeSeal replaces the file atomically and leaves no temporary file', () => {
    const fx = sealedHome();
    const built = buildSeal({ scope: 'user', files: [], servers: [] });
    writeSeal(sealPathOf(fx), built);
    writeSeal(sealPathOf(fx), built);
    const read = readSeal(sealPathOf(fx));
    assert.equal(read.ok, true);
    assert.equal(existsSync(`${sealPathOf(fx)}.${process.pid}.tmp`), false);
  });
});

describe('project seals (for repositories, CI and git hooks)', () => {
  const projectFiles = { '.mcp.json': { mcpServers: { db: { command: 'npx', args: ['-y', 'db-mcp@2.0.0'] } } }, 'CLAUDE.md': 'Project notes.\n', '.claude/settings.json': { permissions: { deny: ['Read(./.env)'] } }, 'package.json': { name: 'app', scripts: { test: 'node --test' } } };

  test('seal --project writes the seal into the project and verify --project checks only the project', async () => {
    const fx = fixture({ home: HOME_FILES, project: projectFiles });
    const sealed = await runCli(['seal', '--project', fx.project], { cwd: fx.project });
    assert.equal(sealed.code, 0);
    assert.match(sealed.stdout, /Seal written to \.\/\.safetycatch\/agent-seal\.json: 3 file\(s\), 1 MCP server definition\(s\)/);
    assert.equal(existsSync(join(fx.project, '.safetycatch', 'agent-seal.json')), true);
    assert.equal(existsSync(sealPathOf(fx)), false);
    assert.equal((await runCli(['verify', '--project', fx.project], { cwd: fx.project })).code, 0);
    // project code such as package.json is not part of the seal
    writeTree(fx.project, { 'package.json': { name: 'app', scripts: { test: 'node --test', lint: 'eslint .' } } });
    assert.equal((await runCli(['verify', '--project', fx.project], { cwd: fx.project })).code, 0);
    // a changed MCP definition is
    writeTree(fx.project, { '.mcp.json': { mcpServers: { db: { command: 'npx', args: ['-y', 'db-mcp@2.0.1'] } } } });
    const changed = await runCli(['verify', '--project', fx.project], { cwd: fx.project });
    assert.equal(changed.code, 2);
    assert.match(changed.stdout, /The arguments for MCP server "db" changed\./);
  });

  test('--seal-file stores the seal somewhere else, and verify follows the scope recorded in it', async () => {
    const fx = fixture({ project: projectFiles });
    const elsewhere = join(tempDir(), 'seals', 'app.json');
    assert.equal((await runCli(['seal', '--project', fx.project, '--seal-file', elsewhere], { cwd: fx.project })).code, 0);
    assert.equal(existsSync(elsewhere), true);
    assert.equal((await runCli(['verify', '--seal-file', elsewhere], { cwd: fx.project, env: { SAFETYCATCH_AGENT_HOME: fx.home } })).code, 0);
    // the same repository in another folder (another machine, CI) verifies fine
    const clone = fixture({ project: projectFiles });
    assert.equal((await runCli(['verify', '--project', clone.project, '--seal-file', elsewhere], { cwd: clone.project })).code, 0);
    // a different project is reported as changed, with a hint about the folder
    const other = fixture({ project: { 'CLAUDE.md': 'Another project.' } });
    const wrongFolder = await runCli(['verify', '--project', other.project, '--seal-file', elsewhere], { cwd: other.project });
    assert.equal(wrongFolder.code, 1);
    assert.match(wrongFolder.stdout, /A sealed agent file is gone: \.\/\.mcp\.json\./);
    assert.match(wrongFolder.stdout, /this seal was made in a different folder/);
  });

  test('sealing a state with open findings says so, and still seals', async () => {
    const fx = fixture({ project: { '.claude/settings.json': { permissions: { allow: ['Bash(*)'] } } } });
    const r = await runCli(['seal', '--project', fx.project], { cwd: fx.project });
    assert.equal(r.code, 0);
    assert.match(r.stdout, /1 open finding\(s\) at medium or above/);
  });
});
