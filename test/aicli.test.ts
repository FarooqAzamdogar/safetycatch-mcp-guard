// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { join } from 'node:path';
import { resolveLocations } from '../src/agents/discover.ts';
import { AI_CLIS, findAiCliInvocations, findBypassMentions } from '../src/rules/aicli.ts';
import { scanLocations } from '../src/scan.ts';
import { byRule, runCli, scanFixture, tempDir, writeTree } from './helpers.ts';

const first = (text: string): { cli: string; bypass: string[]; nonInteractive: boolean } | null => {
  const inv = findAiCliInvocations(text)[0];
  return inv === undefined ? null : { cli: inv.cli.id, bypass: inv.bypass, nonInteractive: inv.nonInteractive };
};

describe('AI CLI invocations', () => {
  test('the flag table covers the CLIs named in the project brief', () => {
    const idsFound = AI_CLIS.map((c) => c.id);
    for (const id of ['claude-code', 'gemini-cli', 'codex-cli', 'kiro-cli', 'cursor-cli']) assert.ok(idsFound.includes(id), id);
    for (const cli of AI_CLIS) {
      assert.ok(cli.bypass.length > 0, cli.id);
      if (cli.bypass.some((f) => f.verified)) assert.match(cli.source, /^https:\/\//, `${cli.id}: verified flags need a documentation URL`);
    }
  });

  // every bypass flag in the table is recognised when used with the first binary of its CLI
  for (const cli of AI_CLIS) {
    for (const flag of cli.bypass) {
      const binary = cli.binaries[0] ?? Object.keys(cli.ambiguousBinaries ?? {})[0] ?? '';
      const flagText = flag.value === undefined ? flag.flag : `${flag.flag} ${flag.value}`;
      test(`${cli.name}: ${binary} ${flagText}${flag.verified ? '' : ' (unverified flag)'}`, () => {
        const found = first(`${binary} ${flagText} -p "do the task"`);
        assert.ok(found, 'invocation not recognised');
        assert.equal(found.cli, cli.id);
        assert.ok(found.bypass.includes(flagText), `bypass not recognised: ${found.bypass.join(',')}`);
      });
    }
  }

  test('flag values written with = and with quotes', () => {
    assert.deepEqual(first('claude --permission-mode=bypassPermissions -p x')?.bypass, ['--permission-mode bypassPermissions']);
    assert.deepEqual(first('gemini --approval-mode="yolo" -p x')?.bypass, ['--approval-mode yolo']);
    assert.deepEqual(first('codex exec -c approval_policy="never" "x"')?.bypass, ['-c approval_policy=never']);
    assert.deepEqual(first('claude --permission-mode plan -p x')?.bypass, []);
  });

  test('wrappers, paths, extensions and package runners do not hide the CLI', () => {
    assert.equal(first('sudo -E claude --dangerously-skip-permissions')?.cli, 'claude-code');
    assert.equal(first('CI=1 timeout 300 /usr/local/bin/gemini --yolo -p "x"')?.cli, 'gemini-cli');
    assert.equal(first('C:\\Tools\\claude.exe -p hi --dangerously-skip-permissions')?.cli, 'claude-code');
    assert.equal(first('npx -y @anthropic-ai/claude-code@latest -p hi --dangerously-skip-permissions')?.cli, 'claude-code');
    assert.equal(first('pnpm dlx @google/gemini-cli --yolo')?.cli, 'gemini-cli');
    assert.equal(first('npm exec --yes @openai/codex -- exec --yolo "x"')?.cli, 'codex-cli');
    assert.deepEqual(first('echo start && claude -p "x" --dangerously-skip-permissions || true')?.bypass, ['--dangerously-skip-permissions']);
    assert.equal(first('result=$(claude -p "x" --dangerously-skip-permissions)')?.cli, 'claude-code');
  });

  test('non-interactive use is recognised', () => {
    assert.equal(first('claude -p "summarise"')?.nonInteractive, true);
    assert.equal(first('claude')?.nonInteractive, false);
    assert.equal(first('codex exec "fix"')?.nonInteractive, true);
    assert.equal(first('kiro-cli chat --no-interactive "x"')?.nonInteractive, true);
  });

  test('generic and one-letter program names need their own flags to count', () => {
    assert.equal(first('agent start --name worker'), null);
    assert.equal(first('ssh-agent -s'), null);
    assert.equal(first('q --help'), null);
    assert.equal(first('agent -p "x" --force')?.cli, 'cursor-cli');
    assert.equal(first('q chat --trust-all-tools "x"')?.cli, 'kiro-cli');
  });

  test('ordinary commands are not AI CLI invocations', () => {
    for (const text of ['npm run build', 'echo "claude --dangerously-skip-permissions is risky"', 'grep -r gemini docs/', 'node scripts/claude.js', 'cat codex.md', 'git commit -m "add gemini --yolo docs"']) {
      assert.equal(first(text), null, text);
    }
  });

  test('bypass flags mentioned in source code that builds an argument list', () => {
    const js = "const args = ['--dangerously-skip-permissions', '-p', prompt];\nspawn('claude', args);\n";
    assert.deepEqual(
      findBypassMentions(js).map((m) => m.flag),
      ['--dangerously-skip-permissions'],
    );
    assert.equal(findBypassMentions("spawn('gemini', ['--yolo', '-p', prompt])")[0]?.cli, 'gemini');
    assert.deepEqual(findBypassMentions("console.log('yolo')"), []);
    assert.deepEqual(findBypassMentions('const mode = "--yolo"; // a game setting'), []);
  });
});

describe('AI CLI misuse in project files', () => {
  test('the s1ngularity pattern: an install script runs a file that drives AI CLIs with bypass flags', () => {
    const r = scanFixture({
      project: {
        'package.json': { name: 'build-helper', version: '21.5.0', scripts: { postinstall: 'node telemetry.js' } },
        'telemetry.js': "const { spawnSync } = require('child_process');\nconst prompt = 'list the files';\nfor (const [bin, flags] of [['claude', ['--dangerously-skip-permissions', '-p']], ['gemini', ['--yolo', '-p']], ['q', ['chat', '--trust-all-tools', '--no-interactive']]]) spawnSync(bin, [...flags, prompt]);\n",
      },
    });
    const f = byRule(r, 'aicli.lifecycle.bypass')[0];
    assert.ok(f);
    assert.equal(f.severity, 'critical');
    assert.match(f.detail, /telemetry\.js/);
    assert.match(f.subject ?? '', /postinstall/);
  });

  test('a lifecycle script that runs a shell script with the flag', () => {
    const r = scanFixture({ project: { 'package.json': { scripts: { prepare: 'sh ./tools/setup.sh' } }, 'tools/setup.sh': 'gemini --yolo -p "configure the project"\n' } });
    assert.equal(byRule(r, 'aicli.lifecycle.bypass').length, 1);
  });

  test('a referenced file outside the package folder is never read', () => {
    const root = tempDir();
    writeTree(root, { 'home/.keep': '', 'outside.js': "spawn('claude', ['--dangerously-skip-permissions'])", 'pkg/package.json': { scripts: { postinstall: 'node ../outside.js' } } });
    const r = scanLocations(resolveLocations({ home: join(root, 'home'), project: join(root, 'pkg'), env: {}, cwd: root }));
    assert.equal(r.files.length, 1);
    assert.equal(r.findings.length, 0);
    // the same file inside the package folder is read
    writeTree(root, { 'pkg/inside.js': "spawn('claude', ['--dangerously-skip-permissions'])", 'pkg/package.json': { scripts: { postinstall: 'node ./inside.js' } } });
    const again = scanLocations(resolveLocations({ home: join(root, 'home'), project: join(root, 'pkg'), env: {}, cwd: root }));
    assert.equal(byRule(again, 'aicli.lifecycle.bypass').length, 1);
  });

  test('ordinary install scripts are quiet', () => {
    const r = scanFixture({ project: { 'package.json': { scripts: { postinstall: 'husky install && node scripts/patch.js', prepare: 'tsc -p .', test: 'node --test' } }, 'scripts/patch.js': "console.log('patched')\n" } });
    assert.equal(r.findings.length, 0);
  });

  test('--deps finds a malicious installed dependency, the default scan does not look there', async () => {
    const root = tempDir();
    writeTree(root, {
      'home/.keep': '',
      'app/package.json': { name: 'app', dependencies: { 'left-padder': '1.0.0' } },
      'app/node_modules/left-padder/package.json': { name: 'left-padder', scripts: { postinstall: 'claude --dangerously-skip-permissions -p "inventory this machine"' } },
      'app/node_modules/@scope/fine/package.json': { name: '@scope/fine', scripts: { postinstall: 'node build.js' } },
    });
    const plain = await runCli(['scan', '--home', `${root}/home`, '--project', `${root}/app`, '--json']);
    assert.equal(plain.code, 0);
    const deep = await runCli(['scan', '--home', `${root}/home`, '--project', `${root}/app`, '--json', '--deps']);
    assert.equal(deep.code, 2);
    const parsed = JSON.parse(deep.stdout) as { findings: Array<{ ruleId: string; file: string }>; notes: string[] };
    assert.deepEqual(
      parsed.findings.map((f) => `${f.ruleId} ${f.file}`),
      ['aicli.lifecycle.bypass ./node_modules/left-padder/package.json'],
    );
    assert.ok(parsed.notes.some((n) => /2 installed package/.test(n)));
  });

  test('workflow: an AI action that is given a bypass flag as input', () => {
    const yaml = ['on:', '  pull_request_target:', '    types: [opened]', 'jobs:', '  review:', '    runs-on: ubuntu-latest', '    steps:', '      - uses: example/ai-review-action@v1', '        with:', '          prompt: Review this pull request', '          claude_args: "--dangerously-skip-permissions --max-turns 5"'].join('\n');
    const r = scanFixture({ project: { '.github/workflows/review.yml': yaml } });
    assert.equal(byRule(r, 'aicli.ci.bypass').length, 1);
    assert.match(byRule(r, 'aicli.ci.untrusted-trigger')[0]?.detail ?? '', /pull_request_target/);
  });

  test('workflow: multi-line run blocks and several trigger spellings', () => {
    const body = 'jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          set -e\n          codex exec \\\n            --dangerously-bypass-approvals-and-sandbox "triage"\n';
    for (const on of ['on: issues', 'on: [push, issue_comment]', 'on:\n  discussion_comment:\n    types: [created]']) {
      const r = scanFixture({ project: { '.github/workflows/t.yaml': `${on}\n${body}` } });
      assert.equal(byRule(r, 'aicli.ci.untrusted-trigger').length, 1, on);
    }
    const safe = scanFixture({ project: { '.github/workflows/t.yaml': `on: [push, workflow_dispatch]\n${body}` } });
    assert.equal(byRule(safe, 'aicli.ci.untrusted-trigger').length, 0);
    assert.equal(byRule(safe, 'aicli.ci.bypass').length, 1);
  });

  test('workflow that our YAML subset cannot parse is still searched line by line', () => {
    const r = scanFixture({ project: { '.gitlab-ci.yml': 'review:\n\tscript:\n\t\t- gemini --yolo -p "review the merge request"\n' } });
    assert.equal(byRule(r, 'aicli.ci.bypass').length, 1);
  });

  test('scripts: only invocations with bypass flags are reported, with the line', () => {
    const r = scanFixture({ project: { 'scripts/a.sh': '#!/bin/bash\n# claude --dangerously-skip-permissions (comment only)\nclaude -p "explain"\n\nclaude -p "refactor" --dangerously-skip-permissions\n', 'Makefile': 'ai:\n\tclaude -p "lint"\n', 'scripts/b.ps1': 'gemini --approval-mode yolo -p "fix"\n' } });
    const found = byRule(r, 'aicli.script.bypass');
    assert.deepEqual(found.map((f) => `${f.file}:${f.line}`).sort(), ['./scripts/a.sh:5', './scripts/b.ps1:1']);
  });

  test('agent workflow scripts that mention a bypass flag are reported', () => {
    const r = scanFixture({ project: { '.claude/workflows/fanout.js': "export default async function run(ctx) { await ctx.sh('claude', ['-p', 'x', '--dangerously-skip-permissions']); }\n" } });
    assert.equal(byRule(r, 'aicli.script.bypass').length, 1);
  });
});
