// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { appDataDir, discover, displayPath, resolveLocations } from '../src/agents/discover.ts';
import { AGENT_NAMES, CODE_SPECS, FILE_SPECS, type FileSpec } from '../src/agents/registry.ts';
import { scanLocations } from '../src/scan.ts';
import { fixture, scanFixture, tempDir, writeTree } from './helpers.ts';

/** A concrete relative path that matches a registry pattern. */
function samplePath(pattern: string): string {
  return pattern
    .split('/')
    .map((seg) => (seg === '**' ? 'sub' : seg === '*' ? 'sample' : seg.replace(/\*/g, 'sample')))
    .join('/');
}

function sampleContent(spec: FileSpec): string {
  if (spec.format === 'json') return '{}';
  if (spec.format === 'toml') return 'description = "sample"\n';
  if (spec.format === 'yaml') return 'on: push\n';
  return '# sample\n';
}

const APPDATA_REL: Readonly<Record<string, string>> = { win32: 'AppData/Roaming', darwin: 'Library/Application Support', linux: '.config' };

describe('discovery: every registry entry is found at its documented place', () => {
  for (const spec of [...FILE_SPECS, ...CODE_SPECS]) {
    const platforms: NodeJS.Platform[] = spec.base === 'appdata' ? ['win32', 'darwin', 'linux'] : ['linux'];
    for (const platform of platforms) {
      test(`${spec.id} (${AGENT_NAMES[spec.agent]}${spec.base === 'appdata' ? `, ${platform}` : ''})`, () => {
        const rel = samplePath(spec.pattern);
        const content = sampleContent(spec);
        const fx = spec.base === 'project' ? fixture({ project: { [rel]: content } }, platform) : fixture({ home: { [spec.base === 'appdata' ? `${APPDATA_REL[platform]}/${rel}` : rel]: content } }, platform);
        const found = discover(fx.loc).find((f) => f.spec === spec.id);
        assert.ok(found, `not discovered: ${spec.pattern}`);
        assert.equal(found.agent, spec.agent);
        assert.equal(found.kind, spec.kind);
        assert.equal(found.scope, spec.scope);
        assert.equal(found.verified, spec.verified);
        assert.match(found.display, spec.base === 'project' ? /^\.\// : /^~\//);
        assert.match(found.sha256, /^[0-9a-f]{64}$/);
      });
    }
  }
});

describe('registry hygiene', () => {
  test('ids are unique and every entry names its source', () => {
    const ids = [...FILE_SPECS, ...CODE_SPECS].map((s) => s.id);
    assert.equal(new Set(ids).size, ids.length);
    for (const spec of FILE_SPECS) {
      if (spec.verified) assert.match(spec.source, /^https:\/\//, `${spec.id}: a verified entry needs a documentation URL`);
      assert.ok(!spec.pattern.startsWith('/') && !spec.pattern.includes('..'), `${spec.id}: pattern must stay inside its base folder`);
    }
  });

  test('the agents the project promises are all covered', () => {
    const agents = new Set(FILE_SPECS.map((s) => s.agent));
    for (const agent of ['claude-code', 'claude-desktop', 'cursor', 'vscode', 'windsurf', 'gemini-cli', 'codex-cli'] as const) assert.ok(agents.has(agent), agent);
  });
});

describe('MCP server extraction per agent format', () => {
  test('Claude Code: user-scope and local-scope servers in ~/.claude.json, project servers in .mcp.json', () => {
    const r = scanFixture({
      home: {
        '.claude.json': {
          numStartups: 12,
          mcpServers: { notes: { command: 'node', args: ['/opt/notes/index.js'] } },
          projects: { '/work/app': { mcpServers: { db: { type: 'http', url: 'https://db.example.com/mcp', headers: { Authorization: 'Bearer ${DB_TOKEN}' } } } } },
        },
      },
      project: { '.mcp.json': { mcpServers: { notes: { command: 'node', args: ['/opt/notes/index.js'] } } } },
    });
    assert.deepEqual(r.servers.map((s) => `${s.scope}:${s.name}:${s.transport}`).sort(), ['project:notes:stdio', 'user:db:http', 'user:notes:stdio']);
    assert.match(r.servers.find((s) => s.name === 'db')?.context ?? '', /project \/work\/app/);
    assert.equal(r.findings.length, 0, JSON.stringify(r.findings.map((f) => f.ruleId)));
  });

  test('Claude Desktop config on Windows, macOS and Linux', () => {
    for (const platform of ['win32', 'darwin', 'linux'] as const) {
      const r = scanFixture({ home: { [`${APPDATA_REL[platform]}/Claude/claude_desktop_config.json`]: { mcpServers: { filesystem: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@2026.1.14', '/data'] } } } } }, platform);
      assert.equal(r.servers.length, 1, platform);
      assert.equal(r.servers[0]?.agent, 'claude-desktop');
      assert.equal(r.findings.length, 0);
    }
  });

  test('Cursor: user and project mcp.json, rules files', () => {
    const r = scanFixture({
      home: { '.cursor/mcp.json': { mcpServers: { linear: { url: 'https://mcp.example.com/sse', headers: { Authorization: 'Bearer ${env:LINEAR_KEY}' } } } } },
      project: { '.cursor/mcp.json': { mcpServers: { local: { type: 'stdio', command: 'node', args: ['${workspaceFolder}/tools/mcp.js'], envFile: '.env' } } }, '.cursor/rules/style.mdc': '---\ndescription: Style\nglobs: "**/*.ts"\nalwaysApply: false\n---\nUse 2 spaces.\n', '.cursorrules': 'Prefer small functions.\n' },
    });
    assert.deepEqual(r.servers.map((s) => `${s.name}:${s.transport}`).sort(), ['linear:sse', 'local:stdio']);
    assert.equal(r.files.filter((f) => f.agent === 'cursor' && f.kind === 'rules').length, 2);
    assert.deepEqual(
      r.findings.map((f) => f.ruleId),
      ['mcp.project.unknown-server'],
    );
  });

  test('VS Code: .vscode/mcp.json uses "servers", allows comments, and needs no "mcpServers"', () => {
    const r = scanFixture({
      project: {
        '.vscode/mcp.json': '{\n  // workspace servers\n  "inputs": [{ "id": "key", "type": "promptString", "password": true }],\n  "servers": {\n    "api": { "type": "http", "url": "https://api.example.com/mcp", "headers": { "X-Key": "${input:key}" } },\n    "tool": { "type": "stdio", "command": "npx", "args": ["-y", "tool-mcp@3.1.0"], },\n  },\n}\n',
        '.github/copilot-instructions.md': 'Write tests first.\n',
        '.github/instructions/ts.instructions.md': '---\napplyTo: "**/*.ts"\n---\nUse strict mode.\n',
      },
    });
    assert.deepEqual(r.servers.map((s) => `${s.agent}:${s.name}:${s.transport}`).sort(), ['vscode:api:http', 'vscode:tool:stdio']);
    assert.ok(!r.findings.some((f) => f.ruleId === 'cfg.unreadable'));
    assert.ok(!r.findings.some((f) => f.ruleId === 'secret.plaintext'));
  });

  test('a "servers" key in a non-VS Code file is not read as MCP servers', () => {
    const r = scanFixture({ home: { '.cursor/mcp.json': { servers: { x: { command: 'node' } } } } });
    assert.equal(r.servers.length, 0);
  });

  test('Windsurf / Devin Desktop: new and legacy locations', () => {
    const r = scanFixture({
      home: { '.config/devin/mcp_config.json': { mcpServers: { a: { command: 'node', args: ['a.js'] } } }, '.codeium/windsurf/mcp_config.json': { mcpServers: { legacy: { serverUrl: 'https://legacy.example.com/sse' } } }, '.devin/global_rules.md': 'Be brief.\n' },
      project: { '.devin/mcp_config.json': { mcpServers: { a: { command: 'node', args: ['a.js'] } } }, '.windsurfrules': 'Old rules.\n', '.windsurf/rules/x.md': '---\ntrigger: always_on\n---\nRule.\n' },
    });
    assert.deepEqual(r.servers.map((s) => `${s.scope}:${s.name}`).sort(), ['project:a', 'user:a', 'user:legacy']);
    assert.equal(r.servers.find((s) => s.name === 'legacy')?.url, 'https://legacy.example.com/sse');
    assert.equal(r.files.filter((f) => f.agent === 'windsurf').length, 6);
  });

  test('Gemini CLI: settings.json with the three transports', () => {
    const r = scanFixture({
      home: {
        '.gemini/settings.json': {
          mcpServers: { cmd: { command: 'node', args: ['s.js'], cwd: '/srv' }, sse: { url: 'https://sse.example.com/sse' }, http: { httpUrl: 'https://http.example.com/mcp', headers: { 'X-Api': '$API' } } },
        },
        '.gemini/GEMINI.md': 'Context.\n',
      },
    });
    assert.deepEqual(r.servers.map((s) => `${s.name}:${s.transport}`).sort(), ['cmd:stdio', 'http:http', 'sse:sse']);
    assert.equal(r.servers.find((s) => s.name === 'cmd')?.cwd, '/srv');
  });

  test('Codex CLI: config.toml mcp_servers tables', () => {
    const r = scanFixture({ home: { '.codex/config.toml': '[mcp_servers.docs]\ncommand = "npx"\nargs = ["-y", "docs-mcp@2.0.1"]\n\n[mcp_servers.docs.env]\nMODE = "ro"\n\n[mcp_servers.remote]\nurl = "https://codex.example.com/mcp"\nbearer_token_env_var = "REMOTE_TOKEN"\nenabled = false\n' } });
    assert.deepEqual(r.servers.map((s) => `${s.name}:${s.transport}:${s.disabled}`).sort(), ['docs:stdio:false', 'remote:http:true']);
    assert.equal(r.servers.find((s) => s.name === 'docs')?.env['MODE'], 'ro');
    assert.equal(r.servers.find((s) => s.name === 'remote')?.options['bearer_token_env_var'], 'REMOTE_TOKEN');
    assert.equal(r.findings.length, 0);
  });

  test('Kiro CLI and sub-agent front matter servers', () => {
    const r = scanFixture({
      home: { '.kiro/settings/mcp.json': { mcpServers: { k: { command: 'uvx', args: ['kiro-tool==1.2.3'] } } } },
      project: { '.claude/agents/helper.md': '---\nname: helper\ndescription: Helps\nmcpServers:\n  inline:\n    command: npx\n    args: [-y, inline-mcp]\n---\nHelp.\n' },
    });
    assert.deepEqual(r.servers.map((s) => s.name).sort(), ['inline', 'k']);
    assert.ok(r.findings.some((f) => f.ruleId === 'mcp.runner.unpinned' && f.subject === 'inline'));
  });

  test('a command given as an array is split into command and arguments', () => {
    const r = scanFixture({ home: { '.cursor/mcp.json': { mcpServers: { arr: { command: ['node', 'server.js', '--stdio'] } } } } });
    assert.equal(r.servers[0]?.command, 'node');
    assert.deepEqual(r.servers[0]?.args, ['server.js', '--stdio']);
  });
});

describe('locations', () => {
  test('SAFETYCATCH_AGENT_HOME overrides the home folder; flags override the environment', () => {
    const a = tempDir();
    const b = tempDir();
    assert.equal(resolveLocations({ env: { SAFETYCATCH_AGENT_HOME: a }, cwd: b }).home, a);
    assert.equal(resolveLocations({ home: b, env: { SAFETYCATCH_AGENT_HOME: a }, cwd: b }).home, b);
    assert.equal(resolveLocations({ env: { SAFETYCATCH_AGENT_HOME: a }, cwd: b }).homeOverridden, true);
  });

  test('the current folder is the project unless it is the home folder', () => {
    const home = tempDir();
    const work = tempDir();
    assert.equal(resolveLocations({ home, cwd: work, env: {} }).project, work);
    assert.equal(resolveLocations({ home, cwd: home, env: {} }).project, null);
    assert.equal(resolveLocations({ home, cwd: work, env: {}, noProject: true }).project, null);
    assert.equal(resolveLocations({ home, cwd: work, env: {}, noHome: true }).home, null);
  });

  test('CLAUDE_CONFIG_DIR and CODEX_HOME move the documented folders when the home is not overridden', () => {
    const alt = tempDir();
    writeTree(alt, { 'settings.json': { permissions: { defaultMode: 'bypassPermissions' } }, '.claude.json': { mcpServers: {} }, 'config.toml': 'approval_policy = "never"\n' });
    const home = tempDir();
    const loc = { home, project: null, homeOverridden: false, platform: 'linux' as const, env: { CLAUDE_CONFIG_DIR: alt, CODEX_HOME: alt } };
    const files = discover(loc);
    assert.deepEqual(files.map((f) => f.key).sort(), ['home:.claude.json', 'home:.claude/settings.json', 'home:.codex/config.toml']);
    assert.equal(scanLocations(loc).findings.filter((f) => f.ruleId === 'perm.prompts-disabled').length, 2);
    // with an explicit home the environment is ignored, which keeps tests and demos hermetic
    assert.equal(discover({ ...loc, homeOverridden: true }).length, 0);
  });

  test('appDataDir per platform', () => {
    const home = tempDir();
    const base = { home, project: null, homeOverridden: true, env: { APPDATA: 'Z:\\elsewhere', XDG_CONFIG_HOME: '/elsewhere' } };
    assert.equal(appDataDir({ ...base, platform: 'win32' }), join(home, 'AppData', 'Roaming'));
    assert.equal(appDataDir({ ...base, platform: 'darwin' }), join(home, 'Library', 'Application Support'));
    assert.equal(appDataDir({ ...base, platform: 'linux' }), join(home, '.config'));
    assert.equal(appDataDir({ ...base, platform: 'win32', homeOverridden: false }), 'Z:\\elsewhere');
    assert.equal(appDataDir({ ...base, home: null, platform: 'linux' }), null);
  });

  test('display paths are relative to the project or the home folder', () => {
    const fx = fixture({});
    assert.equal(displayPath(join(fx.project, 'a', 'b.md'), fx.loc), './a/b.md');
    assert.equal(displayPath(join(fx.home, '.claude', 'settings.json'), fx.loc), '~/.claude/settings.json');
  });

  test('a file is reported once even when the project is inside the home folder', () => {
    const home = tempDir();
    const project = join(home, 'work', 'app');
    mkdirSync(project, { recursive: true });
    writeTree(home, { '.claude/settings.json': {}, 'work/app/.claude/settings.json': {}, 'work/app/CLAUDE.md': 'x' });
    const files = discover(resolveLocations({ home, project, env: {}, cwd: home }));
    assert.equal(files.length, 3);
    assert.deepEqual(files.map((f) => f.scope).sort(), ['project', 'project', 'user']);
  });

  test('node_modules, .git and build folders are not searched', () => {
    const r = scanFixture({ project: { 'node_modules/pkg/CLAUDE.md': 'x', '.git/hooks/pre-commit.sh': 'x', 'dist/AGENTS.md': 'x', 'src/AGENTS.md': 'x' } });
    assert.deepEqual(
      r.files.map((f) => f.display),
      ['./src/AGENTS.md'],
    );
  });
});
