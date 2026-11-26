// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Generate docs/SUPPORTED_AGENTS.md from the registry and the AI CLI flag
// table:  pnpm run docs:agents
// A test compares the file with this output, so the document cannot drift.

import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AGENT_NAMES, CODE_SPECS, FILE_SPECS, type FileSpec } from '../src/agents/registry.ts';
import { AI_CLIS } from '../src/rules/aicli.ts';
import type { AgentId } from '../src/types.ts';

const BASE: Readonly<Record<FileSpec['base'], string>> = { home: '`~/`', appdata: 'app data (*)', project: 'project' };
const yes = (v: boolean): string => (v ? 'verified' : 'unverified');
const link = (url: string): string => (/^https:/.test(url) ? `[docs](${url})` : url === 'n/a' ? '' : 'none');

function table(specs: readonly FileSpec[]): string[] {
  const rows = ['| Location | Path | Used for | Status | Source | Note |', '|---|---|---|---|---|---|'];
  for (const s of specs) rows.push(`| ${BASE[s.base]} | \`${s.pattern}\` | ${s.kind} | ${yes(s.verified)} | ${link(s.source)} | ${s.note ?? ''} |`);
  return rows;
}

export function renderAgentsDoc(): string {
  const out: string[] = [
    '# Supported agents, file locations and flags',
    '',
    '<!-- Generated from src/agents/registry.ts and src/rules/aicli.ts by "pnpm run docs:agents". Do not edit by hand. -->',
    '',
    'This page lists every file `safetycatch-agent` looks for and every AI CLI flag it knows, and says for each one whether it was **verified** against the vendor\'s official documentation on **2026-11-26** (with the link that was read) or is **unverified** (taken from older documentation or common practice; treat it as best effort).',
    '',
    'Paths are relative to a base folder: your home folder (`~/`), the project folder, or the per-user application data folder (*): `%APPDATA%` on Windows, `~/Library/Application Support` on macOS, `$XDG_CONFIG_HOME` or `~/.config` on Linux. `*` matches inside one path segment, `**` any number of folders (bounded depth). `CLAUDE_CONFIG_DIR` and `CODEX_HOME` are honoured when no explicit `--home` is given.',
    '',
    '## What changed in the vendor documentation (found while verifying)',
    '',
    '- **Windsurf** documentation now redirects to **Devin Desktop** (`docs.windsurf.com` -> `docs.devin.ai`). The documented MCP files are `.devin/mcp_config.json`, `.devin/mcp_config.local.json` and `~/.config/devin/mcp_config.json`; rules live in `.devin/rules/` and `.devin/global_rules.md`, with `.windsurf/rules/`, `.windsurf/global_rules.md` and `.windsurfrules` still imported. The former `~/.codeium/windsurf/mcp_config.json` is no longer documented and is scanned as unverified.',
    '- **Codex** documentation moved: `developers.openai.com/codex/...` redirects to `learn.chatgpt.com/docs/...`. `approval_policy` accepts `on-request`, `never` or a granular table; `untrusted` is unsupported and `on-failure` deprecated. `--full-auto` is not in the current CLI reference (kept as an unverified flag).',
    '- **Amazon Q Developer CLI** is documented as **Kiro CLI** (`kiro-cli`). The AWS page for the old `q` command did not render, so the `q chat --trust-all-tools` form is unverified.',
    '- **Cursor CLI** documents its program as `agent`; the older `cursor-agent` name is unverified. `.cursor/rules` requires `.mdc` files (plain `.md` is ignored by Cursor).',
    '- **VS Code** documents `.vscode/mcp.json` (key `servers`), a user-profile `mcp.json` (no path given), a workspace-root `.mcp.json` behind an experimental setting, and `~/.copilot/mcp-config.json`.',
    '- **Claude Code**: `permissions.defaultMode` values `auto` and `bypassPermissions` no longer take effect from project or local settings (since v2.1.257); an unanchored allow rule such as `*` or `mcp__*` is skipped. Both are still reported, because older versions honoured them and because they show intent.',
    '- **MCP** current revision is **2026-07-28**: the `initialize` handshake is gone, every request carries its protocol version in `_meta`, and `server/discover` is the recommended stdio probe. `--probe` and `safetycatch-agent mcp` follow it and keep the legacy handshake as a fallback.',
    '',
    '## Not covered yet',
    '',
    '- Organisation-managed settings (`managed-settings.json`, `managed-mcp.json`, server-managed settings, MDM policies) and other system-wide files outside the home folder.',
    '- Agents whose configuration lives in an editor\'s internal storage (Cline, Roo Code global settings), Zed, Continue, Amp, opencode and JetBrains AI Assistant beyond the entries listed under "Other agents".',
    '- Remote MCP servers are never contacted, so their tool descriptions cannot be sealed.',
    '',
  ];
  const agents = [...new Set(FILE_SPECS.map((s) => s.agent))] as AgentId[];
  for (const agent of agents) {
    const specs = FILE_SPECS.filter((s) => s.agent === agent);
    const verified = specs.filter((s) => s.verified).length;
    out.push(`## ${AGENT_NAMES[agent]}`, '', `${specs.length} locations, ${verified} verified.`, '', ...table(specs), '');
  }
  out.push('## Project code checked for AI CLI misuse', '', 'These files are scanned for commands that start an AI CLI with its safety checks off. They are not part of the seal. With `scan --deps`, the install scripts of packages in `node_modules` are checked as well.', '', ...table(CODE_SPECS), '');
  out.push(
    '## AI CLI flags',
    '',
    'Flags that switch permission prompts or the sandbox off ("bypass") and flags or sub-commands that make the CLI run without a person at the keyboard. A flag with a value is matched as `--flag value` and `--flag=value`.',
    '',
    '| CLI | Program names | Bypass flags | Non-interactive | Source |',
    '|---|---|---|---|---|',
  );
  for (const cli of AI_CLIS) {
    const names = [...cli.binaries, ...Object.keys(cli.ambiguousBinaries ?? {}).map((n) => `${n} (only with its own flags)`), ...cli.packages.map((p) => `npm: ${p}`)].map((n) => `\`${n}\``).join(', ');
    const flags = (list: typeof cli.bypass): string => list.map((f) => `\`${f.flag}${f.value !== undefined ? ` ${f.value}` : ''}\` (${yes(f.verified)})`).join('<br>');
    out.push(`| ${cli.name} | ${names} | ${flags(cli.bypass)} | ${flags(cli.nonInteractive)} | ${link(cli.source)} |`);
  }
  out.push(
    '',
    '## Hook contract',
    '',
    'The Claude Code PreToolUse hook contract (input fields, exit codes, decision JSON) was verified against <https://code.claude.com/docs/en/hooks>; see [HOOKS.md](HOOKS.md).',
    '',
    '## How to re-verify',
    '',
    'Open the linked page, compare the path or flag, and update `verified`, `source` and `note` in `src/agents/registry.ts` or `src/rules/aicli.ts`. Then run `pnpm run docs:agents`. A generic test creates a sample file for every entry and checks that it is discovered.',
    '',
  );
  return out.join('\n');
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const target = fileURLToPath(new URL('../docs/SUPPORTED_AGENTS.md', import.meta.url));
  writeFileSync(target, renderAgentsDoc());
  console.log(`wrote ${target}`);
}
