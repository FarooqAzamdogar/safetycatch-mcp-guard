// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// Where AI agents keep their configuration and instruction files.
//
// `verified: true` means the location and format were read in the vendor's
// official documentation on 2026-11-26 (URL in `source`). Everything else is
// from earlier documentation or common knowledge and is marked unverified in
// docs/SUPPORTED_AGENTS.md, which is generated from the same facts.
//
// Patterns are relative to a base folder:
//   home     the user's home folder
//   appdata  %APPDATA% on Windows, ~/Library/Application Support on macOS,
//            $XDG_CONFIG_HOME or ~/.config on Linux
//   project  the project folder
// `*` matches inside one path segment, `**` any number of folders (bounded).
// Order matters: the first entry that matches a file names its agent and kind.

import type { AgentId, FileFormat, FileKind, Scope } from '../types.ts';

export interface FileSpec {
  id: string;
  agent: AgentId;
  scope: Scope;
  base: 'home' | 'appdata' | 'project';
  pattern: string;
  kind: FileKind;
  format: FileFormat;
  verified: boolean;
  source: string;
  note?: string;
  /** Rewritten constantly by the agent: not hashed into the seal (its MCP servers still are). */
  volatile?: boolean;
  /** Larger size cap in bytes for known-large files. */
  maxBytes?: number;
  /** How deep `**` may go (default 4). */
  maxDepth?: number;
}

const CC_DIR = 'https://code.claude.com/docs/en/claude-directory';
const CC_SETTINGS = 'https://code.claude.com/docs/en/settings';
const CC_MCP = 'https://code.claude.com/docs/en/mcp';
const CC_HOOKS = 'https://code.claude.com/docs/en/hooks';
const CLAUDE_DESKTOP = 'https://modelcontextprotocol.io/docs/develop/connect-local-servers';
const CURSOR_MCP = 'https://cursor.com/docs/context/mcp';
const CURSOR_RULES = 'https://cursor.com/docs/context/rules';
const VSCODE_MCP = 'https://code.visualstudio.com/docs/agents/reference/mcp-configuration';
const VSCODE_INSTRUCTIONS = 'https://code.visualstudio.com/docs/copilot/customization/custom-instructions';
const WINDSURF_MCP = 'https://docs.devin.ai/desktop/cascade/mcp';
const WINDSURF_RULES = 'https://docs.devin.ai/desktop/cascade/memories';
const GEMINI = 'https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md';
const CODEX = 'https://developers.openai.com/codex/config-reference';
const KIRO = 'https://kiro.dev/docs/reference/cli-commands/';
const UNVERIFIED = 'unverified';

const STATE_MAX = 16 * 1024 * 1024;

export const FILE_SPECS: readonly FileSpec[] = [
  // ------------------------------------------------------------ Claude Code (user)
  { id: 'claude.user.settings', agent: 'claude-code', scope: 'user', base: 'home', pattern: '.claude/settings.json', kind: 'settings', format: 'json', verified: true, source: CC_SETTINGS },
  {
    id: 'claude.user.state',
    agent: 'claude-code',
    scope: 'user',
    base: 'home',
    pattern: '.claude.json',
    kind: 'state',
    format: 'json',
    verified: true,
    source: CC_MCP,
    volatile: true,
    maxBytes: STATE_MAX,
    note: 'Holds user-scope and local-scope MCP servers (projects.<path>.mcpServers is documented; the top-level mcpServers key is not shown in the docs). Rewritten often, so only its MCP servers are sealed.',
  },
  { id: 'claude.user.memory', agent: 'claude-code', scope: 'user', base: 'home', pattern: '.claude/CLAUDE.md', kind: 'instructions', format: 'markdown', verified: true, source: CC_DIR },
  { id: 'claude.user.rules', agent: 'claude-code', scope: 'user', base: 'home', pattern: '.claude/rules/**/*.md', kind: 'rules', format: 'markdown', verified: true, source: CC_DIR },
  { id: 'claude.user.skills', agent: 'claude-code', scope: 'user', base: 'home', pattern: '.claude/skills/*/SKILL.md', kind: 'skill', format: 'markdown', verified: true, source: CC_DIR },
  { id: 'claude.user.commands', agent: 'claude-code', scope: 'user', base: 'home', pattern: '.claude/commands/**/*.md', kind: 'command', format: 'markdown', verified: true, source: CC_DIR },
  { id: 'claude.user.agents', agent: 'claude-code', scope: 'user', base: 'home', pattern: '.claude/agents/**/*.md', kind: 'agent-def', format: 'markdown', verified: true, source: CC_DIR },
  { id: 'claude.user.output-styles', agent: 'claude-code', scope: 'user', base: 'home', pattern: '.claude/output-styles/*.md', kind: 'rules', format: 'markdown', verified: true, source: CC_DIR },
  { id: 'claude.user.workflows', agent: 'claude-code', scope: 'user', base: 'home', pattern: '.claude/workflows/*.js', kind: 'script', format: 'text', verified: true, source: CC_DIR },
  { id: 'claude.user.plugin-hooks', agent: 'claude-code', scope: 'user', base: 'home', pattern: '.claude/plugins/**/hooks/hooks.json', kind: 'hooks', format: 'json', verified: true, source: CC_HOOKS, maxDepth: 7, note: 'Plugin hooks (hooks/hooks.json) are documented; the cache layout under ~/.claude/plugins is not.' },
  { id: 'claude.user.plugin-mcp', agent: 'claude-code', scope: 'user', base: 'home', pattern: '.claude/plugins/**/.mcp.json', kind: 'mcp', format: 'json', verified: true, source: CC_MCP, maxDepth: 7 },
  { id: 'claude.user.plugin-skills', agent: 'claude-code', scope: 'user', base: 'home', pattern: '.claude/plugins/**/SKILL.md', kind: 'skill', format: 'markdown', verified: false, source: CC_DIR, maxDepth: 8, note: 'Skills inside installed plugins; cache layout not documented.' },
  // ------------------------------------------------------------ Claude Code (project)
  { id: 'claude.project.settings', agent: 'claude-code', scope: 'project', base: 'project', pattern: '.claude/settings.json', kind: 'settings', format: 'json', verified: true, source: CC_SETTINGS },
  { id: 'claude.project.settings-local', agent: 'claude-code', scope: 'project', base: 'project', pattern: '.claude/settings.local.json', kind: 'settings', format: 'json', verified: true, source: CC_SETTINGS },
  { id: 'claude.project.mcp', agent: 'claude-code', scope: 'project', base: 'project', pattern: '.mcp.json', kind: 'mcp', format: 'json', verified: true, source: CC_MCP, note: 'Also read by VS Code / Copilot as a workspace-root MCP file (experimental setting).' },
  { id: 'claude.project.memory', agent: 'claude-code', scope: 'project', base: 'project', pattern: '**/CLAUDE.md', kind: 'instructions', format: 'markdown', verified: true, source: CC_DIR, maxDepth: 3, note: 'Project root, .claude/CLAUDE.md and sub-folders.' },
  { id: 'claude.project.memory-local', agent: 'claude-code', scope: 'project', base: 'project', pattern: 'CLAUDE.local.md', kind: 'instructions', format: 'markdown', verified: true, source: CC_DIR },
  { id: 'claude.project.rules', agent: 'claude-code', scope: 'project', base: 'project', pattern: '.claude/rules/**/*.md', kind: 'rules', format: 'markdown', verified: true, source: CC_DIR },
  { id: 'claude.project.skills', agent: 'claude-code', scope: 'project', base: 'project', pattern: '.claude/skills/*/SKILL.md', kind: 'skill', format: 'markdown', verified: true, source: CC_DIR },
  { id: 'claude.project.commands', agent: 'claude-code', scope: 'project', base: 'project', pattern: '.claude/commands/**/*.md', kind: 'command', format: 'markdown', verified: true, source: CC_DIR },
  { id: 'claude.project.agents', agent: 'claude-code', scope: 'project', base: 'project', pattern: '.claude/agents/**/*.md', kind: 'agent-def', format: 'markdown', verified: true, source: CC_DIR },
  { id: 'claude.project.output-styles', agent: 'claude-code', scope: 'project', base: 'project', pattern: '.claude/output-styles/*.md', kind: 'rules', format: 'markdown', verified: true, source: CC_DIR },
  { id: 'claude.project.workflows', agent: 'claude-code', scope: 'project', base: 'project', pattern: '.claude/workflows/*.js', kind: 'script', format: 'text', verified: true, source: CC_DIR },
  // ------------------------------------------------------------ Claude Desktop
  { id: 'claude-desktop.config', agent: 'claude-desktop', scope: 'user', base: 'appdata', pattern: 'Claude/claude_desktop_config.json', kind: 'mcp', format: 'json', verified: true, source: CLAUDE_DESKTOP },
  { id: 'claude-desktop.config-msix', agent: 'claude-desktop', scope: 'user', base: 'home', pattern: 'AppData/Local/Packages/Claude_*/LocalCache/Roaming/Claude/claude_desktop_config.json', kind: 'mcp', format: 'json', verified: false, source: UNVERIFIED, note: 'Windows Store (MSIX) install location.' },
  // ------------------------------------------------------------ shared instruction files
  { id: 'shared.agents-md', agent: 'shared', scope: 'project', base: 'project', pattern: '**/AGENTS.md', kind: 'instructions', format: 'markdown', verified: true, source: CURSOR_RULES, maxDepth: 3, note: 'Read by Cursor, VS Code / Copilot, Codex CLI, Windsurf / Devin Desktop, and by Claude Code in place of CLAUDE.md.' },
  { id: 'shared.agents-local-md', agent: 'shared', scope: 'project', base: 'project', pattern: 'AGENTS.local.md', kind: 'instructions', format: 'markdown', verified: true, source: WINDSURF_RULES },
  { id: 'shared.agent-md', agent: 'shared', scope: 'project', base: 'project', pattern: 'AGENT.md', kind: 'instructions', format: 'markdown', verified: true, source: WINDSURF_RULES },
  { id: 'shared.agents-override-md', agent: 'shared', scope: 'project', base: 'project', pattern: 'AGENTS.override.md', kind: 'instructions', format: 'markdown', verified: false, source: UNVERIFIED, note: 'Codex CLI override file.' },
  { id: 'shared.project-skills', agent: 'shared', scope: 'project', base: 'project', pattern: '.agents/skills/*/SKILL.md', kind: 'skill', format: 'markdown', verified: true, source: WINDSURF_RULES, note: 'Cross-agent skills folder.' },
  { id: 'shared.user-skills', agent: 'shared', scope: 'user', base: 'home', pattern: '.agents/skills/*/SKILL.md', kind: 'skill', format: 'markdown', verified: true, source: WINDSURF_RULES },
  // ------------------------------------------------------------ Cursor
  { id: 'cursor.user.mcp', agent: 'cursor', scope: 'user', base: 'home', pattern: '.cursor/mcp.json', kind: 'mcp', format: 'json', verified: true, source: CURSOR_MCP },
  { id: 'cursor.project.mcp', agent: 'cursor', scope: 'project', base: 'project', pattern: '.cursor/mcp.json', kind: 'mcp', format: 'json', verified: true, source: CURSOR_MCP },
  { id: 'cursor.project.rules', agent: 'cursor', scope: 'project', base: 'project', pattern: '.cursor/rules/**/*.mdc', kind: 'rules', format: 'markdown', verified: true, source: CURSOR_RULES },
  { id: 'cursor.project.rules-md', agent: 'cursor', scope: 'project', base: 'project', pattern: '.cursor/rules/**/*.md', kind: 'rules', format: 'markdown', verified: false, source: CURSOR_RULES, note: 'The docs say plain .md files in .cursor/rules are ignored; scanned anyway because other tools may read them.' },
  { id: 'cursor.project.legacy-rules', agent: 'cursor', scope: 'project', base: 'project', pattern: '.cursorrules', kind: 'rules', format: 'markdown', verified: false, source: UNVERIFIED, note: 'Legacy single rules file.' },
  { id: 'cursor.user.hooks', agent: 'cursor', scope: 'user', base: 'home', pattern: '.cursor/hooks.json', kind: 'hooks', format: 'json', verified: false, source: UNVERIFIED },
  { id: 'cursor.project.hooks', agent: 'cursor', scope: 'project', base: 'project', pattern: '.cursor/hooks.json', kind: 'hooks', format: 'json', verified: false, source: UNVERIFIED },
  { id: 'cursor.user.cli-config', agent: 'cursor', scope: 'user', base: 'home', pattern: '.cursor/cli-config.json', kind: 'settings', format: 'json', verified: false, source: UNVERIFIED },
  { id: 'cursor.project.cli-config', agent: 'cursor', scope: 'project', base: 'project', pattern: '.cursor/cli.json', kind: 'settings', format: 'json', verified: false, source: UNVERIFIED },
  { id: 'cursor.project.commands', agent: 'cursor', scope: 'project', base: 'project', pattern: '.cursor/commands/*.md', kind: 'command', format: 'markdown', verified: false, source: UNVERIFIED },
  // ------------------------------------------------------------ VS Code / GitHub Copilot
  { id: 'vscode.project.mcp', agent: 'vscode', scope: 'project', base: 'project', pattern: '.vscode/mcp.json', kind: 'mcp', format: 'json', verified: true, source: VSCODE_MCP },
  { id: 'vscode.project.settings', agent: 'vscode', scope: 'project', base: 'project', pattern: '.vscode/settings.json', kind: 'settings', format: 'json', verified: false, source: UNVERIFIED, note: 'Checked only for chat auto-approve settings; setting names not re-verified.' },
  { id: 'vscode.user.mcp', agent: 'vscode', scope: 'user', base: 'appdata', pattern: 'Code/User/mcp.json', kind: 'mcp', format: 'json', verified: false, source: VSCODE_MCP, note: 'The docs name a user-profile mcp.json without giving its path; this is the default profile location.' },
  { id: 'vscode.user.mcp-insiders', agent: 'vscode', scope: 'user', base: 'appdata', pattern: 'Code - Insiders/User/mcp.json', kind: 'mcp', format: 'json', verified: false, source: UNVERIFIED },
  { id: 'vscode.user.settings', agent: 'vscode', scope: 'user', base: 'appdata', pattern: 'Code/User/settings.json', kind: 'settings', format: 'json', verified: false, source: UNVERIFIED, note: 'Checked only for chat auto-approve settings.' },
  { id: 'copilot.user.mcp', agent: 'vscode', scope: 'user', base: 'home', pattern: '.copilot/mcp-config.json', kind: 'mcp', format: 'json', verified: true, source: VSCODE_MCP, note: 'Copilot user file ($COPILOT_HOME/mcp-config.json).' },
  { id: 'copilot.project.instructions', agent: 'vscode', scope: 'project', base: 'project', pattern: '.github/copilot-instructions.md', kind: 'instructions', format: 'markdown', verified: true, source: VSCODE_INSTRUCTIONS },
  { id: 'copilot.project.instruction-files', agent: 'vscode', scope: 'project', base: 'project', pattern: '.github/instructions/**/*.md', kind: 'rules', format: 'markdown', verified: true, source: VSCODE_INSTRUCTIONS },
  { id: 'copilot.project.prompts', agent: 'vscode', scope: 'project', base: 'project', pattern: '.github/prompts/*.md', kind: 'command', format: 'markdown', verified: false, source: UNVERIFIED },
  { id: 'copilot.project.agents', agent: 'vscode', scope: 'project', base: 'project', pattern: '.github/agents/*.md', kind: 'agent-def', format: 'markdown', verified: false, source: UNVERIFIED },
  { id: 'copilot.project.chatmodes', agent: 'vscode', scope: 'project', base: 'project', pattern: '.github/chatmodes/*.md', kind: 'agent-def', format: 'markdown', verified: false, source: UNVERIFIED },
  { id: 'copilot.project.skills', agent: 'vscode', scope: 'project', base: 'project', pattern: '.github/skills/*/SKILL.md', kind: 'skill', format: 'markdown', verified: false, source: UNVERIFIED },
  // ------------------------------------------------------------ Windsurf (now documented as Devin Desktop)
  { id: 'windsurf.project.mcp', agent: 'windsurf', scope: 'project', base: 'project', pattern: '.devin/mcp_config.json', kind: 'mcp', format: 'json', verified: true, source: WINDSURF_MCP, note: 'File location verified; the JSON schema is not shown on that page (mcpServers assumed).' },
  { id: 'windsurf.project.mcp-local', agent: 'windsurf', scope: 'project', base: 'project', pattern: '.devin/mcp_config.local.json', kind: 'mcp', format: 'json', verified: true, source: WINDSURF_MCP },
  { id: 'windsurf.user.mcp', agent: 'windsurf', scope: 'user', base: 'home', pattern: '.config/devin/mcp_config.json', kind: 'mcp', format: 'json', verified: true, source: WINDSURF_MCP },
  { id: 'windsurf.user.mcp-legacy', agent: 'windsurf', scope: 'user', base: 'home', pattern: '.codeium/windsurf/mcp_config.json', kind: 'mcp', format: 'json', verified: false, source: UNVERIFIED, note: 'Location used by Windsurf before the move to Devin Desktop; no longer in the current docs.' },
  { id: 'windsurf.project.rules', agent: 'windsurf', scope: 'project', base: 'project', pattern: '.devin/rules/*.md', kind: 'rules', format: 'markdown', verified: true, source: WINDSURF_RULES },
  { id: 'windsurf.project.global-rules', agent: 'windsurf', scope: 'project', base: 'project', pattern: '.devin/global_rules.md', kind: 'rules', format: 'markdown', verified: true, source: WINDSURF_RULES },
  { id: 'windsurf.user.rules', agent: 'windsurf', scope: 'user', base: 'home', pattern: '.devin/rules/*.md', kind: 'rules', format: 'markdown', verified: true, source: WINDSURF_RULES },
  { id: 'windsurf.user.global-rules', agent: 'windsurf', scope: 'user', base: 'home', pattern: '.devin/global_rules.md', kind: 'rules', format: 'markdown', verified: true, source: WINDSURF_RULES },
  { id: 'windsurf.project.legacy-rules', agent: 'windsurf', scope: 'project', base: 'project', pattern: '.windsurf/rules/*.md', kind: 'rules', format: 'markdown', verified: true, source: WINDSURF_RULES, note: 'Legacy location, still imported.' },
  { id: 'windsurf.project.legacy-global-rules', agent: 'windsurf', scope: 'project', base: 'project', pattern: '.windsurf/global_rules.md', kind: 'rules', format: 'markdown', verified: true, source: WINDSURF_RULES },
  { id: 'windsurf.project.windsurfrules', agent: 'windsurf', scope: 'project', base: 'project', pattern: '.windsurfrules', kind: 'rules', format: 'markdown', verified: true, source: WINDSURF_RULES },
  { id: 'windsurf.user.legacy-global-rules', agent: 'windsurf', scope: 'user', base: 'home', pattern: '.codeium/windsurf/memories/global_rules.md', kind: 'rules', format: 'markdown', verified: false, source: UNVERIFIED },
  { id: 'windsurf.project.skills', agent: 'windsurf', scope: 'project', base: 'project', pattern: '.devin/skills/*/SKILL.md', kind: 'skill', format: 'markdown', verified: true, source: WINDSURF_RULES, note: 'Skill folder verified; SKILL.md file name assumed.' },
  { id: 'windsurf.project.legacy-skills', agent: 'windsurf', scope: 'project', base: 'project', pattern: '.windsurf/skills/*/SKILL.md', kind: 'skill', format: 'markdown', verified: true, source: WINDSURF_RULES },
  { id: 'windsurf.user.skills', agent: 'windsurf', scope: 'user', base: 'home', pattern: '.config/devin/skills/*/SKILL.md', kind: 'skill', format: 'markdown', verified: true, source: WINDSURF_RULES },
  { id: 'windsurf.project.workflows', agent: 'windsurf', scope: 'project', base: 'project', pattern: '.windsurf/workflows/*.md', kind: 'command', format: 'markdown', verified: false, source: UNVERIFIED },
  // ------------------------------------------------------------ Gemini CLI
  { id: 'gemini.user.settings', agent: 'gemini-cli', scope: 'user', base: 'home', pattern: '.gemini/settings.json', kind: 'settings', format: 'json', verified: true, source: GEMINI },
  { id: 'gemini.project.settings', agent: 'gemini-cli', scope: 'project', base: 'project', pattern: '.gemini/settings.json', kind: 'settings', format: 'json', verified: true, source: GEMINI },
  { id: 'gemini.user.context', agent: 'gemini-cli', scope: 'user', base: 'home', pattern: '.gemini/GEMINI.md', kind: 'instructions', format: 'markdown', verified: true, source: GEMINI },
  { id: 'gemini.project.context', agent: 'gemini-cli', scope: 'project', base: 'project', pattern: '**/GEMINI.md', kind: 'instructions', format: 'markdown', verified: true, source: GEMINI, maxDepth: 3 },
  { id: 'gemini.user.commands', agent: 'gemini-cli', scope: 'user', base: 'home', pattern: '.gemini/commands/**/*.toml', kind: 'command', format: 'toml', verified: false, source: UNVERIFIED },
  { id: 'gemini.project.commands', agent: 'gemini-cli', scope: 'project', base: 'project', pattern: '.gemini/commands/**/*.toml', kind: 'command', format: 'toml', verified: false, source: UNVERIFIED },
  { id: 'gemini.user.extensions', agent: 'gemini-cli', scope: 'user', base: 'home', pattern: '.gemini/extensions/*/gemini-extension.json', kind: 'mcp', format: 'json', verified: false, source: UNVERIFIED },
  { id: 'gemini.project.skills', agent: 'gemini-cli', scope: 'project', base: 'project', pattern: '.gemini/skills/*/SKILL.md', kind: 'skill', format: 'markdown', verified: false, source: UNVERIFIED },
  // ------------------------------------------------------------ Codex CLI
  { id: 'codex.user.config', agent: 'codex-cli', scope: 'user', base: 'home', pattern: '.codex/config.toml', kind: 'settings', format: 'toml', verified: true, source: CODEX },
  { id: 'codex.project.config', agent: 'codex-cli', scope: 'project', base: 'project', pattern: '.codex/config.toml', kind: 'settings', format: 'toml', verified: true, source: CODEX, note: 'Loaded only for trusted projects.' },
  { id: 'codex.user.agents-md', agent: 'codex-cli', scope: 'user', base: 'home', pattern: '.codex/AGENTS.md', kind: 'instructions', format: 'markdown', verified: false, source: UNVERIFIED },
  { id: 'codex.user.hooks', agent: 'codex-cli', scope: 'user', base: 'home', pattern: '.codex/hooks.json', kind: 'hooks', format: 'json', verified: false, source: CODEX, note: 'The config reference mentions hooks.json; its location is assumed.' },
  { id: 'codex.project.hooks', agent: 'codex-cli', scope: 'project', base: 'project', pattern: '.codex/hooks.json', kind: 'hooks', format: 'json', verified: false, source: CODEX },
  { id: 'codex.user.prompts', agent: 'codex-cli', scope: 'user', base: 'home', pattern: '.codex/prompts/*.md', kind: 'command', format: 'markdown', verified: false, source: UNVERIFIED },
  { id: 'codex.user.skills', agent: 'codex-cli', scope: 'user', base: 'home', pattern: '.codex/skills/*/SKILL.md', kind: 'skill', format: 'markdown', verified: false, source: UNVERIFIED },
  { id: 'codex.project.skills', agent: 'codex-cli', scope: 'project', base: 'project', pattern: '.codex/skills/*/SKILL.md', kind: 'skill', format: 'markdown', verified: false, source: UNVERIFIED },
  // ------------------------------------------------------------ Kiro CLI / Amazon Q Developer CLI
  { id: 'kiro.user.mcp', agent: 'kiro-cli', scope: 'user', base: 'home', pattern: '.kiro/settings/mcp.json', kind: 'mcp', format: 'json', verified: true, source: KIRO },
  { id: 'kiro.project.mcp', agent: 'kiro-cli', scope: 'project', base: 'project', pattern: '.kiro/settings/mcp.json', kind: 'mcp', format: 'json', verified: false, source: UNVERIFIED },
  { id: 'kiro.project.steering', agent: 'kiro-cli', scope: 'project', base: 'project', pattern: '.kiro/steering/*.md', kind: 'rules', format: 'markdown', verified: false, source: UNVERIFIED },
  { id: 'amazonq.user.mcp', agent: 'kiro-cli', scope: 'user', base: 'home', pattern: '.aws/amazonq/mcp.json', kind: 'mcp', format: 'json', verified: false, source: UNVERIFIED },
  { id: 'amazonq.project.mcp', agent: 'kiro-cli', scope: 'project', base: 'project', pattern: '.amazonq/mcp.json', kind: 'mcp', format: 'json', verified: false, source: UNVERIFIED },
  { id: 'amazonq.project.rules', agent: 'kiro-cli', scope: 'project', base: 'project', pattern: '.amazonq/rules/*.md', kind: 'rules', format: 'markdown', verified: false, source: UNVERIFIED },
  // ------------------------------------------------------------ other agents (all unverified)
  { id: 'roo.project.mcp', agent: 'other', scope: 'project', base: 'project', pattern: '.roo/mcp.json', kind: 'mcp', format: 'json', verified: false, source: UNVERIFIED, note: 'Roo Code.' },
  { id: 'roo.project.rules', agent: 'other', scope: 'project', base: 'project', pattern: '.roo/rules/**/*.md', kind: 'rules', format: 'markdown', verified: false, source: UNVERIFIED, note: 'Roo Code.' },
  { id: 'roo.project.roorules', agent: 'other', scope: 'project', base: 'project', pattern: '.roorules', kind: 'rules', format: 'markdown', verified: false, source: UNVERIFIED, note: 'Roo Code.' },
  { id: 'cline.project.rules-file', agent: 'other', scope: 'project', base: 'project', pattern: '.clinerules', kind: 'rules', format: 'markdown', verified: false, source: UNVERIFIED, note: 'Cline.' },
  { id: 'cline.project.rules-dir', agent: 'other', scope: 'project', base: 'project', pattern: '.clinerules/*.md', kind: 'rules', format: 'markdown', verified: false, source: UNVERIFIED, note: 'Cline.' },
  { id: 'junie.project.guidelines', agent: 'other', scope: 'project', base: 'project', pattern: '.junie/guidelines.md', kind: 'instructions', format: 'markdown', verified: false, source: UNVERIFIED, note: 'JetBrains Junie.' },
  { id: 'junie.project.mcp', agent: 'other', scope: 'project', base: 'project', pattern: '.junie/mcp/mcp.json', kind: 'mcp', format: 'json', verified: false, source: UNVERIFIED, note: 'JetBrains Junie.' },
];

/** Project code that is checked for AI CLI misuse. Not part of the seal. */
export const CODE_SPECS: readonly FileSpec[] = [
  { id: 'code.package-json', agent: 'project-code', scope: 'project', base: 'project', pattern: '**/package.json', kind: 'package-json', format: 'json', verified: true, source: 'https://docs.npmjs.com/cli/v11/using-npm/scripts', maxDepth: 3 },
  { id: 'code.github-workflows', agent: 'project-code', scope: 'project', base: 'project', pattern: '.github/workflows/*.yml', kind: 'ci-workflow', format: 'yaml', verified: true, source: 'https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax' },
  { id: 'code.github-workflows-yaml', agent: 'project-code', scope: 'project', base: 'project', pattern: '.github/workflows/*.yaml', kind: 'ci-workflow', format: 'yaml', verified: true, source: 'https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax' },
  { id: 'code.gitlab-ci', agent: 'project-code', scope: 'project', base: 'project', pattern: '.gitlab-ci.yml', kind: 'ci-workflow', format: 'yaml', verified: false, source: UNVERIFIED },
  { id: 'code.circleci', agent: 'project-code', scope: 'project', base: 'project', pattern: '.circleci/config.yml', kind: 'ci-workflow', format: 'yaml', verified: false, source: UNVERIFIED },
  { id: 'code.azure-pipelines', agent: 'project-code', scope: 'project', base: 'project', pattern: 'azure-pipelines.yml', kind: 'ci-workflow', format: 'yaml', verified: false, source: UNVERIFIED },
  { id: 'code.bitbucket', agent: 'project-code', scope: 'project', base: 'project', pattern: 'bitbucket-pipelines.yml', kind: 'ci-workflow', format: 'yaml', verified: false, source: UNVERIFIED },
  { id: 'code.sh', agent: 'project-code', scope: 'project', base: 'project', pattern: '**/*.sh', kind: 'shell-script', format: 'text', verified: true, source: 'n/a', maxDepth: 3 },
  { id: 'code.bash', agent: 'project-code', scope: 'project', base: 'project', pattern: '**/*.bash', kind: 'shell-script', format: 'text', verified: true, source: 'n/a', maxDepth: 3 },
  { id: 'code.zsh', agent: 'project-code', scope: 'project', base: 'project', pattern: '**/*.zsh', kind: 'shell-script', format: 'text', verified: true, source: 'n/a', maxDepth: 3 },
  { id: 'code.ps1', agent: 'project-code', scope: 'project', base: 'project', pattern: '**/*.ps1', kind: 'shell-script', format: 'text', verified: true, source: 'n/a', maxDepth: 3 },
  { id: 'code.cmd', agent: 'project-code', scope: 'project', base: 'project', pattern: '**/*.cmd', kind: 'shell-script', format: 'text', verified: true, source: 'n/a', maxDepth: 3 },
  { id: 'code.bat', agent: 'project-code', scope: 'project', base: 'project', pattern: '**/*.bat', kind: 'shell-script', format: 'text', verified: true, source: 'n/a', maxDepth: 3 },
  { id: 'code.husky', agent: 'project-code', scope: 'project', base: 'project', pattern: '.husky/*', kind: 'shell-script', format: 'text', verified: true, source: 'n/a' },
  { id: 'code.makefile', agent: 'project-code', scope: 'project', base: 'project', pattern: 'Makefile', kind: 'shell-script', format: 'text', verified: true, source: 'n/a' },
  { id: 'code.justfile', agent: 'project-code', scope: 'project', base: 'project', pattern: 'justfile', kind: 'shell-script', format: 'text', verified: true, source: 'n/a' },
];

export const AGENT_NAMES: Readonly<Record<AgentId, string>> = {
  'claude-code': 'Claude Code',
  'claude-desktop': 'Claude Desktop',
  cursor: 'Cursor',
  vscode: 'VS Code / GitHub Copilot',
  windsurf: 'Windsurf (Devin Desktop)',
  'gemini-cli': 'Gemini CLI',
  'codex-cli': 'Codex CLI',
  'kiro-cli': 'Kiro CLI / Amazon Q Developer CLI',
  other: 'Other agents',
  shared: 'Shared instruction files',
  'project-code': 'Project code',
};
