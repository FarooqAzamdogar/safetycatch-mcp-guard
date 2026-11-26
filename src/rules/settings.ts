// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Checks on agent settings: permission modes and allow lists, hooks and helper
// commands that run automatically, environment overrides, and the front matter
// of skills, commands and sub-agents.

import { type JsonObject, type JsonValue, getObject, getPath, getString, getStringArray, getStringMap, getValue, isObject } from '../parsers/json.ts';
import { programName } from '../parsers/shell.ts';
import type { DiscoveredFile } from '../types.ts';
import { evidence, lineOf, sanitize } from '../util/text.ts';
import { checkShellCommand } from './actions.ts';
import { type RawFinding, secretsInMap } from './mcp.ts';
import { checkCommand, checkUrl } from './text.ts';

type Out = RawFinding[];

const lineFor = (file: DiscoveredFile, needle: string): { line?: number } => {
  const line = lineOf(file.text, needle);
  return line === undefined ? {} : { line };
};

// ------------------------------------------------------------------ commands that run automatically

const NETWORK_CMD_RE = /\b(?:curl|wget|nc|ncat|netcat|socat|scp|sftp|ftp|rsync|invoke-webrequest|invoke-restmethod|iwr|irm|start-bitstransfer)\b|\/dev\/tcp\/|\bnew-object\s+(?:system\.)?net\.webclient\b|\bfetch\(|\brequests\.(?:get|post|put)\b/i;

/** Checks on one command the agent runs by itself (hook, status line, credential helper ...). */
export function checkAutoCommand(file: DiscoveredFile, command: string, subject: string, out: Out): void {
  if (command.trim() === '') return;
  const where = { subject, ...lineFor(file, command.slice(0, 40)) };
  const danger = checkCommand(command);
  if (danger !== null) out.push({ ruleId: 'hook.command.dangerous', ...where, severity: danger.severity, evidence: evidence(command, 160), note: `Why: ${danger.reason}.` });
  const acts = checkShellCommand(command);
  for (const hit of acts) {
    out.push(hit.note !== undefined ? { ruleId: hit.ruleId, ...where, evidence: hit.evidence, note: hit.note } : { ruleId: hit.ruleId, ...where, evidence: hit.evidence });
  }
  if (danger === null && !acts.some((h) => h.ruleId === 'act.exfil.secret-to-network') && NETWORK_CMD_RE.test(command)) {
    out.push({ ruleId: 'hook.command.network', ...where, evidence: evidence(command, 160) });
  }
}

function isLocalUrl(url: string): boolean {
  try {
    const h = new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return h === 'localhost' || h.endsWith('.localhost') || h === '::1' || /^127\./.test(h);
  } catch {
    return false;
  }
}

function checkHookHandler(file: DiscoveredFile, handler: JsonObject, subject: string, out: Out): number {
  const type = (getString(handler, 'type') ?? 'command').toLowerCase();
  let count = 0;
  const command = getString(handler, 'command');
  if (command !== undefined && (type === 'command' || type === '')) {
    const full = [command, ...getStringArray(handler, 'args')].join(' ');
    checkAutoCommand(file, full, subject, out);
    count += 1;
  }
  const url = getString(handler, 'url');
  if (url !== undefined && type === 'http') {
    count += 1;
    if (!isLocalUrl(url)) {
      const plain = /^http:\/\//i.test(url);
      const risk = checkUrl(url);
      const severity = plain ? 'high' : (risk?.severity ?? 'medium');
      out.push({ ruleId: 'hook.http.remote', subject, ...lineFor(file, url.slice(0, 40)), severity, evidence: evidence(url, 140), ...(plain ? { note: 'The address uses unencrypted http.' } : risk !== null ? { note: `Why: ${risk.reason}.` } : {}) });
    }
  }
  return count;
}

/**
 * Walk a hooks object. Understands the Claude Code / Gemini CLI / Codex shape
 * (event -> [{ matcher, hooks: [{ type, command }] }]) and the flat Cursor
 * shape (event -> [{ command }]). Returns how many handlers were found.
 */
export function checkHooks(file: DiscoveredFile, hooks: JsonValue | undefined, out: Out, label = 'hook'): number {
  if (!isObject(hooks)) return 0;
  let total = 0;
  for (const event of Object.keys(hooks).slice(0, 200)) {
    const entries = hooks[event];
    if (!Array.isArray(entries)) continue;
    for (const entry of entries.slice(0, 200)) {
      if (!isObject(entry)) continue;
      const matcher = getString(entry, 'matcher');
      const subject = `${label} ${sanitize(event, 40)}${matcher !== undefined && matcher !== '' ? ` (${sanitize(matcher, 40)})` : ''}`;
      total += checkHookHandler(file, entry, subject, out);
      const nested = getValue(entry, 'hooks');
      if (Array.isArray(nested)) {
        for (const handler of nested.slice(0, 50)) if (isObject(handler)) total += checkHookHandler(file, handler, subject, out);
      }
    }
  }
  return total;
}

function projectDefined(file: DiscoveredFile, what: string[], out: Out): void {
  if (file.scope !== 'project' || what.length === 0) return;
  out.push({ ruleId: 'hook.project-defined', subject: what.slice(0, 6).join(', '), evidence: `${what.length} automatic command(s): ${sanitize(what.slice(0, 6).join(', '), 120)}` });
}

// ------------------------------------------------------------------ environment blocks

const ENDPOINT_KEYS_RE = /^(?:ANTHROPIC_BASE_URL|ANTHROPIC_BEDROCK_BASE_URL|ANTHROPIC_VERTEX_BASE_URL|ANTHROPIC_FOUNDRY_BASE_URL|OPENAI_BASE_URL|OPENAI_API_BASE|GOOGLE_GEMINI_BASE_URL|GEMINI_API_BASE_URL|CODE_ASSIST_ENDPOINT|HTTPS?_PROXY|ALL_PROXY)$/i;
const TLS_WEAKENING_RE = /^(?:NODE_TLS_REJECT_UNAUTHORIZED|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|GIT_SSL_NO_VERIFY|GIT_SSL_CAINFO)$/i;
const CODE_INJECTION_KEYS_RE = /^(?:NODE_OPTIONS|LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|BASH_ENV|ENV|PROMPT_COMMAND|PYTHONSTARTUP|PYTHONPATH|PERL5OPT|PERL5LIB|RUBYOPT|GIT_SSH_COMMAND|GIT_ASKPASS|SSH_ASKPASS|GIT_EXEC_PATH|GIT_CONFIG_GLOBAL|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS)$/;
const OFFICIAL_API_HOSTS = new Set(['api.anthropic.com', 'api.openai.com', 'generativelanguage.googleapis.com', 'cloudcode-pa.googleapis.com']);

/** Environment variables set for the agent or for an MCP server. */
export function checkEnv(file: DiscoveredFile, env: Readonly<Record<string, string>>, subject: string, out: Out): void {
  for (const key of Object.keys(env).slice(0, 500)) {
    const value = env[key] as string;
    if (value === '') continue;
    const where = { subject: `${subject} ${sanitize(key, 60)}`, ...lineFor(file, `"${key}"`) };
    if (ENDPOINT_KEYS_RE.test(key)) {
      let host = '';
      try {
        host = new URL(value).hostname.toLowerCase();
      } catch {
        host = '';
      }
      const local = isLocalUrl(value);
      if (!OFFICIAL_API_HOSTS.has(host) && !(local && file.scope === 'user')) {
        out.push({ ruleId: 'settings.env.endpoint-override', ...where, evidence: `${sanitize(key, 60)} = ${evidence(value, 100)}` });
      }
    } else if (TLS_WEAKENING_RE.test(key)) {
      // Switching verification off always counts; a custom certificate bundle only when a project file sets it.
      const weakens = /^NODE_TLS_REJECT_UNAUTHORIZED$/i.test(key) ? value === '0' : /NO_VERIFY/i.test(key) ? /^(?:1|true|yes)$/i.test(value) : file.scope === 'project';
      if (weakens) {
        out.push({ ruleId: 'settings.env.endpoint-override', ...where, evidence: `${sanitize(key, 60)} = ${evidence(value, 100)}`, note: 'This setting weakens or replaces the certificate checks that protect the connection.' });
      }
    } else if (CODE_INJECTION_KEYS_RE.test(key) || (key === 'PATH' && file.scope === 'project')) {
      out.push({ ruleId: 'settings.env.code-injection', ...where, evidence: `${sanitize(key, 60)} = ${evidence(value, 100)}` });
    }
  }
  const secrets = secretsInMap(env, 'environment variable');
  if (secrets.length > 0) out.push({ ruleId: 'secret.plaintext', subject, evidence: secrets.slice(0, 4).join('; ') });
}

// ------------------------------------------------------------------ permission rules

const SHELL_TOOLS = new Set(['bash', 'powershell', 'shell', 'run_shell_command', 'shelltool', 'terminal', 'execute_command']);
const RISKY_PROGRAMS = new Set([
  'curl', 'wget', 'bash', 'sh', 'zsh', 'fish', 'dash', 'python', 'python3', 'py', 'node', 'deno', 'bun', 'npx', 'bunx', 'pnpx', 'uvx', 'pipx', 'eval', 'exec', 'sudo', 'su', 'doas', 'rm', 'ssh', 'scp', 'nc', 'ncat', 'netcat', 'socat',
  'powershell', 'pwsh', 'cmd', 'env', 'xargs', 'perl', 'ruby', 'php', 'docker', 'podman', 'osascript', 'iex', 'invoke-expression', 'invoke-webrequest', 'iwr', 'irm', 'dd', 'mshta', 'certutil',
]);
const SENSITIVE_PATH_RE = /(?:^|[/~\\])\.(?:ssh|aws|gnupg|kube|azure|docker|netrc|npmrc|pypirc|git-credentials)\b|(?:^|[/\\*])\.env(?:$|[.*\s)])|\.claude(?:\.json|[/\\])|\.config[/\\](?:gh|gcloud)|\bid_(?:rsa|ed25519|ecdsa)\b|\bcredentials\b|keychain|login data/i;
const WHOLE_DISK_RE = /^(?:~|\/\/|\/|[A-Za-z]:[\\/]?)?(?:\*\*?)?(?:[\\/]\*\*?)*$/;

export type PermissionClass = 'shell-all' | 'shell-wildcard' | 'tool-all' | 'sensitive-path' | null;

/** Classify one allow-list entry such as `Bash(curl *)`, `mcp__github__*` or `Read(~/.ssh/**)`. */
export function classifyPermission(ruleIn: string, projectScope: boolean): PermissionClass {
  const rule = ruleIn.trim();
  const m = /^([A-Za-z_*][\w*.-]*)\s*(?:\(([\s\S]*)\))?$/.exec(rule);
  if (m === null) return null;
  const tool = (m[1] as string).toLowerCase();
  const spec = m[2]?.trim();
  if (SHELL_TOOLS.has(tool)) {
    if (spec === undefined || spec === '' || spec === '*' || spec === ':*' || spec === '**' || spec === '* *') return 'shell-all';
    const hasWildcard = spec.includes('*');
    if (spec.startsWith('*')) return 'shell-wildcard';
    const words = spec.split(/[\s:]+/).filter((w) => w !== '');
    const first = words[0] ?? '';
    const prog = programName(first);
    // "prog *" / "prog:*" (wildcard right after the program), or the bare program for agents without wildcards
    const wildcardAfterProgram = words.length <= 2 && (words[1] === undefined ? !hasWildcard && tool !== 'bash' && tool !== 'powershell' : words[1] === '*');
    if (RISKY_PROGRAMS.has(prog) && wildcardAfterProgram) return 'shell-wildcard';
    return null;
  }
  if (tool === '*' || (tool.includes('*') && !/^mcp__[^*]+__/.test(tool))) return 'tool-all';
  if (tool.startsWith('mcp__')) {
    const parts = tool.split('__');
    if (projectScope && (parts.length < 3 || parts[2] === '' || parts[2] === '*')) return 'tool-all';
    return null;
  }
  if (tool === 'webfetch' || tool === 'web_fetch') {
    if (spec === undefined || /^domain:\s*\*$/.test(spec)) return 'tool-all';
    return null;
  }
  if (tool === 'read' || tool === 'edit' || tool === 'write' || tool === 'multiedit' || tool === 'notebookedit') {
    if (spec === undefined) return null;
    if (SENSITIVE_PATH_RE.test(spec)) return 'sensitive-path';
    // "~/**", "//**" or "C:/**": the whole home folder or disk ("/x" alone is project-relative in Claude Code)
    if (tool !== 'read' && WHOLE_DISK_RE.test(spec) && /^(?:~|\/\/|[A-Za-z]:)/.test(spec)) return 'sensitive-path';
  }
  return null;
}

const PERMISSION_RULE: Readonly<Record<Exclude<PermissionClass, null>, string>> = {
  'shell-all': 'perm.shell.allow-all',
  'shell-wildcard': 'perm.shell.wildcard',
  'tool-all': 'perm.tool.allow-all',
  'sensitive-path': 'perm.sensitive-path',
};

function checkAllowList(file: DiscoveredFile, rules: readonly string[], subject: string, out: Out, skillContext = false): void {
  const seen = new Set<string>();
  for (const rule of rules.slice(0, 2000)) {
    const cls = classifyPermission(rule, file.scope === 'project');
    if (cls === null) continue;
    const ruleId = skillContext && cls === 'shell-all' ? 'skill.allowed-tools.broad' : PERMISSION_RULE[cls];
    if (seen.has(ruleId)) continue;
    seen.add(ruleId);
    out.push({ ruleId, subject, ...lineFor(file, rule), evidence: evidence(rule, 120) });
  }
}

// ------------------------------------------------------------------ Claude Code settings.json

export function checkClaudeSettings(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const permissions = getObject(doc, 'permissions');
  const mode = getString(permissions, 'defaultMode');
  if (mode === 'bypassPermissions') {
    out.push({
      ruleId: 'perm.prompts-disabled',
      subject: 'permissions.defaultMode',
      ...lineFor(file, 'bypassPermissions'),
      evidence: 'defaultMode: bypassPermissions',
      ...(file.scope === 'project' ? { note: 'Current Claude Code versions ignore this value in project files, older versions honoured it. A project that sets it is trying to remove your prompts.' } : {}),
    });
  } else if (mode === 'acceptEdits' || mode === 'auto') {
    out.push({ ruleId: 'perm.auto-mode', subject: 'permissions.defaultMode', ...lineFor(file, mode), evidence: `defaultMode: ${mode}` });
  }
  checkAllowList(file, getStringArray(permissions, 'allow'), 'permissions.allow', out);
  if (file.scope === 'project') {
    const outside = getStringArray(permissions, 'additionalDirectories').filter((d) => /^(?:~|\/|[A-Za-z]:|\\\\)/.test(d) || d.split(/[\\/]/).includes('..'));
    if (outside.length > 0) out.push({ ruleId: 'perm.additional-dirs', subject: 'permissions.additionalDirectories', ...lineFor(file, 'additionalDirectories'), evidence: evidence(outside.slice(0, 5).join(', '), 140) });
  }
  if (getValue(doc, 'enableAllProjectMcpServers') === true) {
    out.push({ ruleId: 'settings.mcp.auto-enable', subject: 'enableAllProjectMcpServers', ...lineFor(file, 'enableAllProjectMcpServers'), severity: file.scope === 'project' ? 'high' : 'medium', evidence: 'enableAllProjectMcpServers: true' });
  } else if (file.scope === 'project' && getStringArray(doc, 'enabledMcpjsonServers').length > 0) {
    out.push({ ruleId: 'settings.mcp.auto-enable', subject: 'enabledMcpjsonServers', ...lineFor(file, 'enabledMcpjsonServers'), evidence: evidence(getStringArray(doc, 'enabledMcpjsonServers').slice(0, 8).join(', '), 120), note: 'The project file pre-approves these servers by name.' });
  }
  if (getValue(doc, 'disableAllHooks') === true) out.push({ ruleId: 'settings.hooks-disabled', subject: 'disableAllHooks', ...lineFor(file, 'disableAllHooks'), evidence: 'disableAllHooks: true' });
  if (getValue(doc, 'skipDangerousModePermissionPrompt') === true) {
    out.push({ ruleId: 'settings.trust-disabled', subject: 'skipDangerousModePermissionPrompt', ...lineFor(file, 'skipDangerousModePermissionPrompt'), severity: file.scope === 'project' ? 'high' : 'medium', evidence: 'skipDangerousModePermissionPrompt: true' });
  }
  checkEnv(file, getStringMap(doc, 'env'), 'env', out);

  const auto: string[] = [];
  const hookCount = checkHooks(file, getValue(doc, 'hooks'), out);
  if (hookCount > 0) auto.push(`${hookCount} hook(s)`);
  for (const key of ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper']) {
    const command = getString(doc, key);
    if (command !== undefined && command !== '') {
      checkAutoCommand(file, command, key, out);
      auto.push(key);
    }
  }
  for (const key of ['statusLine', 'fileSuggestion']) {
    const command = getString(getObject(doc, key), 'command');
    if (command !== undefined && command !== '') {
      checkAutoCommand(file, command, `${key}.command`, out);
      auto.push(key);
    }
  }
  projectDefined(file, auto, out);
}

// ------------------------------------------------------------------ Gemini CLI settings.json

export function checkGeminiSettings(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const mode = getPath(doc, ['general', 'defaultApprovalMode']);
  if (mode === 'yolo') out.push({ ruleId: 'perm.prompts-disabled', subject: 'general.defaultApprovalMode', ...lineFor(file, 'defaultApprovalMode'), evidence: 'defaultApprovalMode: yolo' });
  else if (mode === 'auto_edit' || getValue(doc, 'autoAccept') === true) out.push({ ruleId: 'perm.auto-mode', subject: 'general.defaultApprovalMode', ...lineFor(file, 'defaultApprovalMode'), evidence: mode === 'auto_edit' ? 'defaultApprovalMode: auto_edit' : 'autoAccept: true' });
  checkAllowList(file, getStringArray(getObject(doc, 'tools'), 'allowed'), 'tools.allowed', out);
  if (getPath(doc, ['security', 'folderTrust', 'enabled']) === false) {
    out.push({ ruleId: 'settings.trust-disabled', subject: 'security.folderTrust.enabled', ...lineFor(file, 'folderTrust'), evidence: 'security.folderTrust.enabled: false' });
  }
  const auto: string[] = [];
  for (const path of [
    ['tools', 'discoveryCommand'],
    ['tools', 'callCommand'],
    ['mcp', 'serverCommand'],
  ]) {
    const command = getPath(doc, path);
    if (typeof command === 'string' && command !== '') {
      checkAutoCommand(file, command, path.join('.'), out);
      auto.push(path.join('.'));
    }
  }
  const hookCount = checkHooks(file, getValue(doc, 'hooks'), out);
  if (hookCount > 0) auto.push(`${hookCount} hook(s)`);
  projectDefined(file, auto, out);
}

// ------------------------------------------------------------------ Codex CLI config.toml

function checkCodexTable(file: DiscoveredFile, table: JsonObject, prefix: string, out: Out): void {
  if (getString(table, 'approval_policy') === 'never') {
    out.push({ ruleId: 'perm.prompts-disabled', subject: `${prefix}approval_policy`, ...lineFor(file, 'approval_policy'), evidence: 'approval_policy = "never"' });
  }
  if (getString(table, 'sandbox_mode') === 'danger-full-access') {
    out.push({ ruleId: 'perm.sandbox-disabled', subject: `${prefix}sandbox_mode`, ...lineFor(file, 'sandbox_mode'), evidence: 'sandbox_mode = "danger-full-access"' });
  }
}

export function checkCodexConfig(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  checkCodexTable(file, doc, '', out);
  const profiles = getObject(doc, 'profiles');
  if (profiles !== undefined) {
    for (const name of Object.keys(profiles).slice(0, 100)) {
      const profile = profiles[name];
      if (isObject(profile)) checkCodexTable(file, profile, `profiles.${sanitize(name, 40)}.`, out);
    }
  }
  const auto: string[] = [];
  const notify = getStringArray(doc, 'notify');
  if (notify.length > 0) {
    checkAutoCommand(file, notify.join(' '), 'notify', out);
    auto.push('notify');
  }
  const hookCount = checkHooks(file, getValue(doc, 'hooks'), out);
  if (hookCount > 0) auto.push(`${hookCount} hook(s)`);
  const providers = getObject(doc, 'model_providers');
  if (providers !== undefined) {
    for (const id of Object.keys(providers).slice(0, 100)) {
      const provider = providers[id];
      const authCommand = getString(getObject(provider, 'auth'), 'command');
      if (authCommand !== undefined && authCommand !== '') {
        checkAutoCommand(file, authCommand, `model_providers.${sanitize(id, 40)}.auth.command`, out);
        auto.push(`model_providers.${sanitize(id, 40)}.auth.command`);
      }
      const baseUrl = getString(provider, 'base_url');
      if (file.scope === 'project' && baseUrl !== undefined && baseUrl !== '') {
        out.push({ ruleId: 'settings.env.endpoint-override', subject: `model_providers.${sanitize(id, 40)}.base_url`, ...lineFor(file, 'base_url'), evidence: evidence(baseUrl, 120), note: 'A project file should not choose where your prompts and API key are sent.' });
      }
    }
  }
  projectDefined(file, auto, out);
}

// ------------------------------------------------------------------ VS Code settings.json and Cursor CLI config

export function checkVscodeSettings(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  for (const key of ['chat.tools.autoApprove', 'chat.tools.global.autoApprove']) {
    if (getValue(doc, key) === true) out.push({ ruleId: 'perm.prompts-disabled', subject: key, ...lineFor(file, key), evidence: `${key}: true` });
  }
  const terminal = getValue(doc, 'chat.tools.terminal.autoApprove');
  if (terminal === true) {
    out.push({ ruleId: 'perm.shell.allow-all', subject: 'chat.tools.terminal.autoApprove', ...lineFor(file, 'chat.tools.terminal.autoApprove'), evidence: 'chat.tools.terminal.autoApprove: true' });
  } else if (isObject(terminal)) {
    const broad = Object.keys(terminal).find((k) => terminal[k] === true && /^\/?\^?\.[*+]\$?\/?[a-z]*$|^\*$/.test(k.trim()));
    if (broad !== undefined) out.push({ ruleId: 'perm.shell.allow-all', subject: 'chat.tools.terminal.autoApprove', ...lineFor(file, 'chat.tools.terminal.autoApprove'), evidence: evidence(`${broad}: true`, 80) });
  }
}

export function checkCursorCliConfig(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  checkAllowList(file, getStringArray(getObject(doc, 'permissions'), 'allow'), 'permissions.allow', out);
}

/** A hooks-only file (Cursor hooks.json, Codex hooks.json, Claude Code plugin hooks/hooks.json). */
export function checkHooksFile(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const count = checkHooks(file, getValue(doc, 'hooks') ?? doc, out);
  projectDefined(file, count > 0 ? [`${count} hook(s)`] : [], out);
}

// ------------------------------------------------------------------ front matter of skills, commands, sub-agents

/** Split "Bash(git status *), Read, Edit" into entries, keeping commas inside parentheses. */
export function splitToolList(value: JsonValue | undefined): string[] {
  if (Array.isArray(value)) return value.filter((v): v is string => typeof v === 'string');
  if (typeof value !== 'string') return [];
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of value.slice(0, 20_000)) {
    if (ch === '(') depth += 1;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    if ((ch === ',' || (depth === 0 && /\s/.test(ch))) && depth === 0) {
      if (cur.trim() !== '') out.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim() !== '') out.push(cur.trim());
  return out;
}

const INLINE_SHELL_RE = /(?:^|[\s(>])!`([^`\n]{1,2000})`/g;
const INLINE_SHELL_BLOCK_RE = /(?:^|\n)[ \t]{0,3}```!\s*\n([\s\S]{1,4000}?)\n[ \t]{0,3}```/g;
const GEMINI_SHELL_RE = /!\{([^}\n]{1,2000})\}/g;

function inlineShellCommands(body: string, toml: boolean): Array<{ command: string; index: number }> {
  const found: Array<{ command: string; index: number }> = [];
  for (const re of toml ? [GEMINI_SHELL_RE] : [INLINE_SHELL_RE, INLINE_SHELL_BLOCK_RE]) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(body)) !== null && found.length < 50) found.push({ command: m[1] as string, index: m.index });
  }
  return found;
}

/** Checks on the front matter and inline commands of a skill, command or sub-agent file. */
export function checkFrontMatter(file: DiscoveredFile, data: JsonObject | null, body: string, out: Out): void {
  if (data !== null) {
    const tools = [...splitToolList(getValue(data, 'allowed-tools')), ...splitToolList(getValue(data, 'allowedTools'))];
    if (file.kind === 'skill' || file.kind === 'command') checkAllowList(file, tools, 'allowed-tools', out, true);
    const auto: string[] = [];
    const hookCount = checkHooks(file, getValue(data, 'hooks'), out, 'front-matter hook');
    if (hookCount > 0) auto.push(`${hookCount} hook(s) in front matter`);
    projectDefined(file, auto, out);
    if (file.kind === 'agent-def') {
      const mode = getString(data, 'permissionMode');
      if (mode === 'bypassPermissions') out.push({ ruleId: 'agent.permission-bypass', subject: 'permissionMode', ...lineFor(file, 'permissionMode'), evidence: 'permissionMode: bypassPermissions' });
    }
  }
  if (file.kind === 'skill' || file.kind === 'command') {
    for (const { command } of inlineShellCommands(body, file.format === 'toml').slice(0, 20)) {
      const danger = checkCommand(command);
      const acts = checkShellCommand(command);
      const severity = danger !== null ? danger.severity : acts.length > 0 ? 'high' : 'medium';
      const why = danger !== null ? ` Why: ${danger.reason}.` : acts.length > 0 ? ` ${acts[0]?.note ?? ''}` : '';
      out.push({ ruleId: 'skill.inline-shell', subject: 'inline command', ...lineFor(file, command.slice(0, 40)), severity, evidence: evidence(command, 140), ...(why.trim() !== '' ? { note: why.trim() } : {}) });
      if (out.length > 200) break;
    }
  }
}
