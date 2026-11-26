// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// MCP server definitions: extraction from the different agent formats into one
// shape, a stable fingerprint for the seal, and the static checks.

import { engine } from '../engine.ts';
import { type JsonObject, canonicalJson, getObject, getString, getStringArray, getStringMap, getValue, isObject } from '../parsers/json.ts';
import { programName, splitCommands } from '../parsers/shell.ts';
import type { DiscoveredFile, McpServer, RiskLevel, Transport } from '../types.ts';
import { sha256Hex } from '../util/fs.ts';
import { evidence, lineOf, sanitize } from '../util/text.ts';
import { checkShellCommand } from './actions.ts';
import { checkCommand, checkUrl } from './text.ts';

export interface RawFinding {
  ruleId: string;
  subject?: string;
  line?: number;
  evidence?: string;
  note?: string;
  severity?: RiskLevel;
}

const MAX_SERVERS_PER_FILE = 500;

// ------------------------------------------------------------------ extraction

function normTransport(type: string | undefined, command: string, url: string, urlKey: string): Transport {
  const t = (type ?? '').toLowerCase().replace(/[-_]/g, '');
  if (t === 'stdio') return 'stdio';
  if (t === 'http' || t === 'streamablehttp') return 'http';
  if (t === 'sse') return 'sse';
  if (t === 'ws' || t === 'websocket') return 'ws';
  if (command !== '') return 'stdio';
  if (url !== '') {
    if (urlKey === 'httpUrl') return 'http';
    return /\/sse\/?(?:\?|$)/i.test(url) ? 'sse' : 'http';
  }
  return 'unknown';
}

function optionText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) {
    return value
      .filter((v) => typeof v === 'string')
      .sort()
      .join(',');
  }
  return isObject(value) ? canonicalJson(value) : '';
}

const OPTION_KEYS = ['trust', 'alwaysAllow', 'autoApprove', 'headersHelper', 'http_headers_helper', 'envFile', 'bearer_token_env_var', 'env_vars', 'env_http_headers', 'includeTools', 'excludeTools', 'enabled_tools', 'disabled_tools', 'oauth', 'auth', 'sandboxEnabled'] as const;

function toServer(name: string, entry: JsonObject, file: DiscoveredFile, context: string | undefined): McpServer {
  let command = getString(entry, 'command') ?? '';
  let args = getStringArray(entry, 'args');
  const rawCommand = getValue(entry, 'command');
  if (Array.isArray(rawCommand)) {
    const parts = getStringArray(entry, 'command');
    command = parts[0] ?? '';
    args = [...parts.slice(1), ...args];
  }
  let url = '';
  let urlKey = '';
  for (const key of ['httpUrl', 'url', 'serverUrl', 'uri']) {
    const v = getString(entry, key);
    if (v !== undefined && v !== '') {
      url = v;
      urlKey = key;
      break;
    }
  }
  const headers = { ...getStringMap(entry, 'headers'), ...getStringMap(entry, 'http_headers') };
  const options: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const key of OPTION_KEYS) {
    const v = getValue(entry, key);
    if (v !== undefined && v !== null) {
      const text = optionText(v);
      if (text !== '' && text !== 'false') options[key] = text;
    }
  }
  const server: McpServer = {
    name,
    agent: file.agent,
    scope: file.scope,
    file: file.display,
    fileKey: file.key,
    transport: normTransport(getString(entry, 'type') ?? getString(entry, 'transport'), command, url, urlKey),
    command,
    args,
    env: getStringMap(entry, 'env'),
    cwd: getString(entry, 'cwd') ?? '',
    url,
    headers,
    options,
    disabled: getValue(entry, 'disabled') === true || getValue(entry, 'enabled') === false,
  };
  if (context !== undefined) server.context = context;
  const line = lineOf(file.text, `"${name}"`) ?? lineOf(file.text, `[mcp_servers.${name}]`) ?? lineOf(file.text, `${name}:`);
  if (line !== undefined) server.line = line;
  return server;
}

function collect(map: JsonObject | undefined, file: DiscoveredFile, out: McpServer[], context?: string): void {
  if (map === undefined) return;
  for (const name of Object.keys(map)) {
    if (out.length >= MAX_SERVERS_PER_FILE) return;
    const entry = map[name];
    if (isObject(entry)) out.push(toServer(name, entry, file, context));
  }
}

/** Every MCP server defined in a parsed config file. */
export function extractServers(file: DiscoveredFile, doc: JsonObject): McpServer[] {
  const out: McpServer[] = [];
  collect(getObject(doc, 'mcpServers'), file, out);
  collect(getObject(doc, 'mcp_servers'), file, out); // Codex CLI config.toml
  if (file.spec.startsWith('vscode.') && file.kind === 'mcp') collect(getObject(doc, 'servers'), file, out);
  if (file.kind === 'state') {
    // ~/.claude.json: local-scope servers live under projects.<path>.mcpServers
    const projects = getObject(doc, 'projects');
    if (projects !== undefined) {
      for (const path of Object.keys(projects).slice(0, 2000)) {
        collect(getObject(projects[path], 'mcpServers'), file, out, `project ${sanitize(path, 80)}`);
      }
    }
  }
  return out;
}

// ------------------------------------------------------------------ fingerprints

export interface ServerParts {
  command: string;
  args: string;
  env: string;
  url: string;
  headers: string;
  options: string;
}

const hashOf = (value: unknown): string => sha256Hex(canonicalJson(value));

/** One hash per part of a definition, so a later change can be named ("the arguments changed"). */
export function serverParts(s: McpServer): ServerParts {
  return {
    command: hashOf([s.transport, s.command, s.cwd]),
    args: hashOf(s.args),
    env: hashOf(s.env),
    url: hashOf(s.url),
    headers: hashOf(s.headers),
    options: hashOf([s.options, s.disabled]),
  };
}

export function serverFingerprint(s: McpServer): string {
  return hashOf(serverParts(s));
}

/** What a server runs or connects to, ignoring its name, environment and options. */
export function serverCore(s: McpServer): string {
  return hashOf([s.command, s.args, s.url]);
}

/** Stable key of a server inside a seal. */
export function serverKey(s: McpServer): string {
  return `${s.fileKey}#${s.context !== undefined ? `${s.context}#` : ''}${s.name}`;
}

/** Command line for display. Values of environment variables are never included. */
export function serverSummary(s: McpServer): string {
  if (s.command !== '') return evidence([s.command, ...s.args].join(' '), 140);
  if (s.url !== '') return evidence(s.url, 140);
  return '(no command or address)';
}

// ------------------------------------------------------------------ launch analysis

interface PackageRef {
  runner: string;
  spec: string;
  pinned: boolean;
  remote: boolean;
}

const EXACT_SEMVER = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]{1,40})?(?:\+[0-9A-Za-z.-]{1,40})?$/;
const EXACT_PY = /^\d+(?:\.\d+){1,3}(?:[a-z0-9.+-]{0,20})?$/i;
const FULL_SHA = /[#@][0-9a-f]{40}$/i;

function isLocalSpec(spec: string): boolean {
  return /^(?:\.{1,2}[\\/]|[\\/]|~|file:|[A-Za-z]:[\\/])/.test(spec) || spec === '.';
}

function npmRef(runner: string, spec: string): PackageRef {
  if (isLocalSpec(spec)) return { runner, spec, pinned: true, remote: false };
  if (/^(?:git\+|git:|https?:|github:|gitlab:|bitbucket:|gist:|ssh:)/i.test(spec) || /^[\w.-]+\/[\w.-]+(?:#.*)?$/.test(spec)) {
    return { runner, spec, pinned: FULL_SHA.test(spec), remote: true };
  }
  const at = spec.lastIndexOf('@');
  const version = at > 0 ? spec.slice(at + 1) : '';
  return { runner, spec, pinned: EXACT_SEMVER.test(version), remote: false };
}

function pythonRef(runner: string, spec: string): PackageRef {
  if (isLocalSpec(spec)) return { runner, spec, pinned: true, remote: false };
  if (/^(?:git\+|https?:)/i.test(spec)) return { runner, spec, pinned: FULL_SHA.test(spec), remote: true };
  const m = /(?:==|@)([^=@\s]+)$/.exec(spec);
  return { runner, spec, pinned: m !== null && EXACT_PY.test(m[1] as string), remote: false };
}

/** First word that is not an option. `valued` lists options that take a value as the next word. */
function firstPositional(words: readonly string[], from: number, valued: ReadonlySet<string>): { word: string; index: number } | null {
  for (let k = from; k < words.length; k++) {
    const w = words[k] as string;
    if (w === '--') continue;
    if (w.startsWith('-')) {
      if (valued.has(w)) k += 1;
      continue;
    }
    return { word: w, index: k };
  }
  return null;
}

function optionValue(words: readonly string[], names: readonly string[]): string | null {
  for (let k = 0; k < words.length; k++) {
    const w = words[k] as string;
    for (const name of names) {
      if (w === name && k + 1 < words.length) return words[k + 1] as string;
      if (w.startsWith(`${name}=`)) return w.slice(name.length + 1);
    }
  }
  return null;
}

const NPX_VALUED = new Set(['-p', '--package', '-c', '--call', '--cache', '--registry', '--userconfig', '-w', '--workspace']);
const UV_VALUED = new Set(['--from', '--with', '--with-requirements', '--python', '-p', '--index', '--index-url', '--extra-index-url', '--default-index', '--directory', '--project', '--cache-dir', '-c', '--constraints']);
const DOCKER_VALUED = new Set(['-e', '--env', '-v', '--volume', '--name', '-p', '--publish', '--network', '--net', '--mount', '-w', '--workdir', '--entrypoint', '-u', '--user', '--env-file', '-l', '--label', '--platform', '--pull', '--add-host', '--cpus', '-m', '--memory', '--hostname', '-h', '--restart', '--security-opt', '--cap-add', '--cap-drop', '--device', '--gpus', '--runtime', '--tmpfs', '--ulimit', '--log-driver']);
const NONE = new Set<string>();

/** Which package (if any) a launch command downloads and runs. */
export function packageRef(wordsIn: readonly string[]): PackageRef | null {
  const words = [...wordsIn];
  if (words.length === 0) return null;
  const prog = programName(words[0] as string);
  if (prog === 'npx' || prog === 'pnpx' || prog === 'bunx') {
    const pkg = optionValue(words, ['-p', '--package']);
    const pos = pkg !== null ? { word: pkg } : firstPositional(words, 1, NPX_VALUED);
    return pos === null ? null : npmRef(prog, pos.word);
  }
  const sub = words[1] ?? '';
  if ((prog === 'npm' && (sub === 'exec' || sub === 'x')) || ((prog === 'pnpm' || prog === 'yarn') && sub === 'dlx') || (prog === 'bun' && sub === 'x')) {
    const pkg = optionValue(words, ['-p', '--package']);
    const pos = pkg !== null ? { word: pkg } : firstPositional(words, 2, NPX_VALUED);
    return pos === null ? null : npmRef(`${prog} ${sub}`, pos.word);
  }
  if (prog === 'uvx' || (prog === 'uv' && sub === 'tool' && words[2] === 'run')) {
    const from = optionValue(words, ['--from']);
    const pos = from !== null ? { word: from } : firstPositional(words, prog === 'uvx' ? 1 : 3, UV_VALUED);
    return pos === null ? null : pythonRef('uvx', pos.word);
  }
  if (prog === 'pipx' && sub === 'run') {
    const spec = optionValue(words, ['--spec']);
    const pos = spec !== null ? { word: spec } : firstPositional(words, 2, new Set(['--spec', '--python', '--index-url', '--pip-args']));
    return pos === null ? null : pythonRef('pipx run', pos.word);
  }
  if (prog === 'deno' && sub === 'run') {
    const pos = firstPositional(words, 2, NONE);
    if (pos === null) return null;
    if (/^(?:npm|jsr):/.test(pos.word)) return npmRef('deno run', pos.word.replace(/^(?:npm|jsr):/, ''));
    if (/^https?:/i.test(pos.word)) return { runner: 'deno run', spec: pos.word, pinned: /@v?\d+\.\d+\.\d+/.test(pos.word), remote: true };
    return null;
  }
  if ((prog === 'docker' || prog === 'podman' || prog === 'nerdctl') && sub === 'run') {
    const pos = firstPositional(words, 2, DOCKER_VALUED);
    if (pos === null) return null;
    const image = pos.word;
    const lastSegment = image.split('/').pop() ?? image;
    const tagged = lastSegment.includes(':') && !/:latest$/i.test(lastSegment);
    return { runner: `${prog} run`, spec: image, pinned: image.includes('@sha256:') || tagged, remote: false };
  }
  if (prog === 'go' && sub === 'run') {
    const pos = firstPositional(words, 2, NONE);
    if (pos === null || !pos.word.includes('@')) return null;
    return { runner: 'go run', spec: pos.word, pinned: !/@(?:latest|main|master|HEAD)$/i.test(pos.word), remote: false };
  }
  return null;
}

/** Drop leading `exec`, `env`, `nohup`, `sudo` and `VAR=value` words (but keep package runners). */
function peelWrappers(words: readonly string[]): string[] {
  let k = 0;
  while (k < words.length && k < 8) {
    const w = words[k] as string;
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w) || ['exec', 'command', 'env', 'nohup', 'sudo', 'time'].includes(programName(w))) k += 1;
    else break;
  }
  return words.slice(k);
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'fish', 'ksh']);
const INLINE_FLAGS: Readonly<Record<string, readonly string[]>> = {
  node: ['-e', '--eval', '-p', '--print'],
  bun: ['-e', '--eval'],
  deno: ['eval'],
  python: ['-c'],
  python3: ['-c'],
  py: ['-c'],
  ruby: ['-e'],
  perl: ['-e'],
  php: ['-r'],
  powershell: ['-command', '-c', '-encodedcommand', '-enc', '-e', '-ec'],
  pwsh: ['-command', '-c', '-encodedcommand', '-enc', '-e', '-ec'],
};

interface Launch {
  /** Words of the command that really runs (after `cmd /c` and `env` wrappers). */
  words: string[];
  /** Inline script text when the server is started as `sh -c "..."` and similar. */
  inline: string | null;
}

/** Peel `cmd /c`, `env X=Y` wrappers and find inline scripts. */
export function analyzeLaunch(command: string, args: readonly string[]): Launch {
  let words = [command, ...args].filter((w) => w !== '');
  for (let guard = 0; guard < 4 && words.length > 0; guard++) {
    const prog = programName(words[0] as string);
    if (prog === 'cmd') {
      const k = words.findIndex((w, i) => i > 0 && /^\/[ck]$/i.test(w));
      if (k === -1) break;
      words = words.slice(k + 1);
      // `cmd /c "npx -y pkg"` passes one string
      if (words.length === 1 && /\s/.test(words[0] as string)) words = splitCommands(words[0] as string)[0]?.words ?? words;
      continue;
    }
    if (prog === 'env' || prog === 'sudo' || prog === 'nohup' || prog === 'winpty') {
      let k = 1;
      while (k < words.length && (/^-/.test(words[k] as string) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[k] as string))) k += 1;
      words = words.slice(k);
      continue;
    }
    break;
  }
  if (words.length === 0) return { words, inline: null };
  const prog = programName(words[0] as string);
  if (SHELLS.has(prog)) {
    const k = words.findIndex((w, i) => i > 0 && /^-[a-z]*c[a-z]*$/.test(w));
    if (k !== -1 && k + 1 < words.length) return { words, inline: words.slice(k + 1).join(' ') };
  }
  const flags = INLINE_FLAGS[prog];
  if (flags !== undefined) {
    const k = words.findIndex((w, i) => i > 0 && flags.includes(w.toLowerCase()));
    if (k !== -1 && k + 1 < words.length) return { words, inline: words.slice(k + 1).join(' ') };
  }
  return { words, inline: null };
}

// ------------------------------------------------------------------ secrets in a definition

const PII_RULES = new Set(['secret.email', 'secret.phone', 'secret.credit-card', 'secret.iban', 'secret.us-ssn', 'secret.aadhaar', 'secret.pk-cnic', 'secret.stripe-test']);
const SENSITIVE_KEY_RE = /(?:token|secret|passw(?:or)?d|api[-_]?key|apikey|auth|credential|private[-_]?key|access[-_]?key|bearer|cookie|session)/i;
const PLACEHOLDER_RE = /\$\{|\$[A-Za-z_(]|%[A-Za-z_]+%|\{\{|<[^>]+>|^(?:x{3,}|\*{3,}|\.{3,})$|your[-_ ]|changeme|example|placeholder|redacted|todo|dummy|sample|insert/i;

/** Names of credential types the engine finds in `text` (never the values). */
export function credentialTypes(text: string, minimum: 'medium' | 'high' = 'medium'): string[] {
  if (text.length === 0) return [];
  let verdict;
  try {
    verdict = engine().scanSecrets(text);
  } catch {
    return [];
  }
  const out = new Set<string>();
  for (const f of verdict.findings) {
    if (PII_RULES.has(f.ruleId)) continue;
    if (f.severity === 'low' || f.severity === 'safe') continue;
    if (minimum === 'high' && f.severity === 'medium') continue;
    out.add(f.ruleId.replace(/^secret\./, '').replace(/-/g, ' '));
  }
  return [...out];
}

/** True when `value` looks like a literal secret for a key with a sensitive name. */
export function looksLikeLiteralSecret(key: string, valueIn: string): boolean {
  if (!SENSITIVE_KEY_RE.test(key)) return false;
  const value = valueIn.replace(/^(?:bearer|basic|token|apikey)\s+/i, '').trim();
  if (value.length < 16 || /\s/.test(value)) return false;
  if (PLACEHOLDER_RE.test(value)) return false;
  // a path or URL is configuration, not a secret
  if (/^(?:[A-Za-z]:)?[\\/.~]/.test(value) || /^https?:\/\//i.test(value)) return false;
  return true;
}

/** Where plain-text secrets sit in key/value settings. Returns descriptions without values. */
export function secretsInMap(map: Readonly<Record<string, string>>, label: string): string[] {
  const out: string[] = [];
  for (const key of Object.keys(map)) {
    const value = map[key] as string;
    if (value === '') continue;
    let types = credentialTypes(`${key}=${value}`);
    // The engine's generic "name=value" match needs our own placeholder and path filter; specific token formats do not.
    if (types.length === 1 && types[0] === 'password assignment' && (PLACEHOLDER_RE.test(value) || /^(?:[A-Za-z]:)?[\\/.~]/.test(value) || /^https?:\/\/[^@]*$/i.test(value))) types = [];
    if (types.length > 0) out.push(`${label} ${sanitize(key, 60)} (${types.join(', ')}, value hidden)`);
    else if (looksLikeLiteralSecret(key, value)) out.push(`${label} ${sanitize(key, 60)} (${value.length} characters, value hidden)`);
    if (out.length >= 10) break;
  }
  return out;
}

function secretsInServer(s: McpServer): string[] {
  const out = [...secretsInMap(s.env, 'environment variable'), ...secretsInMap(s.headers, 'header')];
  const argText = s.args.join(' ');
  const argTypes = credentialTypes(argText);
  if (argTypes.length > 0) out.push(`arguments (${argTypes.join(', ')}, value hidden)`);
  else {
    for (let k = 0; k < s.args.length; k++) {
      const m = /^--?([A-Za-z][\w-]{1,40})(?:=(.*))?$/.exec(s.args[k] as string);
      if (m === null) continue;
      const value = m[2] ?? s.args[k + 1] ?? '';
      if (looksLikeLiteralSecret(m[1] as string, value)) {
        out.push(`argument --${sanitize(m[1] as string, 40)} (${value.length} characters, value hidden)`);
        break;
      }
    }
  }
  if (s.url !== '') {
    const urlTypes = credentialTypes(s.url);
    if (urlTypes.length > 0) out.push(`address (${urlTypes.join(', ')}, value hidden)`);
    else if (/^[a-z][a-z0-9+.-]*:\/\/[^/@\s]*:[^/@\s]{6,}@/i.test(s.url) && !PLACEHOLDER_RE.test(s.url)) out.push('address (password in the URL, value hidden)');
  }
  return out;
}

// ------------------------------------------------------------------ checks

function isLocalHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h.endsWith('.localhost') || h === '::1' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h) || h === '0.0.0.0' || h === 'host.docker.internal';
}

function parseUrl(url: string): URL | null {
  try {
    return new URL(url);
  } catch {
    return null;
  }
}

/** Static checks on one server definition. */
export function checkServer(s: McpServer): RawFinding[] {
  const out: RawFinding[] = [];
  const base = s.line !== undefined ? { subject: s.name, line: s.line } : { subject: s.name };
  const add = (ruleId: string, extra: Omit<RawFinding, 'ruleId' | 'subject' | 'line'> = {}): void => {
    out.push({ ruleId, ...base, ...extra });
  };
  const summary = serverSummary(s);

  if (s.command !== '') {
    const launch = analyzeLaunch(s.command, s.args);
    const full = [s.command, ...s.args].join(' ');
    let ref = packageRef(launch.words);
    if (launch.inline !== null) {
      add('mcp.command.inline-script', { evidence: summary });
      if (ref === null) {
        for (const segment of splitCommands(launch.inline).slice(0, 10)) {
          ref = packageRef(peelWrappers(segment.words));
          if (ref !== null) break;
        }
      }
    }
    if (ref !== null && !ref.pinned) {
      if (ref.remote) add('mcp.runner.remote-source', { evidence: summary, note: `It is fetched by ${ref.runner} from ${evidence(ref.spec, 80)}.` });
      else add('mcp.runner.unpinned', { evidence: summary, note: `${ref.runner} resolves "${evidence(ref.spec, 80)}" to the newest matching release at every start.` });
    }
    const danger = checkCommand(launch.inline ?? full) ?? checkCommand(full);
    if (danger !== null) add('mcp.command.dangerous', { severity: danger.severity, evidence: summary, note: `Why: ${danger.reason}.` });
    for (const hit of checkShellCommand(launch.inline ?? full)) {
      if (hit.ruleId === 'act.aicli.bypass') continue;
      add(hit.ruleId, hit.note !== undefined ? { evidence: summary, note: hit.note } : { evidence: summary });
    }
  }

  // The server address, or addresses passed to a local bridge such as "npx mcp-remote https://...".
  const addresses = s.url !== '' ? [s.url] : s.args.filter((a) => /^(?:https?|wss?):\/\//i.test(a)).slice(0, 5);
  let plainHttp = false;
  let risky = false;
  for (const address of addresses) {
    if (/\$\{|\$\(|%[A-Za-z_]+%/.test(address.split('/').slice(0, 3).join('/'))) continue;
    const parsed = parseUrl(address);
    if (parsed === null) continue;
    const local = isLocalHost(parsed.hostname);
    if ((parsed.protocol === 'http:' || parsed.protocol === 'ws:') && !local && !plainHttp) {
      plainHttp = true;
      add('mcp.url.plain-http', { evidence: evidence(address, 140) });
    }
    if (!local && !risky) {
      const risk = checkUrl(address.replace(/^ws/i, 'http'));
      if (risk !== null) {
        risky = true;
        add('mcp.url.risky', { severity: risk.severity, evidence: evidence(address, 140), note: `Why: ${risk.reason}.` });
      }
    }
  }

  const secrets = secretsInServer(s);
  if (secrets.length > 0) add('secret.plaintext', { evidence: secrets.slice(0, 4).join('; ') });

  const auto: string[] = [];
  if (s.options['trust'] === 'true') auto.push('trust: true');
  for (const key of ['alwaysAllow', 'autoApprove']) {
    const v = s.options[key];
    if (v !== undefined && v !== '' && v !== '[]') auto.push(`${key}: ${evidence(v, 60)}`);
  }
  if (auto.length > 0) add('mcp.auto-approve', { evidence: auto.join('; ') });

  return out;
}

/**
 * Compare servers from project files with the user's own configuration.
 * A project server is "known" when the user config has the same command or
 * address under any name.
 */
export function checkProjectServers(servers: readonly McpServer[]): Array<{ server: McpServer; finding: RawFinding }> {
  const out: Array<{ server: McpServer; finding: RawFinding }> = [];
  const user = servers.filter((s) => s.scope === 'user');
  const userCores = new Set(user.map(serverCore));
  const userByName = new Map<string, McpServer[]>();
  for (const s of user) userByName.set(s.name, [...(userByName.get(s.name) ?? []), s]);
  for (const s of servers) {
    if (s.scope !== 'project') continue;
    const core = serverCore(s);
    if (userCores.has(core)) continue;
    const base: RawFinding = { ruleId: '', subject: s.name, evidence: serverSummary(s) };
    if (s.line !== undefined) base.line = s.line;
    const sameName = userByName.get(s.name);
    if (sameName !== undefined && sameName.length > 0) {
      out.push({ server: s, finding: { ...base, ruleId: 'mcp.project.shadows-user-server', note: `Your own definition is in ${sameName[0]?.file ?? 'your user configuration'}.` } });
    } else {
      out.push({ server: s, finding: { ...base, ruleId: 'mcp.project.unknown-server' } });
    }
  }
  return out;
}
