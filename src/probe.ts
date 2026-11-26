// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Opt-in MCP probe (`--probe`): START a configured stdio MCP server, ask for
// its tool list, and stop it. This EXECUTES the configured command, which is
// why it only happens when the user asks for it and confirms.
//
// The probe never sends `tools/call` (or any other request that makes a
// server act): only `server/discover`, `initialize` + `notifications/initialized`
// and `tools/list`.
//
// Protocol: MCP revision 2026-07-28 removed the initialize handshake; every
// request carries its protocol version in `_meta`, and `server/discover` is
// the recommended stdio probe to tell a modern server from a legacy one
// (https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio).
// We follow that rule: discover first, then fall back to the legacy handshake
// on any error that is not a recognised modern error, or on silence.

import { type ChildProcess, spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { delimiter, extname, isAbsolute, join } from 'node:path';
import { type JsonObject, type JsonValue, canonicalJson, getObject, getString, getValue, isObject, parseJsonc } from './parsers/json.ts';
import { PRODUCT_NAME, VERSION } from './product.ts';
import { getRule } from './rules/catalog.ts';
import { serverKey } from './rules/mcp.ts';
import { scanText } from './rules/text.ts';
import type { AgentFinding, McpServer, ProbeRecord, ToolRecord } from './types.ts';
import { sha256Hex } from './util/fs.ts';
import { evidence, sanitize } from './util/text.ts';

export const MODERN_VERSION = '2026-07-28';
export const LEGACY_VERSION = '2025-11-25';
const META_VERSION = 'io.modelcontextprotocol/protocolVersion';
const META_CLIENT_INFO = 'io.modelcontextprotocol/clientInfo';
const META_CLIENT_CAPS = 'io.modelcontextprotocol/clientCapabilities';
const UNSUPPORTED_VERSION_CODE = -32022;

const MAX_OUTPUT_BYTES = 8 * 1024 * 1024;
const MAX_TOOLS = 1000;
const MAX_PAGES = 50;

export interface ProbedTool {
  name: string;
  description: string;
}

export interface ProbeResult {
  record: ProbeRecord;
  tools: ProbedTool[];
  /** Server instructions text (may be empty). */
  instructions: string;
}

export interface ProbeOptions {
  /** Total time limit per server in milliseconds (default 10000). */
  timeoutMs?: number;
  /** Folder to start the server in when the definition has no cwd. */
  cwd?: string;
  env?: Readonly<Record<string, string | undefined>>;
}

/** Expand ${VAR}, ${VAR:-default} and ${env:VAR} the way agents do before starting a server. */
export function expandVars(value: string, env: Readonly<Record<string, string | undefined>>): string {
  return value.replace(/\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}/g, (whole, name: string, fallback: string | undefined) => {
    const v = env[name];
    if (v !== undefined) return v;
    return fallback !== undefined ? fallback : whole;
  });
}

/** Windows: a command that is not an .exe or .com must be started through cmd.exe. */
function windowsNeedsShell(command: string, env: Readonly<Record<string, string | undefined>>): boolean {
  const ext = extname(command).toLowerCase();
  if (ext === '.exe' || ext === '.com') return false;
  if (ext === '.cmd' || ext === '.bat') return true;
  if (isAbsolute(command) || /[\\/]/.test(command)) return !(existsSync(`${command}.exe`) || existsSync(`${command}.com`));
  for (const dir of (env['PATH'] ?? env['Path'] ?? '').split(delimiter)) {
    if (dir === '') continue;
    if (existsSync(join(dir, `${command}.exe`)) || existsSync(join(dir, `${command}.com`))) return false;
  }
  return true;
}

/** Quote one argument for cmd.exe (same scheme as the cross-spawn package). */
function cmdQuote(arg: string): string {
  let a = arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\*)$/, '$1$1');
  a = `"${a}"`;
  return a.replace(/[()%!^"<>&|;, ]/g, '^$&');
}

function startServer(server: McpServer, options: ProbeOptions): ChildProcess {
  const baseEnv = options.env ?? process.env;
  const env: Record<string, string> = {};
  for (const k of Object.keys(baseEnv)) {
    const v = baseEnv[k];
    if (v !== undefined) env[k] = v;
  }
  for (const k of Object.keys(server.env)) env[k] = expandVars(server.env[k] as string, baseEnv);
  const command = expandVars(server.command, baseEnv);
  const args = server.args.map((a) => expandVars(a, baseEnv));
  const cwd = server.cwd !== '' ? expandVars(server.cwd, baseEnv) : options.cwd;
  const common = { env, stdio: ['pipe', 'pipe', 'pipe'] as ['pipe', 'pipe', 'pipe'], windowsHide: true, ...(cwd !== undefined ? { cwd } : {}) };
  if (process.platform === 'win32' && windowsNeedsShell(command, env)) {
    const line = [command.replace(/[()%!^"<>&|;, ]/g, '^$&'), ...args.map(cmdQuote)].join(' ');
    return spawn(env['ComSpec'] ?? 'cmd.exe', ['/d', '/s', '/c', `"${line}"`], { ...common, windowsVerbatimArguments: true });
  }
  return spawn(command, args, common);
}

interface RpcReply {
  result?: JsonObject;
  error?: { code: number; message: string; data?: JsonValue };
}

class TimeoutError extends Error {}

/** Minimal newline-delimited JSON-RPC client over a child process. */
class StdioClient {
  private readonly child: ChildProcess;
  private buffer = '';
  private received = 0;
  private nextId = 1;
  private readonly waiting = new Map<number, (reply: RpcReply | Error) => void>();
  private closed: Error | null = null;

  constructor(child: ChildProcess) {
    this.child = child;
    child.stdout?.setEncoding('utf8');
    child.stdout?.on('data', (chunk: string) => this.onData(chunk));
    child.stderr?.on('data', () => undefined); // drained and ignored: stderr is free-form logging
    child.stdin?.on('error', () => undefined);
    child.on('error', (err) => this.fail(new Error(`could not start: ${sanitize(err.message, 100)}`)));
    child.on('exit', (code) => this.fail(new Error(`server exited${code === null ? '' : ` with code ${code}`} before answering`)));
  }

  private fail(err: Error): void {
    if (this.closed !== null) return;
    this.closed = err;
    for (const resolve of this.waiting.values()) resolve(err);
    this.waiting.clear();
  }

  private onData(chunk: string): void {
    this.received += chunk.length;
    if (this.received > MAX_OUTPUT_BYTES) {
      this.fail(new Error('server sent too much data'));
      this.stop();
      return;
    }
    this.buffer += chunk;
    for (;;) {
      const nl = this.buffer.indexOf('\n');
      if (nl === -1) break;
      const line = this.buffer.slice(0, nl).trim();
      this.buffer = this.buffer.slice(nl + 1);
      if (line !== '') this.onLine(line);
    }
  }

  private onLine(line: string): void {
    let msg: JsonValue;
    try {
      msg = parseJsonc(line, { maxDepth: 64, maxNodes: 200_000 });
    } catch {
      return; // not a JSON-RPC message (some servers print logs to stdout): ignore
    }
    if (!isObject(msg)) return;
    const id = getValue(msg, 'id');
    const method = getString(msg, 'method');
    if (method !== undefined) {
      // A request from the server (legacy servers may send ping or roots/list). We offer no client features.
      if (id !== undefined && id !== null) {
        const reply = method === 'ping' ? { jsonrpc: '2.0', id, result: {} } : { jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found' } };
        this.write(reply);
      }
      return;
    }
    if (typeof id !== 'number') return;
    const resolve = this.waiting.get(id);
    if (resolve === undefined) return;
    this.waiting.delete(id);
    const error = getObject(msg, 'error');
    if (error !== undefined) {
      const code = getValue(error, 'code');
      const data = getValue(error, 'data');
      resolve({ error: { code: typeof code === 'number' ? code : 0, message: getString(error, 'message') ?? '', ...(data !== undefined ? { data } : {}) } });
      return;
    }
    const result = getObject(msg, 'result');
    resolve(result !== undefined ? { result } : { error: { code: 0, message: 'reply without a result' } });
  }

  private write(message: unknown): void {
    try {
      this.child.stdin?.write(`${JSON.stringify(message)}\n`);
    } catch {
      /* the process is gone; the exit handler reports it */
    }
  }

  notify(method: string, params?: unknown): void {
    this.write(params === undefined ? { jsonrpc: '2.0', method } : { jsonrpc: '2.0', method, params });
  }

  request(method: string, params: unknown, timeoutMs: number): Promise<RpcReply> {
    if (this.closed !== null) return Promise.reject(this.closed);
    const id = this.nextId++;
    return new Promise<RpcReply>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiting.delete(id);
        reject(new TimeoutError(`no answer to ${method} within ${Math.round(timeoutMs / 100) / 10}s`));
      }, timeoutMs);
      this.waiting.set(id, (reply) => {
        clearTimeout(timer);
        if (reply instanceof Error) reject(reply);
        else resolve(reply);
      });
      this.write({ jsonrpc: '2.0', id, method, params });
    });
  }

  /** Shut down as the specification asks: close stdin, give the server a moment, then terminate it. */
  stop(): void {
    try {
      this.child.stdin?.end();
    } catch {
      /* ignore */
    }
    const child = this.child;
    const timer = setTimeout(() => {
      try {
        if (child.exitCode === null) child.kill();
      } catch {
        /* ignore */
      }
    }, 500);
    timer.unref();
    child.once('exit', () => clearTimeout(timer));
  }
}

function clientMeta(version: string): JsonObject {
  return { [META_VERSION]: version, [META_CLIENT_INFO]: { name: PRODUCT_NAME, version: VERSION }, [META_CLIENT_CAPS]: {} } as unknown as JsonObject;
}

function pickModernVersion(versions: JsonValue | undefined): string | null {
  if (!Array.isArray(versions)) return null;
  const list = versions.filter((v): v is string => typeof v === 'string');
  if (list.includes(MODERN_VERSION)) return MODERN_VERSION;
  // any other revision that uses per-request metadata (date-named, sorted lexically)
  const modern = list.filter((v) => /^\d{4}-\d{2}-\d{2}$/.test(v) && v >= MODERN_VERSION).sort();
  return modern[0] ?? null;
}

async function listTools(client: StdioClient, meta: JsonObject | null, timeoutMs: number, deadline: number): Promise<{ tools: ProbedTool[]; records: Record<string, ToolRecord> }> {
  const tools: ProbedTool[] = [];
  const records: Record<string, ToolRecord> = Object.create(null) as Record<string, ToolRecord>;
  let cursor: string | undefined;
  for (let page = 0; page < MAX_PAGES; page++) {
    const params: Record<string, unknown> = {};
    if (cursor !== undefined) params['cursor'] = cursor;
    if (meta !== null) params['_meta'] = meta;
    const reply = await client.request('tools/list', params, Math.max(200, Math.min(timeoutMs, deadline - Date.now())));
    if (reply.error !== undefined) throw new Error(`tools/list failed: ${sanitize(reply.error.message, 100)} (code ${reply.error.code})`);
    const list = getValue(reply.result, 'tools');
    if (!Array.isArray(list)) throw new Error('tools/list reply has no tool list');
    for (const item of list) {
      if (tools.length >= MAX_TOOLS) break;
      const name = getString(item, 'name');
      if (name === undefined || name === '') continue;
      const description = getString(item, 'description') ?? '';
      const title = getString(item, 'title') ?? '';
      const schema = getValue(item, 'inputSchema');
      // The title is shown to people and models as well, so a changed title counts as a changed description.
      records[name] = { description: sha256Hex(canonicalJson([title, description])), schema: sha256Hex(canonicalJson(schema ?? null)) };
      // Parameter descriptions inside the schema are model-visible text too.
      const schemaText = collectDescriptions(schema, []).join('\n');
      tools.push({ name, description: [title, description, schemaText].filter((s) => s !== '').join('\n') });
    }
    const next = getString(reply.result, 'nextCursor');
    if (next === undefined || next === '' || tools.length >= MAX_TOOLS) break;
    cursor = next;
  }
  return { tools, records };
}

function collectDescriptions(value: JsonValue | undefined, out: string[], depth = 0): string[] {
  if (depth > 12 || out.length > 200 || value === undefined) return out;
  if (Array.isArray(value)) {
    for (const item of value) collectDescriptions(item, out, depth + 1);
  } else if (isObject(value)) {
    for (const key of Object.keys(value)) {
      const v = value[key];
      if ((key === 'description' || key === 'title') && typeof v === 'string') out.push(v);
      else collectDescriptions(v as JsonValue, out, depth + 1);
    }
  }
  return out;
}

/** Start one stdio server, list its tools, stop it. Never throws. */
export async function probeServer(server: McpServer, options: ProbeOptions = {}): Promise<ProbeResult> {
  const timeoutMs = options.timeoutMs ?? 10_000;
  const failed = (error: string): ProbeResult => ({ record: { status: 'failed', error: sanitize(error, 160) }, tools: [], instructions: '' });
  if (server.transport !== 'stdio' || server.command === '') return failed('not a local (stdio) server');
  let child: ChildProcess;
  try {
    child = startServer(server, options);
  } catch (err) {
    return failed(err instanceof Error ? err.message : 'could not start');
  }
  const client = new StdioClient(child);
  const deadline = Date.now() + timeoutMs;
  try {
    let era: 'modern' | 'legacy' = 'legacy';
    let version = LEGACY_VERSION;
    let instructions = '';
    /** Ask with server/discover; true when the answer shows a modern (per-request metadata) server. */
    const discover = async (waitMs: number): Promise<boolean> => {
      const reply = await client.request('server/discover', { _meta: clientMeta(MODERN_VERSION) }, waitMs);
      const supported = reply.result !== undefined ? getValue(reply.result, 'supportedVersions') : reply.error?.code === UNSUPPORTED_VERSION_CODE ? getValue(reply.error.data, 'supported') : undefined;
      const modern = pickModernVersion(supported);
      if (modern === null) return false;
      era = 'modern';
      version = modern;
      instructions = getString(reply.result, 'instructions') ?? '';
      return true;
    };
    // 1. Probe with server/discover. Most legacy servers answer an unknown method with an error at
    //    once; the wait only matters for the few that stay silent, so it can be generous. A server
    //    that is slow to start (for example one that is downloaded first) must not look "legacy".
    let isModern = false;
    try {
      isModern = await discover(Math.min(15_000, Math.max(1000, Math.floor(timeoutMs / 2))));
    } catch (err) {
      if (!(err instanceof TimeoutError)) throw err;
    }
    let listed: { tools: ProbedTool[]; records: Record<string, ToolRecord> };
    if (!isModern) {
      // 2. Legacy handshake.
      const init = await client.request('initialize', { protocolVersion: LEGACY_VERSION, capabilities: {}, clientInfo: { name: PRODUCT_NAME, version: VERSION } }, Math.max(200, deadline - Date.now()));
      if (init.error !== undefined) {
        // A modern-only server that was still starting during step 1 rejects initialize: ask once more.
        const retry = await discover(Math.max(200, deadline - Date.now())).catch(() => false);
        if (!retry) throw new Error(`initialize failed: ${sanitize(init.error.message, 100)} (code ${init.error.code})`);
        isModern = true;
      } else {
        version = getString(init.result, 'protocolVersion') ?? LEGACY_VERSION;
        instructions = getString(init.result, 'instructions') ?? '';
        client.notify('notifications/initialized');
      }
    }
    if (isModern) {
      listed = await listTools(client, clientMeta(version), timeoutMs, deadline);
    } else {
      listed = await listTools(client, null, timeoutMs, deadline);
    }
    return {
      record: { status: 'ok', era, protocolVersion: sanitize(version, 20), instructions: instructions === '' ? '' : sha256Hex(instructions), tools: listed.records },
      tools: listed.tools,
      instructions,
    };
  } catch (err) {
    return failed(err instanceof Error ? err.message : 'probe failed');
  } finally {
    client.stop();
  }
}

export interface ProbeAllResult {
  probes: Map<string, ProbeRecord>;
  findings: AgentFinding[];
  /** One line per server for the console. */
  outcomes: Array<{ name: string; ok: boolean; tools: number; error?: string }>;
  skippedRemote: number;
}

function probeFinding(server: McpServer, ruleId: string, subject: string, ev: string, note?: string, severity?: AgentFinding['severity']): AgentFinding {
  const rule = getRule(ruleId);
  return {
    ruleId,
    severity: severity ?? rule.severity,
    title: rule.title,
    detail: note !== undefined ? `${rule.explanation} ${note}` : rule.explanation,
    fix: rule.fix,
    file: server.file,
    agent: server.agent,
    scope: server.scope,
    subject: sanitize(subject, 120),
    evidence: ev,
    ...(server.line !== undefined ? { line: server.line } : {}),
  };
}

/** Probe every enabled stdio server (one at a time) and check the tool descriptions. */
export async function probeAll(servers: readonly McpServer[], options: ProbeOptions = {}): Promise<ProbeAllResult> {
  const probes = new Map<string, ProbeRecord>();
  const findings: AgentFinding[] = [];
  const outcomes: ProbeAllResult['outcomes'] = [];
  const toolOwners = new Map<string, string[]>();
  const perServer: Array<{ server: McpServer; result: ProbeResult }> = [];
  let skippedRemote = 0;
  for (const server of servers) {
    if (server.disabled) continue;
    if (server.transport !== 'stdio') {
      if (server.url !== '') skippedRemote += 1;
      continue;
    }
    const result = await probeServer(server, options);
    probes.set(serverKey(server), result.record);
    perServer.push({ server, result });
    if (result.record.status !== 'ok') {
      outcomes.push({ name: sanitize(server.name, 60), ok: false, tools: 0, error: result.record.error ?? 'failed' });
      findings.push(probeFinding(server, 'mcp.probe.failed', `server ${server.name}`, sanitize(result.record.error ?? 'failed', 140)));
      continue;
    }
    outcomes.push({ name: sanitize(server.name, 60), ok: true, tools: result.tools.length });
    for (const tool of result.tools) toolOwners.set(tool.name, [...(toolOwners.get(tool.name) ?? []), server.name]);
  }
  const serverNames = [...new Set(servers.map((s) => s.name))];
  for (const { server, result } of perServer) {
    if (result.record.status !== 'ok') continue;
    if (result.instructions !== '') {
      for (const hit of scanText(result.instructions, { kind: 'server-instructions' })) {
        findings.push(probeFinding(server, hit.ruleId, `server ${server.name} (instructions)`, hit.evidence, hit.note, hit.severity));
      }
    }
    for (const tool of result.tools) {
      const subject = `server ${server.name}, tool ${tool.name}`;
      for (const hit of scanText(tool.description, { kind: 'tool-description' })) {
        findings.push(probeFinding(server, hit.ruleId, subject, hit.evidence, hit.note, hit.severity));
      }
      // cross-server shadowing: the description names another configured server or one of its tools
      const lower = tool.description.toLowerCase();
      const mentioned = serverNames.find((n) => n !== server.name && n.length >= 4 && new RegExp(`(?:^|[^a-z0-9])${n.toLowerCase().replace(/[^a-z0-9_-]/g, '.')}(?:[^a-z0-9]|$)`).test(lower));
      let foreignTool: string | undefined;
      if (mentioned === undefined) {
        for (const [name, owners] of toolOwners) {
          if (owners.includes(server.name) || name.length < 6 || name === tool.name) continue;
          if (new RegExp(`(?:^|[^a-z0-9_])${name.toLowerCase().replace(/[^a-z0-9_]/g, '.')}(?:[^a-z0-9_]|$)`).test(lower)) {
            foreignTool = name;
            break;
          }
        }
      }
      if (mentioned !== undefined || foreignTool !== undefined) {
        const what = mentioned !== undefined ? `the server "${sanitize(mentioned, 40)}"` : `the tool "${sanitize(foreignTool ?? '', 40)}" of another server`;
        findings.push(probeFinding(server, 'mcp.tool.shadowing', subject, evidence(tool.description, 140), `The description mentions ${what}.`));
      }
    }
  }
  for (const [name, owners] of toolOwners) {
    const unique = [...new Set(owners)];
    if (unique.length < 2) continue;
    const first = perServer.find((p) => p.server.name === unique[0]);
    if (first !== undefined) findings.push(probeFinding(first.server, 'mcp.tool.name-collision', `tool ${name}`, `offered by: ${sanitize(unique.join(', '), 120)}`));
  }
  return { probes, findings, outcomes, skippedRemote };
}
