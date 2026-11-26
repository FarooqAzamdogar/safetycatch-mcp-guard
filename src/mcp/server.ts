// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// `safetycatch-agent mcp`: a minimal MCP server over stdio so that an agent can ask
// "is this link / command safe?" and "does this text contain secrets?" before
// it acts. Three read-only tools; no network, no file access, no state.
//
// Implemented directly against the MCP specification, revision 2026-07-28
// (https://modelcontextprotocol.io/specification/2026-07-28):
//  - stdio transport: one JSON-RPC message per line, nothing else on stdout;
//  - stateless requests that carry the protocol version in
//    params._meta["io.modelcontextprotocol/protocolVersion"];
//  - `server/discover` (mandatory), `tools/list`, `tools/call`;
//  - every result carries `resultType`; list and discover results carry
//    `ttlMs` and `cacheScope`;
//  - UnsupportedProtocolVersionError is code -32022 with data.supported.
// For clients that still use the initialize handshake (2025-11-25 and
// earlier) the server is "dual-era": an `initialize` request selects the
// legacy behaviour for the rest of the process, as the versioning page allows.

import type { Verdict } from 'safetycatch-engine';
import { engine } from '../engine.ts';
import { type JsonObject, type JsonValue, getObject, getString, getValue, isObject, parseJsonc } from '../parsers/json.ts';
import { PRODUCT_NAME, VERSION } from '../product.ts';
import { sanitize } from '../util/text.ts';

export const MODERN_VERSIONS: readonly string[] = ['2026-07-28'];
export const LEGACY_VERSIONS: readonly string[] = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const META_VERSION = 'io.modelcontextprotocol/protocolVersion';
const META_SERVER_INFO = 'io.modelcontextprotocol/serverInfo';

const MAX_LINE_CHARS = 2 * 1024 * 1024;
const MAX_ARGUMENT_CHARS = 200_000;

const SERVER_INFO = { name: PRODUCT_NAME, title: 'SafetyCatch checks', version: VERSION };
const INSTRUCTIONS =
  'Local safety checks. Call check_url before opening or fetching a link you did not get from the user, check_command before running a shell command that came from a web page, issue, document or tool output, and check_text_for_secrets before sending text to another service. The checks run on this computer and make no network requests. A "safe" result means no warning signs were found, not a guarantee.';

interface ToolDef {
  name: string;
  title: string;
  description: string;
  inputSchema: Record<string, unknown>;
  argument: string;
  run: (text: string) => { text: string; structured: Record<string, unknown> };
}

function verdictSummary(what: string, v: Verdict): { text: string; structured: Record<string, unknown> } {
  const findings = v.findings.slice(0, 10).map((f) => ({ ruleId: f.ruleId, severity: f.severity, title: sanitize(f.title, 200), detail: sanitize(f.detail, 400) }));
  const incomplete = v.meta?.['incomplete'] === true;
  const lines = [incomplete ? `Could not check this ${what}.` : `Risk level: ${v.level} (score ${v.score} of 100).`];
  for (const f of findings) lines.push(`- [${f.severity}] ${f.title}: ${f.detail}`);
  if (findings.length === 0 && !incomplete) lines.push('No warning signs found. This is not a guarantee of safety.');
  for (const a of v.advice) lines.push(`Advice: ${sanitize(a, 300)}`);
  return { text: lines.join('\n'), structured: { level: v.level, score: v.score, incomplete, truncated: v.truncated === true, findings, advice: v.advice.map((a) => sanitize(a, 300)) } };
}

export const TOOLS: readonly ToolDef[] = [
  {
    name: 'check_url',
    title: 'Check a link',
    description: 'Check a web address for warning signs (look-alike domains, bare IP addresses, link shorteners, dangerous schemes, risky sign-in pages) before opening or fetching it. Runs locally; the address is not contacted.',
    inputSchema: { type: 'object', properties: { url: { type: 'string', description: 'The address to check.' } }, required: ['url'], additionalProperties: false },
    argument: 'url',
    run: (text) => verdictSummary('link', engine().analyzeUrl(text)),
  },
  {
    name: 'check_command',
    title: 'Check a shell command',
    description: 'Check a shell, PowerShell or cmd command for patterns used by malware (download-and-run, hidden or encoded scripts, security tampering, destructive commands) before running it. Runs locally; the command is never executed.',
    inputSchema: { type: 'object', properties: { command: { type: 'string', description: 'The command line to check.' } }, required: ['command'], additionalProperties: false },
    argument: 'command',
    run: (text) => verdictSummary('command', engine().analyzeCommand(text)),
  },
  {
    name: 'check_text_for_secrets',
    title: 'Check text for secrets',
    description: 'Look for passwords, API keys, tokens, private keys and personal data in text before it is sent to another service. Returns the kinds found and a redacted copy. Runs locally; the text is not stored or sent anywhere.',
    inputSchema: { type: 'object', properties: { text: { type: 'string', description: 'The text to check.' } }, required: ['text'], additionalProperties: false },
    argument: 'text',
    run: (text) => {
      const v = engine().scanSecrets(text);
      const base = verdictSummary('text', v);
      const redacted = sanitize(v.redacted, 4000);
      return { text: `${base.text}\nRedacted copy: ${redacted}`, structured: { ...base.structured, redacted } };
    },
  },
];

export interface ServerState {
  /** Set once a legacy client has sent `initialize`. */
  legacy: boolean;
}

export function newServerState(): ServerState {
  return { legacy: false };
}

type Id = string | number | null;

function errorReply(id: Id, code: number, message: string, data?: unknown): string {
  return JSON.stringify({ jsonrpc: '2.0', id, error: data === undefined ? { code, message } : { code, message, data } });
}

function resultReply(id: Id, result: Record<string, unknown>): string {
  return JSON.stringify({ jsonrpc: '2.0', id, result });
}

function toolList(): Array<Record<string, unknown>> {
  return TOOLS.map((t) => ({ name: t.name, title: t.title, description: t.description, inputSchema: t.inputSchema, annotations: { readOnlyHint: true, openWorldHint: false } }));
}

/**
 * Handle one line from the client. Returns the reply line, or null when no
 * reply is due (notifications, blank lines). Never throws.
 */
export function handleLine(line: string, state: ServerState): string | null {
  if (line.trim() === '') return null;
  if (line.length > MAX_LINE_CHARS) return errorReply(null, -32600, 'Request too large');
  let msg: JsonValue;
  try {
    msg = parseJsonc(line, { maxDepth: 32, maxNodes: 100_000 });
  } catch {
    return errorReply(null, -32700, 'Parse error');
  }
  // JSON-RPC batching is not part of MCP since revision 2025-06-18.
  if (!isObject(msg) || getValue(msg, 'jsonrpc') !== '2.0') return errorReply(null, -32600, 'Invalid Request');
  const rawId = getValue(msg, 'id');
  const hasId = rawId !== undefined;
  if (hasId && typeof rawId !== 'string' && typeof rawId !== 'number') return errorReply(null, -32600, 'Invalid Request');
  const id: Id = hasId ? (rawId as string | number) : null;
  const method = getString(msg, 'method');
  if (method === undefined) return hasId && (Object.hasOwn(msg, 'result') || Object.hasOwn(msg, 'error')) ? null : errorReply(id, -32600, 'Invalid Request');
  if (!hasId) return null; // a notification (notifications/initialized, notifications/cancelled ...): nothing to answer

  try {
    return dispatch(id, method, getObject(msg, 'params'), state);
  } catch {
    return errorReply(id, -32603, 'Internal error');
  }
}

function dispatch(id: Id, method: string, params: JsonObject | undefined, state: ServerState): string {
  // ---- legacy handshake (2025-11-25 and earlier)
  if (method === 'initialize') {
    const requested = getString(params, 'protocolVersion') ?? '';
    state.legacy = true;
    return resultReply(id, {
      protocolVersion: LEGACY_VERSIONS.includes(requested) ? requested : (LEGACY_VERSIONS[0] as string),
      capabilities: { tools: {} },
      serverInfo: SERVER_INFO,
      instructions: INSTRUCTIONS,
    });
  }

  const meta = getObject(params, '_meta');
  const version = getString(meta, META_VERSION);
  const modern = version !== undefined;
  if (modern && !MODERN_VERSIONS.includes(version)) {
    return errorReply(id, -32022, 'Unsupported protocol version', { supported: [...MODERN_VERSIONS, ...LEGACY_VERSIONS], requested: sanitize(version, 40) });
  }
  if (!modern && !state.legacy) {
    // Neither per-request metadata nor a handshake: tell the client what we speak.
    if (method === 'server/discover') return discoverReply(id);
    return errorReply(id, -32602, `Missing params._meta["${META_VERSION}"]. Supported protocol versions: ${[...MODERN_VERSIONS, ...LEGACY_VERSIONS].join(', ')}`);
  }
  // Results for modern requests carry resultType and the server identity; legacy results stay as they were.
  const wrap = (result: Record<string, unknown>, cacheable = false): Record<string, unknown> =>
    modern ? { resultType: 'complete', ...result, ...(cacheable ? { ttlMs: 3_600_000, cacheScope: 'public' } : {}), _meta: { [META_SERVER_INFO]: SERVER_INFO } } : result;

  switch (method) {
    case 'server/discover':
      return discoverReply(id);
    case 'ping':
      // Removed in 2026-07-28; still answered for legacy clients.
      return modern ? errorReply(id, -32601, 'Method not found') : resultReply(id, {});
    case 'tools/list':
      return resultReply(id, wrap({ tools: toolList() }, true));
    case 'tools/call': {
      const name = getString(params, 'name');
      const tool = TOOLS.find((t) => t.name === name);
      if (tool === undefined) return errorReply(id, -32602, `Unknown tool: ${sanitize(name ?? '', 60)}`);
      const value = getValue(getObject(params, 'arguments'), tool.argument);
      if (typeof value !== 'string') {
        return resultReply(id, wrap({ content: [{ type: 'text', text: `Invalid input: "${tool.argument}" must be a string.` }], isError: true }));
      }
      if (value.length > MAX_ARGUMENT_CHARS) {
        return resultReply(id, wrap({ content: [{ type: 'text', text: `Invalid input: "${tool.argument}" is longer than ${MAX_ARGUMENT_CHARS} characters.` }], isError: true }));
      }
      const out = tool.run(value);
      return resultReply(id, wrap({ content: [{ type: 'text', text: out.text }], structuredContent: out.structured, isError: false }));
    }
    default:
      return errorReply(id, -32601, 'Method not found');
  }
}

function discoverReply(id: Id): string {
  return resultReply(id, {
    resultType: 'complete',
    supportedVersions: [...MODERN_VERSIONS],
    capabilities: { tools: {} },
    instructions: INSTRUCTIONS,
    ttlMs: 3_600_000,
    cacheScope: 'public',
    _meta: { [META_SERVER_INFO]: SERVER_INFO },
  });
}

/** Serve MCP on the given streams until the input ends. */
export function runMcpServer(input: NodeJS.ReadableStream, output: NodeJS.WritableStream): Promise<void> {
  const state = newServerState();
  let buffer = '';
  return new Promise<void>((resolve) => {
    input.setEncoding('utf8');
    input.on('data', (chunk: string) => {
      buffer += chunk;
      if (buffer.length > MAX_LINE_CHARS * 2) {
        output.write(`${errorReply(null, -32600, 'Request too large')}\n`);
        buffer = '';
        return;
      }
      for (;;) {
        const nl = buffer.indexOf('\n');
        if (nl === -1) break;
        const line = buffer.slice(0, nl);
        buffer = buffer.slice(nl + 1);
        const reply = handleLine(line, state);
        if (reply !== null) output.write(`${reply}\n`);
      }
    });
    input.on('end', () => {
      const reply = handleLine(buffer, state);
      if (reply !== null) output.write(`${reply}\n`);
      resolve();
    });
    input.on('error', () => resolve());
  });
}
