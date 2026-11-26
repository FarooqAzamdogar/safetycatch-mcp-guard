// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// `safetycatch-agent mcp`: JSON-RPC handshake and tool calls, for the stateless
// 2026-07-28 revision and for clients that still use the initialize handshake.

import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { LEGACY_VERSIONS, MODERN_VERSIONS, TOOLS, handleLine, newServerState, runMcpServer } from '../src/mcp/server.ts';
import { probeServer } from '../src/probe.ts';
import { DOWNLOAD_AND_RUN, FAKE_GITHUB_TOKEN, serverDef } from './helpers.ts';

const BIN = fileURLToPath(new URL('../src/bin.ts', import.meta.url));
const META = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientInfo': { name: 'test-client', version: '1.0.0' }, 'io.modelcontextprotocol/clientCapabilities': {} };

interface Reply {
  jsonrpc: string;
  id: string | number | null;
  result?: Record<string, unknown>;
  error?: { code: number; message: string; data?: Record<string, unknown> };
}

function send(message: unknown, state = newServerState()): Reply | null {
  const line = handleLine(typeof message === 'string' ? message : JSON.stringify(message), state);
  return line === null ? null : (JSON.parse(line) as Reply);
}
const modern = (id: number | string, method: string, params: Record<string, unknown> = {}, state = newServerState()) => send({ jsonrpc: '2.0', id, method, params: { ...params, _meta: META } }, state);

describe('MCP server: modern requests (2026-07-28)', () => {
  test('server/discover advertises versions, capabilities, identity and cache hints', () => {
    const r = modern('discover-1', 'server/discover');
    assert.equal(r?.jsonrpc, '2.0');
    assert.equal(r?.id, 'discover-1');
    assert.equal(r?.result?.['resultType'], 'complete');
    assert.deepEqual(r?.result?.['supportedVersions'], ['2026-07-28']);
    assert.deepEqual(r?.result?.['capabilities'], { tools: {} });
    assert.equal(typeof r?.result?.['instructions'], 'string');
    assert.equal(typeof r?.result?.['ttlMs'], 'number');
    assert.equal(r?.result?.['cacheScope'], 'public');
    assert.equal((r?.result?.['_meta'] as Record<string, { name: string }>)['io.modelcontextprotocol/serverInfo']?.name, 'safetycatch-mcp-guard');
  });

  test('tools/list works without any handshake and lists the three checks in a fixed order', () => {
    const r = modern(1, 'tools/list');
    const tools = r?.result?.['tools'] as Array<{ name: string; description: string; inputSchema: { type: string; required: string[] } }>;
    assert.deepEqual(
      tools.map((t) => t.name),
      ['check_url', 'check_command', 'check_text_for_secrets'],
    );
    for (const t of tools) {
      assert.match(t.name, /^[A-Za-z0-9_.-]{1,128}$/);
      assert.ok(t.description.length > 40);
      assert.equal(t.inputSchema.type, 'object');
      assert.equal(t.inputSchema.required.length, 1);
    }
    assert.equal(r?.result?.['resultType'], 'complete');
    assert.equal(r?.result?.['cacheScope'], 'public');
    assert.deepEqual(modern(2, 'tools/list')?.result?.['tools'], r?.result?.['tools']);
  });

  test('tools/call check_url', () => {
    const r = modern(3, 'tools/call', { name: 'check_url', arguments: { url: 'https://github.com.login-check.example/session' } });
    assert.equal(r?.result?.['isError'], false);
    assert.equal(r?.result?.['resultType'], 'complete');
    const structured = r?.result?.['structuredContent'] as { level: string; findings: Array<{ ruleId: string }> };
    assert.equal(structured.level, 'high');
    assert.ok(structured.findings.length > 0);
    const content = r?.result?.['content'] as Array<{ type: string; text: string }>;
    assert.equal(content[0]?.type, 'text');
    assert.match(content[0]?.text ?? '', /^Risk level: high/);
    const safe = modern(4, 'tools/call', { name: 'check_url', arguments: { url: 'https://docs.example.com/' } });
    assert.match((safe?.result?.['content'] as Array<{ text: string }>)[0]?.text ?? '', /No warning signs found\. This is not a guarantee/);
  });

  test('tools/call check_command never runs the command, it only judges it', () => {
    const r = modern(5, 'tools/call', { name: 'check_command', arguments: { command: DOWNLOAD_AND_RUN } });
    assert.equal((r?.result?.['structuredContent'] as { level: string }).level, 'high');
    assert.equal((modern(6, 'tools/call', { name: 'check_command', arguments: { command: 'npm test' } })?.result?.['structuredContent'] as { level: string }).level, 'safe');
  });

  test('tools/call check_text_for_secrets returns a redacted copy and never echoes the secret', () => {
    const r = modern(7, 'tools/call', { name: 'check_text_for_secrets', arguments: { text: `deploy with ${FAKE_GITHUB_TOKEN} please` } });
    const text = JSON.stringify(r);
    assert.ok(!text.includes(FAKE_GITHUB_TOKEN));
    const structured = r?.result?.['structuredContent'] as { level: string; redacted: string };
    assert.equal(structured.level, 'critical');
    assert.match(structured.redacted, /deploy with \[REDACTED:github-token\] please/);
  });

  test('an unsupported protocol version gets error -32022 with the supported list', () => {
    const r = send({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '1900-01-01' } } });
    assert.equal(r?.error?.code, -32022);
    assert.equal(r?.error?.message, 'Unsupported protocol version');
    assert.deepEqual(r?.error?.data?.['supported'], [...MODERN_VERSIONS, ...LEGACY_VERSIONS]);
    assert.equal(r?.error?.data?.['requested'], '1900-01-01');
  });

  test('a request without protocol metadata and without a handshake is rejected with guidance', () => {
    const r = send({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    assert.equal(r?.error?.code, -32602);
    assert.match(r?.error?.message ?? '', /io\.modelcontextprotocol\/protocolVersion.*2026-07-28/);
    // discover is always answered: it is the probe a client uses to find out what we speak
    assert.deepEqual(send({ jsonrpc: '2.0', id: 2, method: 'server/discover' })?.result?.['supportedVersions'], ['2026-07-28']);
  });

  test('ping was removed in 2026-07-28', () => {
    assert.equal(modern(1, 'ping')?.error?.code, -32601);
  });
});

describe('MCP server: legacy handshake (2025-11-25 and earlier)', () => {
  test('initialize, initialized notification, tools/list, tools/call', () => {
    const state = newServerState();
    const init = send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'old-client', version: '0.9' } } }, state);
    assert.equal(init?.result?.['protocolVersion'], '2025-06-18');
    assert.deepEqual(init?.result?.['capabilities'], { tools: {} });
    assert.equal((init?.result?.['serverInfo'] as { name: string }).name, 'safetycatch-mcp-guard');
    assert.equal(send({ jsonrpc: '2.0', method: 'notifications/initialized' }, state), null);
    const list = send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, state);
    assert.equal((list?.result?.['tools'] as unknown[]).length, TOOLS.length);
    assert.equal('resultType' in (list?.result ?? {}), false, 'legacy results are not decorated');
    const call = send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'check_command', arguments: { command: 'ls' } } }, state);
    assert.equal(call?.result?.['isError'], false);
    assert.deepEqual(send({ jsonrpc: '2.0', id: 4, method: 'ping' }, state)?.result, {});
  });

  test('an unknown legacy version is answered with the newest legacy version we speak', () => {
    const init = send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2023-01-01', capabilities: {}, clientInfo: { name: 'c', version: '1' } } });
    assert.equal(init?.result?.['protocolVersion'], LEGACY_VERSIONS[0]);
  });

  test('both eras can share one process', () => {
    const state = newServerState();
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'c', version: '1' } } }, state);
    assert.equal(modern(2, 'tools/list', {}, state)?.result?.['resultType'], 'complete');
    assert.equal('resultType' in (send({ jsonrpc: '2.0', id: 3, method: 'tools/list' }, state)?.result ?? {}), false);
  });
});

describe('MCP server: JSON-RPC errors', () => {
  test('parse error, invalid request, unknown method', () => {
    assert.equal(send('{ not json')?.error?.code, -32700);
    assert.equal(send('{ not json')?.id, null);
    assert.equal(send({ id: 1, method: 'tools/list' })?.error?.code, -32600);
    assert.equal(send({ jsonrpc: '1.0', id: 1, method: 'tools/list' })?.error?.code, -32600);
    assert.equal(send({ jsonrpc: '2.0', id: { a: 1 }, method: 'tools/list' })?.error?.code, -32600);
    assert.equal(send({ jsonrpc: '2.0', id: 1 })?.error?.code, -32600);
    assert.equal(modern(1, 'resources/list')?.error?.code, -32601);
    assert.equal(modern(1, 'no/such/method')?.error?.code, -32601);
  });

  test('batches are not part of MCP any more', () => {
    assert.equal(send([{ jsonrpc: '2.0', id: 1, method: 'tools/list' }])?.error?.code, -32600);
  });

  test('notifications and stray responses get no reply', () => {
    assert.equal(send({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 1 } }), null);
    assert.equal(send({ jsonrpc: '2.0', method: 'tools/call', params: { name: 'check_command', arguments: { command: 'ls' } } }), null);
    assert.equal(send({ jsonrpc: '2.0', id: 9, result: {} }), null);
    assert.equal(send(''), null);
    assert.equal(send('   '), null);
  });

  test('unknown tool is a protocol error; a wrong argument is a tool error the model can fix', () => {
    const unknown = modern(1, 'tools/call', { name: 'run_anything', arguments: {} });
    assert.equal(unknown?.error?.code, -32602);
    assert.match(unknown?.error?.message ?? '', /^Unknown tool: run_anything/);
    for (const args of [{}, { url: 42 }, { link: 'https://example.com' }]) {
      const r = modern(2, 'tools/call', { name: 'check_url', arguments: args });
      assert.equal(r?.result?.['isError'], true);
      assert.match((r?.result?.['content'] as Array<{ text: string }>)[0]?.text ?? '', /"url" must be a string/);
    }
    const long = modern(3, 'tools/call', { name: 'check_text_for_secrets', arguments: { text: 'x'.repeat(200_001) } });
    assert.equal(long?.result?.['isError'], true);
  });

  test('hostile lines do not crash the server', () => {
    const state = newServerState();
    for (const line of ['null', '1', '"x"', '[]', '{}', `${'['.repeat(50_000)}`, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":${'{"a":'.repeat(100)}1${'}'.repeat(100)}}`, '{"jsonrpc":"2.0","id":1,"method":"__proto__","params":{"__proto__":{"x":1}}}', 'x'.repeat(3 * 1024 * 1024)]) {
      const out = handleLine(line, state);
      assert.ok(out === null || typeof JSON.parse(out) === 'object');
    }
    assert.equal(({} as Record<string, unknown>)['x'], undefined);
  });

  test('tool output built from hostile input is sanitised', () => {
    const r = modern(1, 'tools/call', { name: 'check_url', arguments: { url: `https://exa${String.fromCodePoint(0x202e)}mple.com/${String.fromCodePoint(0x1b)}[2J` } });
    assert.doesNotMatch(JSON.stringify(r?.result?.['content']), /\\u001b|\\u202e/i);
  });
});

describe('MCP server: streams', () => {
  test('answers newline-delimited requests on a stream and stops at end of input', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: string[] = [];
    output.on('data', (c: Buffer) => chunks.push(c.toString('utf8')));
    const done = runMcpServer(input, output);
    const first = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'server/discover', params: { _meta: META } });
    const second = JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: { _meta: META } });
    // a message split across chunks, and two messages in one chunk
    input.write(first.slice(0, 20));
    input.write(`${first.slice(20)}\n${second}\n`);
    input.end(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'check_command', arguments: { command: 'ls' }, _meta: META } }));
    await done;
    const replies = chunks
      .join('')
      .split('\n')
      .filter((l) => l !== '')
      .map((l) => JSON.parse(l) as Reply);
    assert.deepEqual(
      replies.map((r) => r.id),
      [1, 2, 3],
    );
    assert.ok(replies.every((r) => r.error === undefined));
  });

  test('end to end: our own probe client lists the tools of "safetycatch-agent mcp" (and calls none)', async () => {
    const result = await probeServer(serverDef('safetycatch', process.execPath, [BIN, 'mcp']), { timeoutMs: 60_000 });
    assert.equal(result.record.status, 'ok', result.record.error);
    assert.equal(result.record.era, 'modern');
    assert.equal(result.record.protocolVersion, '2026-07-28');
    assert.deepEqual(result.tools.map((t) => t.name).sort(), ['check_command', 'check_text_for_secrets', 'check_url']);
    assert.match(result.instructions, /Local safety checks/);
  });
});
