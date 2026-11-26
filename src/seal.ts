// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// The seal: a lock file with the SHA-256 of every discovered agent file and a
// fingerprint of every MCP server definition (and, with --probe, of every
// tool description). `verify` compares the present state with it.
//
// Integrity: the seal carries a digest of its own content. Without a key this
// is a checksum (it detects damage and careless edits, not an attacker who
// rewrites the seal). With AG_AGENT_SEAL_KEY it is an HMAC, and with
// `verify --expect-digest` the digest is anchored outside the file.

import { createHmac, timingSafeEqual } from 'node:crypto';
import { mkdirSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { MSG } from './messages.ts';
import { type JsonObject, canonicalJson, getObject, getString, getValue, isObject, parseJsoncObject } from './parsers/json.ts';
import { PRODUCT_NAME, SEAL_SCHEMA, VERSION } from './product.ts';
import { type ServerParts, serverFingerprint, serverKey, serverParts, serverSummary } from './rules/mcp.ts';
import type { AgentId, DiscoveredFile, FileKind, McpServer, ProbeRecord, RiskLevel, Scope, ToolRecord } from './types.ts';
import { MAX_STATE_FILE_BYTES, readTextCapped, sha256Hex } from './util/fs.ts';
import { sanitize } from './util/text.ts';

export interface SealFileEntry {
  sha256: string;
  size: number;
  agent: AgentId;
  kind: FileKind;
  /** Display path, for messages. */
  path: string;
}

export interface SealServerEntry {
  name: string;
  /** Display path of the defining file. */
  file: string;
  agent: AgentId;
  scope: Scope;
  transport: string;
  /** Redacted command line or address, for people reading the seal. */
  summary: string;
  fingerprint: string;
  parts: ServerParts;
  probe?: ProbeRecord;
}

export interface Seal {
  schema: string;
  tool: string;
  createdAt: string;
  /** What the seal covers: user-level files or one project. */
  scope: Scope;
  /** SHA-256 of the absolute project path (project seals only), so a seal is not compared with another folder. */
  projectId?: string;
  files: Record<string, SealFileEntry>;
  servers: Record<string, SealServerEntry>;
  integrity: { algorithm: 'sha256' | 'hmac-sha256'; digest: string };
}

export interface SealInput {
  scope: Scope;
  projectDir?: string | null;
  files: readonly DiscoveredFile[];
  servers: readonly McpServer[];
  probes?: ReadonlyMap<string, ProbeRecord>;
  /** Secret for HMAC signing (AG_AGENT_SEAL_KEY). */
  key?: string | undefined;
  now?: Date;
}

/** Files whose content is sealed: everything discovered except volatile state and project code. */
export function isSealable(file: DiscoveredFile): boolean {
  return !file.volatile && file.agent !== 'project-code' && file.problem === undefined;
}

export function projectIdOf(projectDir: string): string {
  const norm = projectDir.replace(/\\/g, '/').replace(/\/+$/, '');
  return sha256Hex(process.platform === 'win32' ? norm.toLowerCase() : norm);
}

function digestOf(seal: Omit<Seal, 'integrity'>, key: string | undefined): { algorithm: 'sha256' | 'hmac-sha256'; digest: string } {
  const body = canonicalJson(seal);
  if (key !== undefined && key !== '') return { algorithm: 'hmac-sha256', digest: createHmac('sha256', key).update(body).digest('hex') };
  return { algorithm: 'sha256', digest: sha256Hex(body) };
}

export function buildSeal(input: SealInput): Seal {
  const files: Record<string, SealFileEntry> = Object.create(null) as Record<string, SealFileEntry>;
  for (const f of input.files) {
    if (!isSealable(f)) continue;
    files[f.key] = { sha256: f.sha256, size: f.size, agent: f.agent, kind: f.kind, path: f.display };
  }
  const servers: Record<string, SealServerEntry> = Object.create(null) as Record<string, SealServerEntry>;
  for (const s of input.servers) {
    const key = serverKey(s);
    const entry: SealServerEntry = {
      name: s.name,
      file: s.file,
      agent: s.agent,
      scope: s.scope,
      transport: s.transport,
      summary: serverSummary(s),
      fingerprint: serverFingerprint(s),
      parts: serverParts(s),
    };
    const probe = input.probes?.get(key);
    if (probe !== undefined) entry.probe = probe;
    servers[key] = entry;
  }
  const body: Omit<Seal, 'integrity'> = {
    schema: SEAL_SCHEMA,
    tool: `${PRODUCT_NAME} ${VERSION}`,
    createdAt: (input.now ?? new Date()).toISOString(),
    scope: input.scope,
    files,
    servers,
  };
  if (input.scope === 'project' && input.projectDir !== undefined && input.projectDir !== null) body.projectId = projectIdOf(input.projectDir);
  return { ...body, integrity: digestOf(body, input.key) };
}

/** Write the seal atomically (temporary file, then rename). The folder is created when missing. */
export function writeSeal(path: string, seal: Seal): void {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(seal, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, path);
}

export type SealReadResult = { ok: true; seal: Seal } | { ok: false; reason: 'missing' | 'unreadable'; detail: string };

const HEX64 = /^[0-9a-f]{64}$/;

function asStringRecord(value: unknown): Record<string, string> | null {
  if (!isObject(value)) return null;
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const k of Object.keys(value)) {
    const v = value[k];
    if (typeof v !== 'string') return null;
    out[k] = v;
  }
  return out;
}

function parseProbe(value: unknown): ProbeRecord | undefined {
  if (!isObject(value)) return undefined;
  const status = getString(value, 'status');
  if (status !== 'ok' && status !== 'failed') return undefined;
  const record: ProbeRecord = { status };
  const era = getString(value, 'era');
  if (era === 'modern' || era === 'legacy') record.era = era;
  const version = getString(value, 'protocolVersion');
  if (version !== undefined) record.protocolVersion = version;
  const instructions = getString(value, 'instructions');
  if (instructions !== undefined) record.instructions = instructions;
  const error = getString(value, 'error');
  if (error !== undefined) record.error = error;
  const tools = getObject(value, 'tools');
  if (tools !== undefined) {
    const out: Record<string, ToolRecord> = Object.create(null) as Record<string, ToolRecord>;
    for (const name of Object.keys(tools)) {
      const t = tools[name];
      const description = getString(t, 'description');
      const schema = getString(t, 'schema');
      if (description !== undefined && schema !== undefined) out[name] = { description, schema };
    }
    record.tools = out;
  }
  return record;
}

/** Read and validate a seal file. The seal is untrusted input like any other file. */
export function readSeal(path: string): SealReadResult {
  const read = readTextCapped(path, MAX_STATE_FILE_BYTES);
  if (!read.ok) {
    return read.reason === 'unreadable' && read.size === 0 ? { ok: false, reason: 'missing', detail: 'file not found or not readable' } : { ok: false, reason: 'unreadable', detail: `file is ${read.reason}` };
  }
  let doc: JsonObject;
  try {
    doc = parseJsoncObject(read.text, { maxDepth: 12 });
  } catch (err) {
    return { ok: false, reason: 'unreadable', detail: err instanceof Error ? sanitize(err.message, 120) : 'not valid JSON' };
  }
  const bad = (detail: string): SealReadResult => ({ ok: false, reason: 'unreadable', detail });
  if (getString(doc, 'schema') !== SEAL_SCHEMA) return bad(`unknown seal format (expected ${SEAL_SCHEMA})`);
  const scope = getString(doc, 'scope');
  if (scope !== 'user' && scope !== 'project') return bad('missing scope');
  const integrity = getObject(doc, 'integrity');
  const algorithm = getString(integrity, 'algorithm');
  const digest = getString(integrity, 'digest');
  if ((algorithm !== 'sha256' && algorithm !== 'hmac-sha256') || digest === undefined || !HEX64.test(digest)) return bad('missing integrity digest');
  const filesIn = getObject(doc, 'files');
  const serversIn = getObject(doc, 'servers');
  if (filesIn === undefined || serversIn === undefined) return bad('missing files or servers');

  const files: Record<string, SealFileEntry> = Object.create(null) as Record<string, SealFileEntry>;
  for (const key of Object.keys(filesIn)) {
    const e = filesIn[key];
    const sha = getString(e, 'sha256');
    const size = getValue(e, 'size');
    if (sha === undefined || !HEX64.test(sha) || typeof size !== 'number') return bad('damaged file entry');
    files[key] = { sha256: sha, size, agent: (getString(e, 'agent') ?? 'other') as AgentId, kind: (getString(e, 'kind') ?? 'settings') as FileKind, path: getString(e, 'path') ?? key };
  }
  const servers: Record<string, SealServerEntry> = Object.create(null) as Record<string, SealServerEntry>;
  for (const key of Object.keys(serversIn)) {
    const e = serversIn[key];
    const fingerprint = getString(e, 'fingerprint');
    const parts = asStringRecord(getValue(e, 'parts'));
    if (fingerprint === undefined || !HEX64.test(fingerprint) || parts === null) return bad('damaged server entry');
    const entry: SealServerEntry = {
      name: getString(e, 'name') ?? key,
      file: getString(e, 'file') ?? '',
      agent: (getString(e, 'agent') ?? 'other') as AgentId,
      scope: getString(e, 'scope') === 'project' ? 'project' : 'user',
      transport: getString(e, 'transport') ?? 'unknown',
      summary: getString(e, 'summary') ?? '',
      fingerprint,
      parts: { command: parts['command'] ?? '', args: parts['args'] ?? '', env: parts['env'] ?? '', url: parts['url'] ?? '', headers: parts['headers'] ?? '', options: parts['options'] ?? '' },
    };
    const probe = parseProbe(getValue(e, 'probe'));
    if (probe !== undefined) entry.probe = probe;
    servers[key] = entry;
  }
  const seal: Seal = {
    schema: SEAL_SCHEMA,
    tool: getString(doc, 'tool') ?? '',
    createdAt: getString(doc, 'createdAt') ?? '',
    scope,
    files,
    servers,
    integrity: { algorithm, digest },
  };
  const projectId = getString(doc, 'projectId');
  if (projectId !== undefined) seal.projectId = projectId;
  return { ok: true, seal };
}

export type IntegrityStatus = 'ok' | 'tampered' | 'key-missing' | 'key-wrong' | 'digest-mismatch';

function sameHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

/** Check the seal against its own digest, the signing key and (optionally) a digest kept elsewhere. */
export function checkIntegrity(seal: Seal, key: string | undefined, expectDigest?: string): IntegrityStatus {
  const { integrity, ...body } = seal;
  if (expectDigest !== undefined && !sameHex(expectDigest.trim().toLowerCase(), integrity.digest)) return 'digest-mismatch';
  if (integrity.algorithm === 'hmac-sha256') {
    if (key === undefined || key === '') return 'key-missing';
    return sameHex(digestOf(body, key).digest, integrity.digest) ? 'ok' : 'key-wrong';
  }
  return sameHex(digestOf(body, undefined).digest, integrity.digest) ? 'ok' : 'tampered';
}

// ------------------------------------------------------------------ comparison

export type ChangeKind = 'file-added' | 'file-removed' | 'file-changed' | 'server-added' | 'server-removed' | 'server-changed' | 'tool-added' | 'tool-removed' | 'tool-changed' | 'instructions-changed' | 'probe-failed';

export interface Change {
  kind: ChangeKind;
  severity: RiskLevel;
  /** Plain-language sentence. */
  message: string;
  /** Display path of the file involved. */
  file: string;
  /** MCP server or tool name, when the change is about one. */
  subject?: string;
}

const EXECUTING_KINDS: ReadonlySet<FileKind> = new Set<FileKind>(['settings', 'mcp', 'hooks', 'script']);

const PART_SEVERITY: Readonly<Record<keyof ServerParts, RiskLevel>> = { command: 'high', args: 'high', url: 'high', env: 'medium', headers: 'medium', options: 'medium' };

export interface CurrentState {
  files: readonly DiscoveredFile[];
  servers: readonly McpServer[];
  /** Present only when the servers were probed again. */
  probes?: ReadonlyMap<string, ProbeRecord>;
}

/** Compare the present state with a seal. Pure: no file access. */
export function compareWithSeal(seal: Seal, current: CurrentState): Change[] {
  const changes: Change[] = [];
  const q = (s: string): string => sanitize(s, 80);

  const now = new Map<string, DiscoveredFile>();
  for (const f of current.files) if (!f.volatile && f.agent !== 'project-code') now.set(f.key, f);
  for (const [key, f] of now) {
    const sealed = Object.hasOwn(seal.files, key) ? seal.files[key] : undefined;
    const risky = EXECUTING_KINDS.has(f.kind);
    if (sealed === undefined) {
      changes.push({ kind: 'file-added', severity: risky ? 'high' : 'medium', message: MSG.changeFileAdded(f.display), file: f.display });
    } else if (f.problem !== undefined || sealed.sha256 !== f.sha256) {
      changes.push({ kind: 'file-changed', severity: risky ? 'high' : 'medium', message: MSG.changeFileChanged(f.display), file: f.display });
    }
  }
  for (const key of Object.keys(seal.files)) {
    if (now.has(key)) continue;
    const sealed = seal.files[key] as SealFileEntry;
    changes.push({ kind: 'file-removed', severity: 'medium', message: MSG.changeFileRemoved(q(sealed.path)), file: q(sealed.path) });
  }

  const serversNow = new Map<string, McpServer>();
  for (const s of current.servers) serversNow.set(serverKey(s), s);
  for (const [key, s] of serversNow) {
    const sealed = Object.hasOwn(seal.servers, key) ? seal.servers[key] : undefined;
    if (sealed === undefined) {
      changes.push({ kind: 'server-added', severity: 'high', message: MSG.changeServerAdded(q(s.name), s.file), file: s.file, subject: q(s.name) });
      continue;
    }
    if (sealed.fingerprint !== serverFingerprint(s)) {
      const parts = serverParts(s);
      for (const part of Object.keys(PART_SEVERITY) as Array<keyof ServerParts>) {
        if (parts[part] !== sealed.parts[part]) {
          changes.push({ kind: 'server-changed', severity: PART_SEVERITY[part], message: MSG.changeServerPart[part](q(s.name)), file: s.file, subject: q(s.name) });
        }
      }
    }
    const before = sealed.probe;
    const after = current.probes?.get(key);
    if (before === undefined || before.status !== 'ok' || after === undefined) continue;
    if (after.status !== 'ok') {
      changes.push({ kind: 'probe-failed', severity: 'low', message: MSG.changeProbeFailed(q(s.name)), file: s.file, subject: q(s.name) });
      continue;
    }
    if ((before.instructions ?? '') !== (after.instructions ?? '')) {
      changes.push({ kind: 'instructions-changed', severity: 'high', message: MSG.changeInstructions(q(s.name)), file: s.file, subject: q(s.name) });
    }
    const toolsBefore = before.tools ?? {};
    const toolsAfter = after.tools ?? {};
    for (const tool of Object.keys(toolsAfter)) {
      const a = toolsAfter[tool] as ToolRecord;
      const b = Object.hasOwn(toolsBefore, tool) ? toolsBefore[tool] : undefined;
      if (b === undefined) {
        changes.push({ kind: 'tool-added', severity: 'medium', message: MSG.changeToolAdded(q(tool), q(s.name)), file: s.file, subject: `${q(s.name)} / ${q(tool)}` });
      } else {
        if (a.description !== b.description) changes.push({ kind: 'tool-changed', severity: 'high', message: MSG.changeToolDescription(q(tool), q(s.name)), file: s.file, subject: `${q(s.name)} / ${q(tool)}` });
        if (a.schema !== b.schema) changes.push({ kind: 'tool-changed', severity: 'medium', message: MSG.changeToolSchema(q(tool), q(s.name)), file: s.file, subject: `${q(s.name)} / ${q(tool)}` });
      }
    }
    for (const tool of Object.keys(toolsBefore)) {
      if (!Object.hasOwn(toolsAfter, tool)) changes.push({ kind: 'tool-removed', severity: 'low', message: MSG.changeToolRemoved(q(tool), q(s.name)), file: s.file, subject: `${q(s.name)} / ${q(tool)}` });
    }
  }
  for (const key of Object.keys(seal.servers)) {
    if (serversNow.has(key)) continue;
    const sealed = seal.servers[key] as SealServerEntry;
    changes.push({ kind: 'server-removed', severity: 'low', message: MSG.changeServerRemoved(q(sealed.name), q(sealed.file)), file: q(sealed.file), subject: q(sealed.name) });
  }
  return changes;
}

/** True when the seal holds at least one probed tool list. */
export function sealHasProbes(seal: Seal): boolean {
  return Object.keys(seal.servers).some((k) => seal.servers[k]?.probe?.status === 'ok');
}
