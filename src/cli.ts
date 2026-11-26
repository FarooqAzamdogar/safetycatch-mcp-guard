// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Command-line interface. `main` takes its inputs and outputs as parameters
// so tests can run every command in-process.

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { loadEngine } from './engine.ts';
import { compareLevels } from './levels.ts';
import { discover, displayPath, type LocationOptions, type Locations, resolveLocations } from './agents/discover.ts';
import { hookConfig, hookNeedsEngine, runClaudePreToolUse } from './hook/claude.ts';
import { runMcpServer } from './mcp/server.ts';
import { MSG } from './messages.ts';
import { CLI_NAME, EXIT, PRODUCT_NAME, VERSION } from './product.ts';
import { type ProbeAllResult, probeAll } from './probe.ts';
import { changesText, findingText, rulesText, scanJson, scanSarif, scanText } from './report.ts';
import { RULES } from './rules/catalog.ts';
import { serverSummary } from './rules/mcp.ts';
import { analyzeFile, scan, sortFindings } from './scan.ts';
import { buildSeal, checkIntegrity, compareWithSeal, isSealable, projectIdOf, readSeal, type Seal, sealHasProbes, writeSeal } from './seal.ts';
import type { AgentFinding, DiscoveredFile, McpServer, RiskLevel, Scope } from './types.ts';
import { sanitize } from './util/text.ts';
import { Watcher, type WatchEvent } from './watch.ts';

export interface Io {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  readStdin: () => Promise<string>;
  env: Readonly<Record<string, string | undefined>>;
  cwd: string;
  /** True when a person can answer a question on the terminal. */
  interactive: boolean;
  /** Ask a yes/no question; resolves true only for an explicit "yes". */
  confirm: (question: string) => Promise<boolean>;
  /** Path of the running script, for `hook print-config`. */
  scriptPath: string;
  /** Streams for the MCP server. */
  stdin?: NodeJS.ReadableStream;
  stdoutStream?: NodeJS.WritableStream;
  /** Aborts `watch`. */
  signal?: AbortSignal;
}

class UsageError extends Error {}

interface Parsed {
  positional: string[];
  flags: Set<string>;
  values: Map<string, string>;
}

const VALUE_OPTIONS = new Set(['--home', '--project', '--sarif', '--seal-file', '--probe-timeout', '--expect-digest', '--interval', '--on-high', '--on-medium', '--max-ticks']);
const FLAG_OPTIONS = new Set(['--json', '--no-home', '--no-project', '--deps', '--no-code', '--verbose', '--probe', '--yes', '--fail-open', '--compat', '--help', '-h', '--version', '-V']);

function parseArgs(argv: readonly string[]): Parsed {
  const parsed: Parsed = { positional: [], flags: new Set(), values: new Map() };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (!arg.startsWith('-') || arg === '-') {
      parsed.positional.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    const name = eq === -1 ? arg : arg.slice(0, eq);
    if (VALUE_OPTIONS.has(name)) {
      const value = eq === -1 ? argv[++i] : arg.slice(eq + 1);
      if (value === undefined) throw new UsageError(MSG.missingValue(name));
      parsed.values.set(name, value);
    } else if (FLAG_OPTIONS.has(name) && eq === -1) {
      parsed.flags.add(name);
    } else {
      throw new UsageError(MSG.unknownOption(sanitize(name, 40)));
    }
  }
  return parsed;
}

function oneOf<T extends string>(parsed: Parsed, name: string, allowed: readonly T[], fallback: T): T {
  const value = parsed.values.get(name);
  if (value === undefined) return fallback;
  if (!(allowed as readonly string[]).includes(value)) throw new UsageError(MSG.badValue(name, allowed.join(', ')));
  return value as T;
}

function seconds(parsed: Parsed, name: string, fallback: number, min: number, max: number): number {
  const value = parsed.values.get(name);
  if (value === undefined) return fallback;
  const n = Number(value);
  if (!Number.isFinite(n) || n < min || n > max) throw new UsageError(MSG.badValue(name, `a number from ${min} to ${max}`));
  return n;
}

function locationOptions(parsed: Parsed, io: Io): LocationOptions {
  return {
    home: parsed.values.get('--home'),
    project: parsed.values.get('--project'),
    noHome: parsed.flags.has('--no-home'),
    noProject: parsed.flags.has('--no-project'),
    env: io.env,
    cwd: io.cwd,
  };
}

function exitForLevel(level: RiskLevel): number {
  if (compareLevels(level, 'high') >= 0) return EXIT.block;
  if (level === 'medium') return EXIT.warn;
  return EXIT.ok;
}

function worst(findings: readonly { severity: RiskLevel }[]): RiskLevel {
  let level: RiskLevel = 'safe';
  for (const f of findings) if (compareLevels(f.severity, level) > 0) level = f.severity;
  return level;
}

// ------------------------------------------------------------------ scan

function cmdScan(parsed: Parsed, io: Io): number {
  const sarifPath = parsed.values.get('--sarif');
  const json = parsed.flags.has('--json');
  if (json && sarifPath === '-') throw new UsageError(MSG.jsonAndSarifStdout);
  const result = scan({ ...locationOptions(parsed, io), includeCode: !parsed.flags.has('--no-code'), deps: parsed.flags.has('--deps') });
  if (sarifPath !== undefined) {
    const text = `${JSON.stringify(scanSarif(result), null, 2)}\n`;
    if (sarifPath === '-') io.stdout(text);
    else {
      const target = resolve(io.cwd, sarifPath);
      try {
        mkdirSync(dirname(target), { recursive: true });
        writeFileSync(target, text);
      } catch {
        throw new UsageError(MSG.cannotWrite(sanitize(sarifPath, 120)));
      }
    }
  }
  if (json) io.stdout(`${JSON.stringify(scanJson(result), null, 2)}\n`);
  else if (sarifPath !== '-') io.stdout(scanText(result, parsed.flags.has('--verbose')));
  return exitForLevel(result.summary.level);
}

// ------------------------------------------------------------------ seal and verify

interface SealContext {
  scope: Scope;
  loc: Locations;
  sealPath: string;
  sealDisplay: string;
  files: DiscoveredFile[];
  servers: McpServer[];
  findings: AgentFinding[];
}

function sealContext(parsed: Parsed, io: Io, forcedScope?: Scope): SealContext {
  const scope: Scope = forcedScope ?? (parsed.values.has('--project') ? 'project' : 'user');
  const options = locationOptions(parsed, io);
  const loc = resolveLocations(scope === 'project' ? { ...options, project: options.project ?? io.cwd, noHome: true, noProject: false } : { ...options, project: undefined, noHome: false, noProject: true });
  const root = scope === 'project' ? loc.project : loc.home;
  if (root === null) throw new UsageError(MSG.nothingToSeal);
  const explicit = parsed.values.get('--seal-file');
  const sealPath = explicit !== undefined ? resolve(io.cwd, explicit) : join(root, '.safetycatch', 'agent-seal.json');
  const files = discover(loc, { includeCode: false });
  const servers: McpServer[] = [];
  const findings: AgentFinding[] = [];
  for (const file of files) {
    const result = analyzeFile(file);
    servers.push(...result.servers);
    findings.push(...result.findings);
  }
  return { scope, loc, sealPath, sealDisplay: displayPath(sealPath, loc), files, servers, findings };
}

async function runProbe(ctx: SealContext, parsed: Parsed, io: Io): Promise<ProbeAllResult | null> {
  const candidates = ctx.servers.filter((s) => !s.disabled && s.transport === 'stdio' && s.command !== '');
  io.stderr(`${MSG.probeWarning}\n`);
  if (candidates.length === 0) io.stderr(`${MSG.probeNone}\n`);
  for (const s of candidates) io.stderr(`  ${sanitize(s.name, 60)} (${s.file}): ${serverSummary(s)}\n`);
  if (candidates.length > 0 && !parsed.flags.has('--yes')) {
    if (!io.interactive || !(await io.confirm(MSG.probeConfirm))) {
      io.stderr(`${MSG.probeNeedYes}\n`);
      return null;
    }
  }
  const timeoutMs = seconds(parsed, '--probe-timeout', 10, 1, 300) * 1000;
  const root = ctx.scope === 'project' ? ctx.loc.project : ctx.loc.home;
  const result = await probeAll(ctx.servers, { timeoutMs, env: io.env, ...(root !== null ? { cwd: root } : {}) });
  for (const o of result.outcomes) io.stderr(`${o.ok ? MSG.probeResult(o.name, o.tools) : MSG.probeFailed(o.name, o.error ?? '')}\n`);
  if (result.skippedRemote > 0) io.stderr(`${MSG.probeSkippedRemote(result.skippedRemote)}\n`);
  return result;
}

async function cmdSeal(parsed: Parsed, io: Io): Promise<number> {
  const ctx = sealContext(parsed, io);
  let probe: ProbeAllResult | null = null;
  if (parsed.flags.has('--probe')) {
    probe = await runProbe(ctx, parsed, io);
    if (probe === null) return EXIT.usage;
  }
  const key = io.env['SAFETYCATCH_AGENT_SEAL_KEY'];
  const seal = buildSeal({ scope: ctx.scope, projectDir: ctx.loc.project, files: ctx.files, servers: ctx.servers, key, ...(probe !== null ? { probes: probe.probes } : {}) });
  writeSeal(ctx.sealPath, seal);
  const sealedFiles = ctx.files.filter(isSealable).length;
  const probeFindings = probe !== null ? sortFindings(probe.findings) : [];
  const open = [...ctx.findings, ...probeFindings].filter((f) => compareLevels(f.severity, 'medium') >= 0).length;
  if (parsed.flags.has('--json')) {
    io.stdout(`${JSON.stringify({ sealFile: ctx.sealDisplay, scope: ctx.scope, files: sealedFiles, servers: ctx.servers.length, digest: seal.integrity.digest, algorithm: seal.integrity.algorithm, openFindings: open, probeFindings }, null, 2)}\n`);
  } else {
    io.stdout(`${MSG.sealWritten(ctx.sealDisplay, sealedFiles, ctx.servers.length)}\n${MSG.sealDigest(seal.integrity.digest)}\n${MSG.sealDigestHint}\n${seal.integrity.algorithm === 'hmac-sha256' ? MSG.sealSigned : MSG.sealUnsigned}\n`);
    for (const f of probeFindings) io.stdout(`\n${findingText(f)}\n`);
    if (open > 0) io.stdout(`\n${MSG.sealFindingsHint(open)}\n`);
  }
  return exitForLevel(worst(probeFindings));
}

function integrityMessage(status: ReturnType<typeof checkIntegrity>): string {
  if (status === 'tampered') return MSG.sealTampered;
  if (status === 'key-missing') return MSG.sealKeyMissing;
  if (status === 'key-wrong') return MSG.sealKeyWrong;
  return MSG.sealDigestMismatch;
}

async function cmdVerify(parsed: Parsed, io: Io): Promise<number> {
  const json = parsed.flags.has('--json');
  const fail = (message: string, reason: string): number => {
    if (json) io.stdout(`${JSON.stringify({ ok: false, sealProblem: reason, message }, null, 2)}\n`);
    else io.stderr(`${message}\n`);
    return EXIT.sealProblem;
  };
  let ctx = sealContext(parsed, io);
  let read = readSeal(ctx.sealPath);
  if (read.ok && read.seal.scope !== ctx.scope) {
    // --seal-file pointing at the other kind of seal: follow the seal.
    ctx = sealContext(parsed, io, read.seal.scope);
    read = readSeal(ctx.sealPath);
  }
  if (!read.ok) return fail(read.reason === 'missing' ? MSG.sealMissing(ctx.sealDisplay) : MSG.sealUnreadable(ctx.sealDisplay, read.detail), read.reason);
  const seal: Seal = read.seal;
  const integrity = checkIntegrity(seal, io.env['SAFETYCATCH_AGENT_SEAL_KEY'], parsed.values.get('--expect-digest'));
  if (integrity !== 'ok') return fail(integrityMessage(integrity), integrity);
  // The folder path is only a hint: the same repository lives at other paths on other machines and in CI.
  const otherFolder = seal.scope === 'project' && seal.projectId !== undefined && ctx.loc.project !== null && seal.projectId !== projectIdOf(ctx.loc.project);
  let probe: ProbeAllResult | null = null;
  if (parsed.flags.has('--probe')) {
    probe = await runProbe(ctx, parsed, io);
    if (probe === null) return EXIT.usage;
  }
  const changes = compareWithSeal(seal, { files: ctx.files, servers: ctx.servers, ...(probe !== null ? { probes: probe.probes } : {}) });
  const probeFindings = probe !== null ? sortFindings(probe.findings.filter((f) => f.ruleId !== 'mcp.probe.failed')) : [];
  const level = worst([...changes, ...probeFindings]);
  if (json) {
    io.stdout(`${JSON.stringify({ ok: changes.length === 0, sealFile: ctx.sealDisplay, sealedAt: seal.createdAt, scope: seal.scope, integrity: seal.integrity.algorithm, otherFolder, changes, probeFindings }, null, 2)}\n`);
  } else {
    io.stdout(`${MSG.verifyTitle} (${ctx.sealDisplay}, sealed ${sanitize(seal.createdAt, 30)})\n${changesText(changes)}`);
    if (otherFolder && changes.length > 0) io.stdout(`${MSG.sealOtherProject}\n`);
    for (const f of probeFindings) io.stdout(`\n${findingText(f)}\n`);
    if (probe === null && sealHasProbes(seal)) io.stdout(`${MSG.sealProbeHint}\n`);
  }
  if (changes.length === 0 && probeFindings.length === 0) return EXIT.ok;
  return compareLevels(level, 'high') >= 0 ? EXIT.block : EXIT.warn;
}

// ------------------------------------------------------------------ watch

function printWatchEvent(event: WatchEvent, io: Io): void {
  const stamp = new Date().toISOString().replace('T', ' ').slice(0, 19);
  const headline = event.type === 'added' ? MSG.watchAdded(event.file) : event.type === 'removed' ? MSG.watchRemoved(event.file) : event.type === 'servers-changed' ? MSG.watchServersChanged(event.file) : MSG.watchChanged(event.file);
  io.stdout(`[${stamp}] ${headline}\n`);
  if (event.type === 'removed') return;
  if (event.findings.length === 0) io.stdout(`${MSG.watchClean}\n`);
  else {
    io.stdout(`${MSG.watchFindings(event.findings.length)}\n`);
    for (const f of sortFindings([...event.findings]).slice(0, 20)) io.stdout(`${findingText(f).replace(/^/gm, '  ')}\n`);
  }
  if (event.seal === 'differs') io.stdout(`${MSG.watchSealDiffers}\n`);
}

async function cmdWatch(parsed: Parsed, io: Io): Promise<number> {
  const loc = resolveLocations(locationOptions(parsed, io));
  const interval = seconds(parsed, '--interval', 2, 0.05, 3600);
  const maxTicks = parsed.values.has('--max-ticks') ? seconds(parsed, '--max-ticks', 1, 1, 1_000_000) : Infinity;
  let seal: Seal | null = null;
  if (loc.home !== null) {
    const read = readSeal(join(loc.home, '.safetycatch', 'agent-seal.json'));
    if (read.ok && checkIntegrity(read.seal, io.env['SAFETYCATCH_AGENT_SEAL_KEY']) === 'ok') seal = read.seal;
  }
  const watcher = new Watcher(loc, seal);
  io.stdout(`${MSG.watchStart(watcher.size, interval)}\n`);
  let ticks = 0;
  let alerts = 0;
  await new Promise<void>((resolve) => {
    const timer = setInterval(() => {
      let events: WatchEvent[] = [];
      try {
        events = watcher.tick();
      } catch {
        io.stderr(`${MSG.internalError}\n`);
      }
      for (const event of events) printWatchEvent(event, io);
      alerts += events.length;
      ticks += 1;
      if (ticks >= maxTicks) {
        clearInterval(timer);
        resolve();
      }
    }, interval * 1000);
    io.signal?.addEventListener('abort', () => {
      clearInterval(timer);
      resolve();
    });
  });
  return alerts > 0 ? EXIT.warn : EXIT.ok;
}

// ------------------------------------------------------------------ hook, mcp, rules

async function cmdHook(parsed: Parsed, io: Io): Promise<number> {
  const sub = parsed.positional[1];
  if (sub === 'print-config') {
    const script = io.scriptPath.replace(/\\/g, '/');
    const command = /\.(?:mjs|js|ts)$/.test(script) ? `node "${script}" hook claude-pretooluse` : `${CLI_NAME} hook claude-pretooluse`;
    io.stderr(`${MSG.hookConfigIntro}\n`);
    io.stdout(`${JSON.stringify(hookConfig(command, parsed.flags.has('--compat')), null, 2)}\n`);
    return EXIT.ok;
  }
  if (sub !== 'claude-pretooluse') throw new UsageError(MSG.unknownCommand(`hook ${sanitize(sub ?? '', 40)}`));
  const failOpen = parsed.flags.has('--fail-open') || io.env['SAFETYCATCH_AGENT_HOOK_FAIL_OPEN'] === '1';
  const options = { failOpen, onHigh: oneOf(parsed, '--on-high', ['deny', 'ask'] as const, 'deny'), onMedium: oneOf(parsed, '--on-medium', ['ask', 'allow'] as const, 'ask') };
  let text: string;
  try {
    text = await io.readStdin();
  } catch {
    io.stderr(`${MSG.hookFailClosed}\n`);
    return failOpen ? EXIT.ok : EXIT.block;
  }
  // Most tool calls (reading and editing ordinary files) need no engine; loading it is the slow part.
  if (hookNeedsEngine(text)) await loadEngine();
  const outcome = runClaudePreToolUse(text, options);
  if (outcome.stdout !== '') io.stdout(outcome.stdout);
  if (outcome.stderr !== '') io.stderr(outcome.stderr);
  return outcome.exitCode;
}

async function cmdMcp(io: Io): Promise<number> {
  if (io.stdin === undefined || io.stdoutStream === undefined) throw new UsageError(MSG.mcpNeedsStreams);
  await runMcpServer(io.stdin, io.stdoutStream);
  return EXIT.ok;
}

/** True when these arguments start the hook (used to pick the fail-closed exit code for crashes). */
export function isHookInvocation(argv: readonly string[]): boolean {
  return argv[0] === 'hook' && argv[1] === 'claude-pretooluse';
}

export async function main(argv: readonly string[], io: Io): Promise<number> {
  const hook = isHookInvocation(argv);
  try {
    const parsed = parseArgs(argv);
    const command = parsed.positional[0];
    if (parsed.flags.has('--version') || parsed.flags.has('-V')) {
      io.stdout(`${PRODUCT_NAME} ${VERSION}\n`);
      return EXIT.ok;
    }
    if (command === undefined || command === 'help' || parsed.flags.has('--help') || parsed.flags.has('-h')) {
      io.stdout(MSG.help);
      return command === undefined && !parsed.flags.has('--help') && !parsed.flags.has('-h') ? EXIT.usage : EXIT.ok;
    }
    if (command === 'scan' || command === 'seal' || command === 'verify' || command === 'watch' || command === 'mcp') await loadEngine();
    switch (command) {
      case 'scan':
        return cmdScan(parsed, io);
      case 'seal':
        return await cmdSeal(parsed, io);
      case 'verify':
        return await cmdVerify(parsed, io);
      case 'watch':
        return await cmdWatch(parsed, io);
      case 'hook':
        return await cmdHook(parsed, io);
      case 'mcp':
        return await cmdMcp(io);
      case 'rules':
        io.stdout(parsed.flags.has('--json') ? `${JSON.stringify(RULES, null, 2)}\n` : rulesText());
        return EXIT.ok;
      default:
        throw new UsageError(MSG.unknownCommand(sanitize(command, 40)));
    }
  } catch (err) {
    const failOpen = argv.includes('--fail-open') || io.env['SAFETYCATCH_AGENT_HOOK_FAIL_OPEN'] === '1';
    if (err instanceof UsageError) {
      io.stderr(`${err.message}\n`);
      // A mis-configured hook must not silently allow shell commands.
      return hook && !failOpen ? EXIT.block : EXIT.usage;
    }
    io.stderr(`${hook ? MSG.hookFailClosed : MSG.internalError}\n`);
    if (hook) return failOpen ? EXIT.ok : EXIT.block;
    return EXIT.internal;
  }
}
