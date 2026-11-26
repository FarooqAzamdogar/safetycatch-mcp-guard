// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// The scan: discover files, parse them with the hardened parsers, run the
// rules, and return findings. Read-only; nothing is executed and no network
// connection is made.

import { engine } from './engine.ts';
import { compareLevels, maxLevel } from './levels.ts';
import { discover, displayPath, type LocationOptions, type Locations, resolveLocations } from './agents/discover.ts';
import { splitFrontMatter } from './parsers/frontmatter.ts';
import { type JsonObject, getObject, getString, parseJsoncObject } from './parsers/json.ts';
import { MSG } from './messages.ts';
import { parseToml } from './parsers/toml.ts';
import { PRODUCT_NAME, VERSION } from './product.ts';
import { getRule } from './rules/catalog.ts';
import { checkPackageJson, checkScriptFile, checkWorkflow, dependencyPackageFiles, hasLifecycleScripts } from './rules/code.ts';
import { type RawFinding, checkProjectServers, checkServer, credentialTypes, extractServers } from './rules/mcp.ts';
import { checkClaudeSettings, checkCodexConfig, checkCursorCliConfig, checkFrontMatter, checkGeminiSettings, checkHooksFile, checkVscodeSettings } from './rules/settings.ts';
import { type TextKind, scanText } from './rules/text.ts';
import type { AgentFinding, DiscoveredFile, McpServer, RiskLevel, ScanResult, ScanSummary } from './types.ts';
import { listDir, readTextCapped } from './util/fs.ts';
import { lineAt, sanitize } from './util/text.ts';

export interface ScanOptions extends LocationOptions {
  /** Check package.json, scripts and CI workflows for AI CLI misuse (default true). */
  includeCode?: boolean | undefined;
  /** Also check lifecycle scripts of installed dependencies in node_modules (default false). */
  deps?: boolean | undefined;
}

/** Turn a rule hit into a finding with the catalog's plain-language text. */
export function makeFinding(file: Pick<DiscoveredFile, 'display' | 'agent' | 'scope'>, raw: RawFinding): AgentFinding {
  const rule = getRule(raw.ruleId);
  const finding: AgentFinding = {
    ruleId: rule.id,
    severity: raw.severity ?? rule.severity,
    title: rule.title,
    detail: raw.note !== undefined && raw.note !== '' ? `${rule.explanation} ${raw.note}` : rule.explanation,
    fix: rule.fix,
    file: file.display,
    agent: file.agent,
    scope: file.scope,
  };
  if (raw.line !== undefined) finding.line = raw.line;
  if (raw.subject !== undefined) finding.subject = sanitize(raw.subject, 120);
  if (raw.evidence !== undefined && raw.evidence !== '') finding.evidence = raw.evidence;
  return finding;
}

const TEXT_KINDS: Readonly<Record<string, TextKind>> = { instructions: 'instructions', rules: 'rules', skill: 'skill', command: 'command', 'agent-def': 'agent-def' };

export interface FileAnalysis {
  findings: AgentFinding[];
  servers: McpServer[];
}

/** Run every per-file check on one discovered file. */
export function analyzeFile(file: DiscoveredFile): FileAnalysis {
  const raw: RawFinding[] = [];
  const servers: McpServer[] = [];
  const unreadable = (why: string): void => {
    raw.push({ ruleId: 'cfg.unreadable', evidence: sanitize(why, 140) });
  };

  if (file.problem !== undefined) {
    unreadable(file.problem === 'too-large' ? MSG.fileTooLarge(file.size) : file.problem === 'binary' ? MSG.fileNotText : MSG.fileUnreadable);
    return { findings: raw.map((r) => makeFinding(file, r)), servers };
  }

  const textKind = TEXT_KINDS[file.kind];

  if (file.format === 'json' || file.format === 'toml') {
    let doc: JsonObject | null = null;
    try {
      doc = file.format === 'json' ? parseJsoncObject(file.text) : parseToml(file.text);
    } catch (err) {
      unreadable(MSG.fileInvalid(file.format.toUpperCase(), err instanceof Error ? err.message : 'parse error'));
    }
    if (doc !== null) {
      if (file.kind !== 'package-json') {
        for (const server of extractServers(file, doc)) {
          servers.push(server);
          raw.push(...checkServer(server));
        }
      }
      if (file.kind === 'settings') {
        if (file.agent === 'claude-code') checkClaudeSettings(file, doc, raw);
        else if (file.agent === 'gemini-cli') checkGeminiSettings(file, doc, raw);
        else if (file.agent === 'codex-cli') checkCodexConfig(file, doc, raw);
        else if (file.agent === 'vscode') checkVscodeSettings(file, doc, raw);
        else if (file.agent === 'cursor') checkCursorCliConfig(file, doc, raw);
      } else if (file.kind === 'hooks') {
        checkHooksFile(file, doc, raw);
      } else if (file.kind === 'package-json') {
        checkPackageJson(file, doc, raw);
      } else if (file.kind === 'command' && file.format === 'toml') {
        // Gemini CLI custom command: the prompt is instruction text
        const prompt = getString(doc, 'prompt') ?? '';
        for (const hit of scanText(prompt, { kind: 'command' })) raw.push(toRaw(hit, undefined));
        checkFrontMatter(file, null, prompt, raw);
      }
      // Fallback: secrets anywhere else in a config file (not in the large state file).
      if ((file.kind === 'settings' || file.kind === 'mcp' || file.kind === 'hooks') && !raw.some((r) => r.ruleId === 'secret.plaintext')) {
        const types = credentialTypes(file.text.slice(0, 100_000));
        if (types.length > 0) raw.push({ ruleId: 'secret.plaintext', evidence: `${types.join(', ')} (value hidden)` });
      }
    }
  } else if (textKind !== undefined) {
    const fm = splitFrontMatter(file.text);
    for (const hit of scanText(file.text, { kind: textKind })) raw.push(toRaw(hit, file.text));
    checkFrontMatter(file, fm.data, fm.body, raw);
    if (file.kind === 'agent-def' && fm.data !== null) {
      // sub-agents can bring their own MCP servers
      const inline = getObject(fm.data, 'mcpServers');
      if (inline !== undefined) {
        const holder = Object.create(null) as JsonObject;
        holder['mcpServers'] = inline;
        for (const server of extractServers(file, holder)) {
          servers.push(server);
          raw.push(...checkServer(server));
        }
      }
    }
    const types = credentialTypes(file.text.slice(0, 100_000), 'high');
    if (types.length > 0) raw.push({ ruleId: 'secret.plaintext', evidence: `${types.join(', ')} (value hidden)` });
  } else if (file.kind === 'script' || file.kind === 'shell-script') {
    checkScriptFile(file, raw);
  } else if (file.kind === 'ci-workflow') {
    checkWorkflow(file, raw);
  }

  return { findings: dedupe(raw).map((r) => makeFinding(file, r)), servers };
}

function toRaw(hit: { ruleId: string; index: number; evidence: string; note?: string; severity?: RiskLevel }, text: string | undefined): RawFinding {
  const raw: RawFinding = { ruleId: hit.ruleId, evidence: hit.evidence };
  if (text !== undefined) raw.line = lineAt(text, hit.index);
  if (hit.note !== undefined) raw.note = hit.note;
  if (hit.severity !== undefined) raw.severity = hit.severity;
  return raw;
}

function dedupe(raw: RawFinding[]): RawFinding[] {
  const seen = new Set<string>();
  const out: RawFinding[] = [];
  for (const r of raw) {
    const key = `${r.ruleId}|${r.subject ?? ''}|${r.line ?? ''}|${r.evidence ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(r);
    if (out.length >= 500) break;
  }
  return out;
}

export function summarize(files: number, servers: number, findings: readonly AgentFinding[]): ScanSummary {
  const bySeverity: Record<RiskLevel, number> = { safe: 0, low: 0, medium: 0, high: 0, critical: 0 };
  let level: RiskLevel = 'safe';
  for (const f of findings) {
    bySeverity[f.severity] += 1;
    level = maxLevel(level, f.severity);
  }
  return { files, servers, findings: findings.length, bySeverity, level };
}

export function sortFindings(findings: AgentFinding[]): AgentFinding[] {
  return findings.sort((a, b) => compareLevels(b.severity, a.severity) || a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0) || a.ruleId.localeCompare(b.ruleId));
}

/** Check lifecycle scripts of installed dependencies (node_modules), one level, bounded. */
function scanDependencies(loc: Locations, findings: AgentFinding[], notes: string[]): number {
  if (loc.project === null) return 0;
  let checked = 0;
  for (const abs of dependencyPackageFiles(loc.project, (dir) => listDir(dir))) {
    const read = readTextCapped(abs, 1024 * 1024);
    if (!read.ok) continue;
    if (!/"(?:pre|post)?(?:install|uninstall|pack)"|"prepare"|"prepublish/.test(read.text)) continue;
    let doc: JsonObject;
    try {
      doc = parseJsoncObject(read.text);
    } catch {
      continue;
    }
    if (!hasLifecycleScripts(doc)) continue;
    checked += 1;
    const file: DiscoveredFile = { abs, display: displayPath(abs, loc), key: '', agent: 'project-code', scope: 'project', kind: 'package-json', format: 'json', spec: 'code.dependency', volatile: true, verified: true, size: read.size, sha256: read.sha256, text: read.text };
    const raw: RawFinding[] = [];
    checkPackageJson(file, doc, raw);
    for (const r of raw) if (r.ruleId.startsWith('aicli.lifecycle.')) findings.push(makeFinding(file, r));
  }
  notes.push(MSG.noteDepsChecked(checked));
  return checked;
}

/** Scan with locations that were already resolved. */
export function scanLocations(loc: Locations, options: { includeCode?: boolean | undefined; deps?: boolean | undefined } = {}): ScanResult {
  const files = discover(loc, { includeCode: options.includeCode !== false });
  const findings: AgentFinding[] = [];
  const servers: McpServer[] = [];
  const notes: string[] = [];
  const byKey = new Map<string, DiscoveredFile>();
  for (const file of files) {
    byKey.set(file.key, file);
    const result = analyzeFile(file);
    findings.push(...result.findings);
    servers.push(...result.servers);
  }
  if (loc.home !== null && loc.project !== null) {
    for (const { server, finding } of checkProjectServers(servers)) {
      const file = byKey.get(server.fileKey);
      if (file !== undefined) findings.push(makeFinding(file, finding));
    }
  } else if (loc.project !== null && servers.some((s) => s.scope === 'project')) {
    notes.push(MSG.noteNoComparison);
  }
  if (options.deps === true) scanDependencies(loc, findings, notes);
  if (loc.home === null) notes.push(MSG.noteNoHome);
  if (loc.project === null) notes.push(MSG.noteNoProject);
  notes.push(MSG.noteStaticLimit);
  const sorted = sortFindings(findings);
  return {
    tool: PRODUCT_NAME,
    version: VERSION,
    engineVersion: engine().ENGINE_VERSION,
    home: loc.home === null ? null : '~',
    project: loc.project === null ? null : '.',
    files,
    servers,
    findings: sorted,
    summary: summarize(files.length, servers.length, sorted),
    notes,
  };
}

export function scan(options: ScanOptions = {}): ScanResult {
  return scanLocations(resolveLocations(options), options);
}
