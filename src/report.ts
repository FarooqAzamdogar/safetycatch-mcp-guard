// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Output: plain text (readable without colour), JSON and SARIF 2.1.0.
// Nothing here prints absolute paths or file contents; evidence strings were
// already sanitised and redacted when the findings were made.

import { AGENT_NAMES } from './agents/registry.ts';
import { MSG } from './messages.ts';
import { INFO_URL, PRODUCT_NAME, VERSION } from './product.ts';
import { RULES } from './rules/catalog.ts';
import type { Change } from './seal.ts';
import type { AgentFinding, RiskLevel, ScanResult } from './types.ts';
import { plural } from './util/text.ts';

const LABEL: Readonly<Record<RiskLevel, string>> = { safe: 'SAFE', low: 'LOW', medium: 'MEDIUM', high: 'HIGH', critical: 'CRITICAL' };

function wrap(text: string, width: number, indent: string): string {
  const words = text.split(/\s+/).filter((w) => w !== '');
  const lines: string[] = [];
  let line = '';
  for (const word of words) {
    if (line !== '' && line.length + 1 + word.length > width) {
      lines.push(line);
      line = word;
    } else {
      line = line === '' ? word : `${line} ${word}`;
    }
  }
  if (line !== '') lines.push(line);
  return lines.join(`\n${indent}`);
}

export function findingText(f: AgentFinding): string {
  const where = `${f.file}${f.line !== undefined ? `:${f.line}` : ''}`;
  const lines = [`[${LABEL[f.severity]}] ${f.title}${f.subject !== undefined ? ` - ${f.subject}` : ''}`, `  ${MSG.labelFile}: ${where}  (${AGENT_NAMES[f.agent]}, ${f.scope})`, `  ${MSG.labelWhat}: ${wrap(f.detail, 92, '        ')}`];
  if (f.evidence !== undefined) lines.push(`  ${MSG.labelSeen}: ${wrap(f.evidence, 92, '        ')}`);
  lines.push(`  ${MSG.labelFix}:  ${wrap(f.fix, 92, '        ')}`, `  ${MSG.labelRule}: ${f.ruleId}`);
  return lines.join('\n');
}

export function summaryLine(result: ScanResult): string {
  const s = result.summary.bySeverity;
  return `${MSG.summary}: ${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low`;
}

export function scanText(result: ScanResult, verbose = false): string {
  const out: string[] = [MSG.scanTitle, MSG.scanned(result.summary.files, result.summary.servers)];
  const byAgent = new Map<string, number>();
  for (const f of result.files) byAgent.set(AGENT_NAMES[f.agent], (byAgent.get(AGENT_NAMES[f.agent]) ?? 0) + 1);
  if (byAgent.size > 0) out.push(`  ${[...byAgent].map(([name, n]) => `${name}: ${n}`).join(', ')}`);
  if (verbose && result.files.length > 0) {
    out.push('', `${MSG.filesHeader}:`);
    for (const f of result.files) out.push(`  ${f.display}  (${AGENT_NAMES[f.agent]}, ${f.kind}${f.verified ? '' : `, ${MSG.unverifiedLocation}`})`);
  }
  out.push('');
  if (result.files.length === 0) out.push(MSG.noFiles, '');
  if (result.findings.length === 0) out.push(MSG.nothingFound, '');
  for (const f of result.findings) out.push(findingText(f), '');
  out.push(summaryLine(result));
  if (result.notes.length > 0) {
    out.push(`${MSG.notes}:`);
    for (const note of result.notes) out.push(`  - ${note}`);
  }
  return `${out.join('\n')}\n`;
}

/** JSON view of a scan: no absolute paths and no file contents. */
export function scanJson(result: ScanResult): Record<string, unknown> {
  return {
    tool: result.tool,
    version: result.version,
    engineVersion: result.engineVersion,
    home: result.home,
    project: result.project,
    summary: result.summary,
    findings: result.findings,
    files: result.files.map((f) => ({ path: f.display, agent: f.agent, scope: f.scope, kind: f.kind, size: f.size, sha256: f.sha256, verified: f.verified, ...(f.problem !== undefined ? { problem: f.problem } : {}) })),
    servers: result.servers.map((s) => ({ name: s.name, agent: s.agent, scope: s.scope, file: s.file, transport: s.transport, disabled: s.disabled, ...(s.context !== undefined ? { context: s.context } : {}) })),
    notes: result.notes,
  };
}

const SARIF_LEVEL: Readonly<Record<RiskLevel, 'error' | 'warning' | 'note' | 'none'>> = { critical: 'error', high: 'error', medium: 'warning', low: 'note', safe: 'none' };
const SECURITY_SEVERITY: Readonly<Record<RiskLevel, string>> = { critical: '9.5', high: '8.0', medium: '5.5', low: '2.0', safe: '0.0' };

function sarifUri(display: string): { uri: string; uriBaseId?: string } {
  if (display.startsWith('./')) return { uri: encodeURI(display.slice(2)), uriBaseId: 'PROJECTROOT' };
  if (display.startsWith('~/')) return { uri: encodeURI(display.slice(2)), uriBaseId: 'HOME' };
  return { uri: encodeURI(display) };
}

/** SARIF 2.1.0 log for code-scanning tools. */
export function scanSarif(result: ScanResult): Record<string, unknown> {
  const ruleIndex = new Map<string, number>();
  const rules = RULES.filter((r) => r.surfaces.includes('scan') || r.surfaces.includes('probe')).map((r, i) => {
    ruleIndex.set(r.id, i);
    return {
      id: r.id,
      name: r.id,
      shortDescription: { text: r.title },
      fullDescription: { text: r.explanation },
      help: { text: r.fix },
      helpUri: `${INFO_URL}/blob/main/docs/RULES.md`,
      defaultConfiguration: { level: SARIF_LEVEL[r.severity] },
      properties: { 'security-severity': SECURITY_SEVERITY[r.severity], tags: ['security', r.category] },
    };
  });
  const results = result.findings.map((f) => {
    const index = ruleIndex.get(f.ruleId);
    const message = `${f.title}${f.subject !== undefined ? ` (${f.subject})` : ''}. ${f.detail}${f.evidence !== undefined ? ` Seen: ${f.evidence}.` : ''} Fix: ${f.fix}`;
    return {
      ruleId: f.ruleId,
      ...(index !== undefined ? { ruleIndex: index } : {}),
      level: SARIF_LEVEL[f.severity],
      message: { text: message },
      locations: [{ physicalLocation: { artifactLocation: sarifUri(f.file), ...(f.line !== undefined ? { region: { startLine: f.line } } : {}) } }],
      partialFingerprints: { 'actionguard/v1': `${f.ruleId}:${f.file}:${f.subject ?? ''}` },
      properties: { severity: f.severity, agent: f.agent, scope: f.scope },
    };
  });
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: PRODUCT_NAME, version: VERSION, semanticVersion: VERSION, informationUri: INFO_URL, rules } },
        originalUriBaseIds: {
          PROJECTROOT: { description: { text: 'The scanned project folder.' } },
          HOME: { description: { text: "The scanned user's home folder (not included, for privacy)." } },
        },
        results,
        columnKind: 'utf16CodeUnits',
      },
    ],
  };
}

export function changesText(changes: readonly Change[]): string {
  if (changes.length === 0) return `${MSG.verifyOk}\n`;
  const order: Readonly<Record<RiskLevel, number>> = { critical: 0, high: 1, medium: 2, low: 3, safe: 4 };
  const sorted = [...changes].sort((a, b) => order[a.severity] - order[b.severity] || a.file.localeCompare(b.file));
  const lines = [MSG.verifyChanged(changes.length)];
  for (const c of sorted) lines.push(`  [${LABEL[c.severity]}] ${c.message}`);
  lines.push('', MSG.verifyNextStep);
  return `${lines.join('\n')}\n`;
}

export function rulesText(): string {
  const lines = [`${plural(RULES.length, 'rule')}:`];
  for (const r of RULES) lines.push(`  ${r.id.padEnd(34)} ${LABEL[r.severity].padEnd(8)} ${r.title}`);
  return `${lines.join('\n')}\n`;
}
