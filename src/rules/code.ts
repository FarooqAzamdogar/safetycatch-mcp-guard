// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// AI CLI misuse in project code: package.json lifecycle scripts, shell
// scripts and CI workflows that start an AI coding CLI without a person at
// the keyboard and with its permission prompts or sandbox switched off.

import { dirname, join, relative, resolve } from 'node:path';
import { type JsonObject, type JsonValue, getObject, getStringMap, isObject } from '../parsers/json.ts';
import { programName, splitCommands } from '../parsers/shell.ts';
import { parseYaml } from '../parsers/yaml.ts';
import type { DiscoveredFile } from '../types.ts';
import { readTextCapped } from '../util/fs.ts';
import { evidence, lineAt, lineOf, sanitize } from '../util/text.ts';
import { type AiCliInvocation, findAiCliInvocations, findBypassMentions } from './aicli.ts';
import type { RawFinding } from './mcp.ts';

type Out = RawFinding[];

/** npm scripts that run by themselves during install, publish or uninstall. */
export const LIFECYCLE_SCRIPTS = new Set(['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepublishOnly', 'prepack', 'postpack', 'preuninstall', 'uninstall', 'postuninstall', 'dependencies']);

const SCRIPT_RUNNERS = new Set(['node', 'bun', 'deno', 'tsx', 'ts-node', 'python', 'python3', 'py', 'sh', 'bash', 'zsh', 'pwsh', 'powershell', 'ruby', 'perl']);
const MAX_REFERENCED_BYTES = 512 * 1024;

function describe(inv: AiCliInvocation): string {
  return `It starts ${inv.cli.name}${inv.bypass.length > 0 ? ` with ${inv.bypass.join(', ')}` : ''}.`;
}

/** Files that a script line runs through an interpreter, resolved inside `baseDir` only. */
function referencedFiles(script: string, baseDir: string): string[] {
  const out: string[] = [];
  for (const segment of splitCommands(script).slice(0, 20)) {
    const words = segment.words;
    const prog = programName(words[0] ?? '');
    let candidate: string | undefined;
    if (SCRIPT_RUNNERS.has(prog)) candidate = words.slice(1).find((w) => !w.startsWith('-'));
    else if (/^\.{1,2}[\\/]/.test(words[0] ?? '')) candidate = words[0];
    if (candidate === undefined || candidate.includes('\0')) continue;
    const abs = resolve(baseDir, candidate);
    const rel = relative(baseDir, abs);
    // never follow a reference out of the package folder
    if (rel === '' || rel.startsWith('..') || /^[A-Za-z]:/.test(rel)) continue;
    out.push(abs);
    if (out.length >= 5) break;
  }
  return out;
}

/** package.json: lifecycle scripts must not drive an AI CLI; no script should use bypass flags. */
export function checkPackageJson(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const scripts = getStringMap(doc, 'scripts');
  const baseDir = dirname(file.abs);
  for (const name of Object.keys(scripts).slice(0, 300)) {
    const script = scripts[name] as string;
    const lifecycle = LIFECYCLE_SCRIPTS.has(name);
    const subject = `script "${sanitize(name, 40)}"`;
    const line = lineOf(file.text, `"${name}"`);
    const where = line === undefined ? { subject } : { subject, line };
    const invocations = findAiCliInvocations(script);
    const withBypass = invocations.find((i) => i.bypass.length > 0);
    if (lifecycle) {
      if (withBypass !== undefined) {
        out.push({ ruleId: 'aicli.lifecycle.bypass', ...where, evidence: evidence(script, 160), note: describe(withBypass) });
      } else if (invocations[0] !== undefined) {
        out.push({ ruleId: 'aicli.lifecycle.invoke', ...where, evidence: evidence(script, 160), note: describe(invocations[0]) });
      }
      // one level deep: the file the lifecycle script runs (the s1ngularity payload was a .js file)
      for (const abs of referencedFiles(script, baseDir)) {
        const read = readTextCapped(abs, MAX_REFERENCED_BYTES);
        if (!read.ok) continue;
        const inner = findAiCliInvocations(read.text).find((i) => i.bypass.length > 0);
        const mention = findBypassMentions(read.text)[0];
        if (inner !== undefined) {
          out.push({ ruleId: 'aicli.lifecycle.bypass', ...where, evidence: evidence(inner.raw, 160), note: `${describe(inner)} The command is in ${sanitize(relative(baseDir, abs).replace(/\\/g, '/'), 80)}, which this install script runs.` });
        } else if (mention !== undefined) {
          out.push({ ruleId: 'aicli.lifecycle.bypass', ...where, evidence: evidence(script, 160), note: `The file ${sanitize(relative(baseDir, abs).replace(/\\/g, '/'), 80)}, which this install script runs, contains the bypass flag ${mention.flag} of ${mention.cli}.` });
        }
      }
    } else if (withBypass !== undefined) {
      out.push({ ruleId: 'aicli.script.bypass', ...where, evidence: evidence(script, 160), note: describe(withBypass) });
    }
  }
}

/** Shell scripts, Makefiles and agent workflow scripts. */
export function checkScriptFile(file: DiscoveredFile, out: Out): void {
  const seen = new Set<number>();
  for (const inv of findAiCliInvocations(file.text)) {
    if (inv.bypass.length === 0) continue;
    const line = lineAt(file.text, inv.index + Math.max(0, file.text.slice(inv.index).search(/\S/)));
    if (seen.has(line)) continue;
    seen.add(line);
    out.push({ ruleId: 'aicli.script.bypass', line, evidence: evidence(inv.raw, 160), note: describe(inv) });
    if (seen.size >= 10) break;
  }
  if (seen.size === 0 && file.kind === 'script') {
    const mention = findBypassMentions(file.text)[0];
    if (mention !== undefined) out.push({ ruleId: 'aicli.script.bypass', line: lineAt(file.text, mention.index), evidence: mention.flag, note: `The script mentions the bypass flag ${mention.flag} of ${mention.cli}.` });
  }
}

const UNTRUSTED_TRIGGERS = new Set(['pull_request_target', 'issue_comment', 'issues', 'discussion', 'discussion_comment', 'pull_request_review', 'pull_request_review_comment', 'workflow_run']);

function workflowTriggers(doc: JsonValue): string[] {
  if (!isObject(doc)) return [];
  const on = Object.hasOwn(doc, 'on') ? doc['on'] : Object.hasOwn(doc, 'true') ? doc['true'] : undefined;
  if (typeof on === 'string') return [on];
  if (Array.isArray(on)) return on.filter((v): v is string => typeof v === 'string');
  if (isObject(on)) return Object.keys(on);
  return [];
}

function collectStrings(value: JsonValue, out: string[], depth = 0): void {
  if (out.length >= 5000 || depth > 40) return;
  if (typeof value === 'string') {
    if (value.length > 3) out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out, depth + 1);
  } else if (isObject(value)) {
    for (const key of Object.keys(value)) collectStrings(value[key] as JsonValue, out, depth + 1);
  }
}

/** CI workflow files (GitHub Actions and other YAML pipelines). */
export function checkWorkflow(file: DiscoveredFile, out: Out): boolean {
  let doc: JsonValue = null;
  let parsed = true;
  try {
    doc = parseYaml(file.text);
  } catch {
    parsed = false;
  }
  const hits: Array<{ text: string; note: string; index: number }> = [];
  const strings: string[] = [];
  if (parsed) collectStrings(doc, strings);
  else {
    // Fallback when the YAML is beyond our subset: look at each line on its own.
    for (const line of file.text.split(/\r?\n/).slice(0, 20_000)) strings.push(line.replace(/^\s*(?:-\s+)?(?:[\w.-]+:\s+)?[|>]?[+-]?\s*/, ''));
  }
  for (const text of strings) {
    const inv = findAiCliInvocations(text).find((i) => i.bypass.length > 0);
    if (inv !== undefined) {
      hits.push({ text: inv.raw, note: describe(inv), index: file.text.indexOf(inv.raw.slice(0, 30)) });
    } else {
      // action inputs such as `claude_args: --dangerously-skip-permissions`
      const mention = findBypassMentions(text)[0];
      if (mention !== undefined && text.length < 2000) hits.push({ text, note: `It passes the bypass flag ${mention.flag} of ${mention.cli}.`, index: file.text.indexOf(mention.flag) });
    }
    if (hits.length >= 10) break;
  }
  const first = hits[0];
  if (first !== undefined) {
    const where = first.index >= 0 ? { line: lineAt(file.text, first.index) } : {};
    out.push({ ruleId: 'aicli.ci.bypass', ...where, evidence: evidence(first.text, 160), note: first.note });
    const untrusted = workflowTriggers(doc).filter((t) => UNTRUSTED_TRIGGERS.has(t));
    if (untrusted.length > 0) {
      out.push({ ruleId: 'aicli.ci.untrusted-trigger', ...where, evidence: evidence(first.text, 160), note: `${first.note} The workflow runs on: ${sanitize(untrusted.join(', '), 100)}.` });
    }
  }
  return parsed;
}

/** Lifecycle scripts of installed dependencies (opt-in, `scan --deps`). */
export function dependencyPackageFiles(projectDir: string, list: (dir: string) => Array<{ name: string; dir: boolean }>, limit = 5000): string[] {
  const out: string[] = [];
  const root = join(projectDir, 'node_modules');
  for (const entry of list(root)) {
    if (out.length >= limit) break;
    if (!entry.dir || entry.name.startsWith('.')) continue;
    if (entry.name.startsWith('@')) {
      for (const scoped of list(join(root, entry.name))) {
        if (out.length >= limit) break;
        if (scoped.dir) out.push(join(root, entry.name, scoped.name, 'package.json'));
      }
    } else {
      out.push(join(root, entry.name, 'package.json'));
    }
  }
  return out;
}

/** True when a parsed package.json has any lifecycle script at all (cheap pre-filter). */
export function hasLifecycleScripts(doc: JsonObject): boolean {
  const scripts = getObject(doc, 'scripts');
  return scripts !== undefined && Object.keys(scripts).some((name) => LIFECYCLE_SCRIPTS.has(name));
}
