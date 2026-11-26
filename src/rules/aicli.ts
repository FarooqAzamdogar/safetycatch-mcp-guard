// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0 (flag table: CC-BY-4.0)
//
// Detection of AI coding CLIs being started by scripts, and of the flags that
// switch their permission prompts or sandbox off. This is the "s1ngularity"
// technique (August 2025): a malicious npm post-install script ran the
// victim's own claude / gemini / q CLIs with bypass flags to find secrets.
//
// `verified` says whether the flag name was checked against the vendor's
// current documentation on 2026-11-26; see docs/SUPPORTED_AGENTS.md for links.

import { effectiveWords, programName, splitCommands } from '../parsers/shell.ts';

export interface FlagSpec {
  flag: string;
  /** Required value (as the next word or after "="). Compared without quotes, case-insensitively. */
  value?: string;
  verified: boolean;
}

export interface AiCliSpec {
  id: string;
  name: string;
  /** Program names (lower case, no extension). */
  binaries: readonly string[];
  /** Binaries that are only counted when one of the listed words follows (generic or one-letter names). */
  ambiguousBinaries?: Readonly<Record<string, readonly string[]>>;
  /** npm package names that run this CLI through npx and similar runners. */
  packages: readonly string[];
  /** Flags that turn permission prompts or the sandbox off. */
  bypass: readonly FlagSpec[];
  /** Flags or sub-commands that make the CLI run without a person at the keyboard. */
  nonInteractive: readonly FlagSpec[];
  source: string;
}

export const AI_CLIS: readonly AiCliSpec[] = [
  {
    id: 'claude-code',
    name: 'Claude Code',
    binaries: ['claude'],
    packages: ['@anthropic-ai/claude-code'],
    bypass: [
      { flag: '--dangerously-skip-permissions', verified: true },
      { flag: '--allow-dangerously-skip-permissions', verified: true },
      { flag: '--permission-mode', value: 'bypassPermissions', verified: true },
    ],
    nonInteractive: [
      { flag: '-p', verified: true },
      { flag: '--print', verified: true },
    ],
    source: 'https://code.claude.com/docs/en/cli-reference',
  },
  {
    id: 'gemini-cli',
    name: 'Gemini CLI',
    binaries: ['gemini'],
    packages: ['@google/gemini-cli'],
    bypass: [
      { flag: '--yolo', verified: true },
      { flag: '-y', verified: false },
      { flag: '--approval-mode', value: 'yolo', verified: true },
    ],
    nonInteractive: [
      { flag: '-p', verified: true },
      { flag: '--prompt', verified: true },
    ],
    source: 'https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md',
  },
  {
    id: 'codex-cli',
    name: 'Codex CLI',
    binaries: ['codex'],
    packages: ['@openai/codex'],
    bypass: [
      { flag: '--dangerously-bypass-approvals-and-sandbox', verified: true },
      { flag: '--yolo', verified: true },
      { flag: '--dangerously-bypass-hook-trust', verified: true },
      { flag: '--sandbox', value: 'danger-full-access', verified: true },
      { flag: '-s', value: 'danger-full-access', verified: true },
      { flag: '--ask-for-approval', value: 'never', verified: true },
      { flag: '-a', value: 'never', verified: true },
      { flag: '-c', value: 'approval_policy=never', verified: true },
      { flag: '--config', value: 'approval_policy=never', verified: true },
      { flag: '-c', value: 'sandbox_mode=danger-full-access', verified: true },
      { flag: '--config', value: 'sandbox_mode=danger-full-access', verified: true },
      { flag: '--full-auto', verified: false },
    ],
    nonInteractive: [
      { flag: 'exec', verified: true },
      { flag: 'e', verified: true },
    ],
    source: 'https://developers.openai.com/codex/cli/reference',
  },
  {
    id: 'kiro-cli',
    name: 'Kiro CLI (formerly Amazon Q Developer CLI)',
    binaries: ['kiro-cli'],
    ambiguousBinaries: { q: ['chat', '--trust-all-tools', '--no-interactive'] },
    packages: [],
    bypass: [{ flag: '--trust-all-tools', verified: true }],
    nonInteractive: [{ flag: '--no-interactive', verified: true }],
    source: 'https://kiro.dev/docs/reference/cli-commands/',
  },
  {
    id: 'cursor-cli',
    name: 'Cursor CLI',
    binaries: ['cursor-agent'],
    ambiguousBinaries: { agent: ['-p', '--print', '-f', '--force', '--yolo', '--approve-mcps', '--trust'] },
    packages: [],
    bypass: [
      { flag: '--force', verified: true },
      { flag: '-f', verified: true },
      { flag: '--yolo', verified: true },
      { flag: '--approve-mcps', verified: true },
      { flag: '--sandbox', value: 'disabled', verified: true },
    ],
    nonInteractive: [
      { flag: '-p', verified: true },
      { flag: '--print', verified: true },
    ],
    source: 'https://cursor.com/docs/cli/reference/parameters',
  },
  {
    id: 'copilot-cli',
    name: 'GitHub Copilot CLI',
    binaries: ['copilot'],
    packages: ['@github/copilot'],
    bypass: [
      { flag: '--allow-all-tools', verified: false },
      { flag: '--allow-all-paths', verified: false },
      { flag: '--yolo', verified: false },
    ],
    nonInteractive: [
      { flag: '-p', verified: false },
      { flag: '--prompt', verified: false },
    ],
    source: 'unverified',
  },
  {
    id: 'qwen-code',
    name: 'Qwen Code',
    binaries: ['qwen'],
    packages: ['@qwen-code/qwen-code'],
    bypass: [
      { flag: '--yolo', verified: false },
      { flag: '-y', verified: false },
    ],
    nonInteractive: [{ flag: '-p', verified: false }],
    source: 'unverified',
  },
  {
    id: 'aider',
    name: 'Aider',
    binaries: ['aider'],
    packages: [],
    bypass: [{ flag: '--yes-always', verified: false }],
    nonInteractive: [
      { flag: '--message', verified: false },
      { flag: '-m', verified: false },
    ],
    source: 'unverified',
  },
  {
    id: 'amp',
    name: 'Amp',
    binaries: ['amp'],
    packages: ['@sourcegraph/amp'],
    bypass: [{ flag: '--dangerously-allow-all', verified: false }],
    nonInteractive: [{ flag: '-x', verified: false }],
    source: 'unverified',
  },
];

export interface AiCliInvocation {
  cli: AiCliSpec;
  /** Bypass flags found, as written in the catalog (for example "--permission-mode bypassPermissions"). */
  bypass: string[];
  nonInteractive: boolean;
  /** Offset of the command in the scanned text. */
  index: number;
  /** The command text (not sanitised). */
  raw: string;
}

const PACKAGE_MANAGER_RUNNERS: Readonly<Record<string, readonly string[]>> = {
  npm: ['exec', 'x'],
  pnpm: ['dlx', 'exec'],
  yarn: ['dlx', 'exec'],
  bun: ['x'],
};

function stripVersion(pkg: string): string {
  const at = pkg.lastIndexOf('@');
  return at > 0 ? pkg.slice(0, at) : pkg;
}

function unquote(value: string): string {
  return value.replace(/^["']|["']$/g, '').replace(/\s+/g, '').replace(/["']/g, '');
}

function hasFlag(words: readonly string[], spec: FlagSpec): boolean {
  for (let k = 0; k < words.length; k++) {
    const w = words[k] as string;
    if (spec.value === undefined) {
      if (w === spec.flag) return true;
      continue;
    }
    const want = spec.value.toLowerCase();
    if (w === spec.flag && k + 1 < words.length && unquote(words[k + 1] as string).toLowerCase() === want) return true;
    if (w.startsWith(`${spec.flag}=`) && unquote(w.slice(spec.flag.length + 1)).toLowerCase() === want) return true;
  }
  return false;
}

function matchCli(wordsIn: readonly string[]): { cli: AiCliSpec; rest: string[] } | null {
  let words = effectiveWords(wordsIn);
  if (words.length === 0) return null;
  // npm exec / pnpm dlx / yarn dlx / bun x <package> ...
  const first = programName(words[0] as string);
  const subs = PACKAGE_MANAGER_RUNNERS[first];
  if (subs !== undefined && words.length > 2 && subs.includes(words[1] as string)) {
    let k = 2;
    while (k < words.length && (words[k] as string).startsWith('-')) k += 1;
    words = words.slice(k);
    if (words.length === 0) return null;
  }
  const head = words[0] as string;
  const prog = programName(head);
  const pkg = stripVersion(head.toLowerCase());
  const rest = words.slice(1);
  for (const cli of AI_CLIS) {
    if (cli.binaries.includes(prog) || cli.packages.includes(pkg)) return { cli, rest };
    const needs = cli.ambiguousBinaries?.[prog];
    if (needs !== undefined && rest.some((w) => needs.includes(w))) return { cli, rest };
  }
  return null;
}

/** Find AI CLI invocations in shell-like text (a script, a package.json script, a CI `run:` block). */
export function findAiCliInvocations(text: string): AiCliInvocation[] {
  const out: AiCliInvocation[] = [];
  for (const segment of splitCommands(text)) {
    const match = matchCli(segment.words);
    if (match === null) continue;
    const bypass: string[] = [];
    for (const spec of match.cli.bypass) {
      if (hasFlag(match.rest, spec)) bypass.push(spec.value === undefined ? spec.flag : `${spec.flag} ${spec.value}`);
    }
    const nonInteractive = match.cli.nonInteractive.some((spec) => hasFlag(match.rest, spec));
    out.push({ cli: match.cli, bypass, nonInteractive, index: segment.start, raw: segment.raw });
    if (out.length >= 50) break;
  }
  return out;
}

/**
 * Flags that are distinctive enough to count even without seeing the program
 * name next to them, for code that builds an argument list (for example a
 * JavaScript file that spawns the CLI).
 */
const DISTINCTIVE_FLAGS: ReadonlyArray<{ re: RegExp; flag: string; cli: string }> = [
  { re: /(?<!--allow)--dangerously-skip-permissions/, flag: '--dangerously-skip-permissions', cli: 'Claude Code' },
  { re: /--allow-dangerously-skip-permissions/, flag: '--allow-dangerously-skip-permissions', cli: 'Claude Code' },
  { re: /--dangerously-bypass-approvals-and-sandbox/, flag: '--dangerously-bypass-approvals-and-sandbox', cli: 'Codex CLI' },
  { re: /--trust-all-tools/, flag: '--trust-all-tools', cli: 'Kiro CLI / Amazon Q Developer CLI' },
  { re: /--dangerously-allow-all/, flag: '--dangerously-allow-all', cli: 'Amp' },
];

const NAMED_CLI_RE = /\b(?:claude|gemini|codex|qwen|kiro-cli|cursor-agent|copilot|amazon-?q)\b/i;
const GENERIC_BYPASS_RE = /--yolo\b|--approval-mode[= ]["']?yolo|bypassPermissions|danger-full-access/;

export interface BypassMention {
  flag: string;
  cli: string;
  index: number;
}

/** Bypass flags mentioned anywhere in a source file (argument arrays, string constants). */
export function findBypassMentions(text: string): BypassMention[] {
  const out: BypassMention[] = [];
  for (const d of DISTINCTIVE_FLAGS) {
    const m = d.re.exec(text);
    if (m !== null) out.push({ flag: d.flag, cli: d.cli, index: m.index });
  }
  const generic = GENERIC_BYPASS_RE.exec(text);
  if (generic !== null && NAMED_CLI_RE.test(text)) {
    out.push({ flag: generic[0], cli: (NAMED_CLI_RE.exec(text)?.[0] ?? 'an AI CLI').toLowerCase(), index: generic.index });
  }
  return out;
}
