// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Find agent configuration and instruction files. Read-only: files are read
// with a size cap, hashed, and never executed or changed.

import { homedir } from 'node:os';
import { isAbsolute, join, relative, resolve } from 'node:path';
import type { DiscoveredFile } from '../types.ts';
import { type DirEntry, expandPattern, isDirectory, MAX_FILE_BYTES, readTextCapped, type WalkBudget } from '../util/fs.ts';
import { CODE_SPECS, FILE_SPECS, type FileSpec } from './registry.ts';

export interface Locations {
  /** Home folder to scan, or null to skip user-level files. */
  home: string | null;
  /** Project folder to scan, or null to skip project files. */
  project: string | null;
  /** True when the home folder was given explicitly (flag or SAFETYCATCH_AGENT_HOME). Environment overrides are then ignored. */
  homeOverridden: boolean;
  platform: NodeJS.Platform;
  env: Readonly<Record<string, string | undefined>>;
}

export interface LocationOptions {
  home?: string | undefined;
  project?: string | undefined;
  noHome?: boolean | undefined;
  noProject?: boolean | undefined;
  platform?: NodeJS.Platform | undefined;
  env?: Readonly<Record<string, string | undefined>> | undefined;
  cwd?: string | undefined;
}

/** Work out which folders to scan from flags, environment and defaults. */
export function resolveLocations(options: LocationOptions = {}): Locations {
  const env = options.env ?? process.env;
  const cwd = options.cwd ?? process.cwd();
  const explicitHome = options.home ?? (env['SAFETYCATCH_AGENT_HOME'] !== undefined && env['SAFETYCATCH_AGENT_HOME'] !== '' ? env['SAFETYCATCH_AGENT_HOME'] : undefined);
  const home = options.noHome === true ? null : resolve(cwd, explicitHome ?? homedir());
  let project: string | null = options.noProject === true ? null : resolve(cwd, options.project ?? cwd);
  // Scanning the home folder "as a project" would mislabel personal files as repository files.
  if (project !== null && options.project === undefined && home !== null && samePath(project, home)) project = null;
  return { home, project, homeOverridden: explicitHome !== undefined, platform: options.platform ?? process.platform, env };
}

function samePath(a: string, b: string): boolean {
  const norm = (p: string): string => resolve(p).replace(/[\\/]+$/, '');
  return process.platform === 'win32' ? norm(a).toLowerCase() === norm(b).toLowerCase() : norm(a) === norm(b);
}

/** The per-user application data folder for a platform. */
export function appDataDir(loc: Locations): string | null {
  if (loc.home === null) return null;
  if (loc.platform === 'win32') {
    const fromEnv = loc.env['APPDATA'];
    return !loc.homeOverridden && fromEnv !== undefined && fromEnv !== '' ? fromEnv : join(loc.home, 'AppData', 'Roaming');
  }
  if (loc.platform === 'darwin') return join(loc.home, 'Library', 'Application Support');
  const xdg = loc.env['XDG_CONFIG_HOME'];
  return !loc.homeOverridden && xdg !== undefined && xdg !== '' && isAbsolute(xdg) ? xdg : join(loc.home, '.config');
}

function toPosix(p: string): string {
  return p.replace(/\\/g, '/');
}

/** Path for people: `./x` inside the project, `~/x` inside the home folder, otherwise the absolute path. */
export function displayPath(abs: string, loc: Pick<Locations, 'home' | 'project'>): string {
  for (const [root, prefix] of [
    [loc.project, './'],
    [loc.home, '~/'],
  ] as const) {
    if (root === null) continue;
    const rel = relative(root, abs);
    if (rel !== '' && !rel.startsWith('..') && !isAbsolute(rel)) return prefix + toPosix(rel);
  }
  return toPosix(abs);
}

interface Root {
  dir: string;
  /** Pattern relative to `dir`. */
  pattern: string;
  /** Prefix of the stable key. */
  keyPrefix: string;
  /** Logical path prefix that was replaced by `dir` (for environment overrides). */
  logicalPrefix: string;
}

function rootFor(spec: FileSpec, loc: Locations): Root | null {
  if (spec.base === 'project') return loc.project === null ? null : { dir: loc.project, pattern: spec.pattern, keyPrefix: 'project:', logicalPrefix: '' };
  if (spec.base === 'appdata') {
    const dir = appDataDir(loc);
    return dir === null ? null : { dir, pattern: spec.pattern, keyPrefix: 'appdata:', logicalPrefix: '' };
  }
  if (loc.home === null) return null;
  if (!loc.homeOverridden) {
    // Documented overrides: CLAUDE_CONFIG_DIR moves ~/.claude and ~/.claude.json, CODEX_HOME moves ~/.codex.
    const claudeDir = loc.env['CLAUDE_CONFIG_DIR'];
    if (spec.agent === 'claude-code' && claudeDir !== undefined && claudeDir !== '' && isAbsolute(claudeDir)) {
      if (spec.pattern.startsWith('.claude/')) return { dir: claudeDir, pattern: spec.pattern.slice('.claude/'.length), keyPrefix: 'home:', logicalPrefix: '.claude/' };
      if (spec.pattern === '.claude.json') return { dir: claudeDir, pattern: spec.pattern, keyPrefix: 'home:', logicalPrefix: '' };
    }
    const codexHome = loc.env['CODEX_HOME'];
    if (spec.agent === 'codex-cli' && codexHome !== undefined && codexHome !== '' && isAbsolute(codexHome) && spec.pattern.startsWith('.codex/')) {
      return { dir: codexHome, pattern: spec.pattern.slice('.codex/'.length), keyPrefix: 'home:', logicalPrefix: '.codex/' };
    }
  }
  return { dir: loc.home, pattern: spec.pattern, keyPrefix: 'home:', logicalPrefix: '' };
}

export interface DiscoverOptions {
  /** Also look at project code (package.json, scripts, CI workflows) for AI CLI misuse. Default true. */
  includeCode?: boolean;
}

/** Find and read every known agent file under the given locations. */
export function discover(loc: Locations, options: DiscoverOptions = {}): DiscoveredFile[] {
  const out: DiscoveredFile[] = [];
  const seen = new Set<string>();
  const cache = new Map<string, DirEntry[]>();
  const budgets = new Map<string, WalkBudget>();
  const specs = options.includeCode === false ? FILE_SPECS : [...FILE_SPECS, ...CODE_SPECS];

  for (const spec of specs) {
    const root = rootFor(spec, loc);
    if (root === null || !isDirectory(root.dir)) continue;
    let budget = budgets.get(root.dir);
    if (budget === undefined) {
      budget = { entries: 60_000, cache };
      budgets.set(root.dir, budget);
    }
    for (const rel of expandPattern(root.dir, root.pattern, budget, spec.maxDepth ?? 4)) {
      const abs = join(root.dir, rel);
      const id = process.platform === 'win32' ? abs.toLowerCase() : abs;
      if (seen.has(id)) continue;
      seen.add(id);
      const read = readTextCapped(abs, spec.maxBytes ?? MAX_FILE_BYTES);
      const file: DiscoveredFile = {
        abs,
        display: displayPath(abs, loc),
        key: root.keyPrefix + root.logicalPrefix + rel,
        agent: spec.agent,
        scope: spec.scope,
        kind: spec.kind,
        format: spec.format,
        spec: spec.id,
        volatile: spec.volatile === true,
        verified: spec.verified,
        size: read.size,
        sha256: read.ok ? read.sha256 : '',
        text: read.ok ? read.text : '',
      };
      if (!read.ok) file.problem = read.reason;
      out.push(file);
      if (out.length >= 5000) return out;
    }
  }
  return out;
}
