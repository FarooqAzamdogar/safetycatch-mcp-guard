// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Read-only file helpers with hard limits. Every file this tool opens may have
// been written by an attacker (a cloned repository, a tampered config), so
// sizes, depths and entry counts are capped and nothing is ever executed.

import { createHash } from 'node:crypto';
import { closeSync, fstatSync, lstatSync, openSync, readdirSync, readSync, statSync } from 'node:fs';
import { join } from 'node:path';

/** Default size cap for one config or instruction file. */
export const MAX_FILE_BYTES = 2 * 1024 * 1024;
/** Cap for known-large state files such as ~/.claude.json. */
export const MAX_STATE_FILE_BYTES = 16 * 1024 * 1024;

export function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

export type ReadResult =
  | { ok: true; text: string; size: number; sha256: string }
  | { ok: false; reason: 'too-large' | 'unreadable' | 'binary'; size: number };

/**
 * Read a regular file as text, refusing anything larger than `maxBytes`.
 * The size is checked on the open handle (not on the path) so a file swapped
 * between "check" and "read" cannot make us read more than the cap.
 */
export function readTextCapped(path: string, maxBytes: number = MAX_FILE_BYTES): ReadResult {
  let fd: number | undefined;
  try {
    fd = openSync(path, 'r');
    const st = fstatSync(fd);
    if (!st.isFile()) return { ok: false, reason: 'unreadable', size: 0 };
    if (st.size > maxBytes) return { ok: false, reason: 'too-large', size: st.size };
    const buf = Buffer.allocUnsafe(Math.min(st.size, maxBytes) + 1);
    let total = 0;
    for (;;) {
      const n = readSync(fd, buf, total, buf.length - total, total);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) return { ok: false, reason: 'too-large', size: total };
    }
    const bytes = buf.subarray(0, total);
    const hash = sha256Hex(bytes);
    let text: string;
    if (total >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
      text = new TextDecoder('utf-16le').decode(bytes.subarray(2));
    } else if (total >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
      text = new TextDecoder('utf-16be').decode(bytes.subarray(2));
    } else {
      if (bytes.subarray(0, 8192).includes(0)) return { ok: false, reason: 'binary', size: total };
      text = new TextDecoder('utf-8').decode(bytes);
    }
    return { ok: true, text, size: total, sha256: hash };
  } catch {
    return { ok: false, reason: 'unreadable', size: 0 };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        /* ignore */
      }
    }
  }
}

export function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

export function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** Sorted names in a directory; empty when it cannot be read. */
export function listDir(dir: string, maxEntries = 5000): DirEntry[] {
  try {
    const out: DirEntry[] = [];
    const names = readdirSync(dir).sort();
    for (const name of names) {
      if (out.length >= maxEntries) break;
      try {
        // lstat: a link to a directory is not a directory for the recursive walk ("**"),
        // which avoids loops and escapes out of the scanned tree. It is remembered as
        // `linkDir` so that a fixed-depth pattern ("skills/*/SKILL.md") can still enter it:
        // linking skill folders from a dotfiles repository is a common setup.
        const st = lstatSync(join(dir, name));
        if (st.isSymbolicLink()) {
          const target = statSync(join(dir, name));
          out.push({ name, dir: false, file: target.isFile(), linkDir: target.isDirectory() });
        } else {
          out.push({ name, dir: st.isDirectory(), file: st.isFile() });
        }
      } catch {
        /* dangling link or permission error: skip */
      }
    }
    return out;
  } catch {
    return [];
  }
}

export interface DirEntry {
  name: string;
  dir: boolean;
  file: boolean;
  /** True for a symbolic link (or junction) that points to a directory. */
  linkDir?: boolean;
}

export interface WalkBudget {
  /** Remaining directory entries this walk may still look at. */
  entries: number;
  /** Directory listings already read during this scan. */
  cache?: Map<string, DirEntry[]>;
}

function listDirBudgeted(dir: string, budget: WalkBudget): DirEntry[] {
  const cached = budget.cache?.get(dir);
  if (cached !== undefined) return cached;
  if (budget.entries <= 0) return [];
  const entries = listDir(dir, Math.min(5000, budget.entries));
  budget.entries -= entries.length + 1;
  budget.cache?.set(dir, entries);
  return entries;
}

/**
 * Expand a small glob below `root`. Pattern segments are separated by `/`:
 * a literal name, a name with `*` wildcards, or `**` (any number of
 * directories, at most `maxDepth` deep). Returns paths relative to `root`
 * with forward slashes, sorted.
 */
export function expandPattern(
  root: string,
  pattern: string,
  budget: WalkBudget,
  maxDepth = 6,
  skipDirs: ReadonlySet<string> = DEFAULT_SKIP_DIRS,
): string[] {
  const segments = pattern.split('/').filter((s) => s.length > 0);
  // A pattern may never climb out of its base folder, whatever the registry says.
  if (pattern.startsWith('/') || segments.some((s) => s === '.' || s === '..' || s.includes('\\') || /^[A-Za-z]:/.test(s))) return [];
  const out: string[] = [];
  const visit = (dir: string, rel: string, index: number, depth: number): void => {
    if (depth > maxDepth + segments.length) return;
    const seg = segments[index];
    if (seg === undefined) return;
    const last = index === segments.length - 1;
    if (seg === '**') {
      // zero directories
      visit(dir, rel, index + 1, depth);
      if (depth >= maxDepth) return;
      for (const entry of listDirBudgeted(dir, budget)) {
        if (entry.dir && !skipDirs.has(entry.name)) {
          visit(join(dir, entry.name), rel ? `${rel}/${entry.name}` : entry.name, index, depth + 1);
        }
      }
      return;
    }
    if (!seg.includes('*')) {
      const next = join(dir, seg);
      const nextRel = rel ? `${rel}/${seg}` : seg;
      if (last) {
        if (isFile(next)) out.push(nextRel);
      } else if (isDirectory(next)) {
        visit(next, nextRel, index + 1, depth + 1);
      }
      return;
    }
    const re = globSegment(seg);
    for (const entry of listDirBudgeted(dir, budget)) {
      if (!re.test(entry.name)) continue;
      const nextRel = rel ? `${rel}/${entry.name}` : entry.name;
      if (last) {
        if (entry.file) out.push(nextRel);
      } else if ((entry.dir || entry.linkDir === true) && !skipDirs.has(entry.name)) {
        // one named level: the depth is fixed by the pattern, so a link cannot cause a loop
        visit(join(dir, entry.name), nextRel, index + 1, depth + 1);
      }
    }
  };
  visit(root, '', 0, 0);
  return [...new Set(out)].sort();
}

/** Directories never entered while searching a project. */
export const DEFAULT_SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'out',
  'target',
  'vendor',
  '.venv',
  'venv',
  '__pycache__',
  '.next',
  '.cache',
  'coverage',
]);

function globSegment(seg: string): RegExp {
  const body = seg
    .split('*')
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
    .join('[^/]*');
  return new RegExp(`^${body}$`, process.platform === 'win32' ? 'i' : '');
}
