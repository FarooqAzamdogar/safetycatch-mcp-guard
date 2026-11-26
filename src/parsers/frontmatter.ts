// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Markdown front matter: a YAML block between two `---` lines at the very top
// of a file (skills, commands, sub-agents, rules).

import { type JsonObject, isObject } from './json.ts';
import { parseYaml } from './yaml.ts';

const MAX_FRONT_MATTER_CHARS = 64 * 1024;

export interface FrontMatter {
  /** Parsed fields, or null when there is no front matter or it is not a map. */
  data: JsonObject | null;
  /** The Markdown after the front matter (the whole text when there is none). */
  body: string;
  /** 1-based line where `body` starts. */
  bodyLine: number;
  /** Raw front matter text (empty when none). */
  raw: string;
  /** Set when a front matter block exists but could not be parsed. */
  error?: string;
}

export function splitFrontMatter(textIn: string): FrontMatter {
  const text = textIn.charCodeAt(0) === 0xfeff ? textIn.slice(1) : textIn;
  const none: FrontMatter = { data: null, body: text, bodyLine: 1, raw: '' };
  if (!text.startsWith('---')) return none;
  const firstNl = text.indexOf('\n');
  if (firstNl === -1 || text.slice(0, firstNl).trim() !== '---') return none;
  const window = text.slice(0, MAX_FRONT_MATTER_CHARS);
  const closeRe = /\n(?:---|\.\.\.)[ \t]*(?:\r?\n|$)/g;
  closeRe.lastIndex = firstNl;
  const m = closeRe.exec(window);
  if (m === null) return none;
  const raw = text.slice(firstNl + 1, m.index + 1);
  const body = text.slice(m.index + m[0].length);
  let bodyLine = 1;
  for (let i = 0; i < m.index + m[0].length; i++) if (text.charCodeAt(i) === 10) bodyLine += 1;
  try {
    const parsed = parseYaml(raw, { maxDepth: 16, maxNodes: 5000, maxLines: 2000 });
    return { data: isObject(parsed) ? parsed : null, body, bodyLine, raw };
  } catch (err) {
    return { data: null, body, bodyLine, raw, error: err instanceof Error ? err.message : 'parse error' };
  }
}
