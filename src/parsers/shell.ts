// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// A light shell-like tokenizer. It is not a shell parser: it only splits text
// into simple commands and words so that rules can look at "which program,
// which flags" and so that quoting tricks (c"a"t, ca''t) do not hide a word.
// It understands enough of POSIX sh, PowerShell and cmd quoting for that.

export const MAX_COMMAND_CHARS = 64 * 1024;

export interface ShellSegment {
  /** Words of one simple command, quotes removed. */
  words: string[];
  /** The original text of the segment. */
  raw: string;
  /** Offset of the segment in the scanned text. */
  start: number;
}

/** Split text into simple commands at ; && || | & new lines, $( ), backticks and braces. */
export function splitCommands(textIn: string): ShellSegment[] {
  const text = textIn.length > MAX_COMMAND_CHARS ? textIn.slice(0, MAX_COMMAND_CHARS) : textIn;
  const segments: ShellSegment[] = [];
  let words: string[] = [];
  let word = '';
  let inWord = false;
  let segStart = 0;
  const n = text.length;

  const endWord = (): void => {
    if (inWord) {
      words.push(word);
      word = '';
      inWord = false;
    }
  };
  const endSegment = (end: number, nextStart: number): void => {
    endWord();
    if (words.length > 0) segments.push({ words, raw: text.slice(segStart, end).trim(), start: segStart });
    words = [];
    segStart = nextStart;
  };

  let i = 0;
  while (i < n) {
    const c = text[i] as string;
    if (c === "'") {
      const end = text.indexOf("'", i + 1);
      const stop = end === -1 ? n : end;
      word += text.slice(i + 1, stop);
      inWord = true;
      i = stop + 1;
    } else if (c === '"') {
      inWord = true;
      i += 1;
      while (i < n && text[i] !== '"') {
        if (text[i] === '\\' && i + 1 < n && /["\\$`\n]/.test(text[i + 1] as string)) {
          if (text[i + 1] !== '\n') word += text[i + 1];
          i += 2;
        } else {
          word += text[i];
          i += 1;
        }
      }
      i += 1;
    } else if (c === '\\') {
      const next = text[i + 1];
      if (next === '\n') {
        i += 2; // line continuation
      } else if (next === '\r' && text[i + 2] === '\n') {
        i += 3;
      } else if (next !== undefined && /[\s"'\\$`|&;<>(){}#]/.test(next)) {
        word += next;
        inWord = true;
        i += 2;
      } else {
        // a Windows path separator or an ordinary backslash: keep it
        word += c;
        inWord = true;
        i += 1;
      }
    } else if (c === '^' && text[i + 1] === '\n') {
      i += 2; // cmd line continuation
    } else if (c === '`' && text[i + 1] === '\n') {
      i += 2; // PowerShell line continuation
    } else if (c === '#' && !inWord) {
      const end = text.indexOf('\n', i);
      i = end === -1 ? n : end;
    } else if (c === '\n' || c === ';' || c === '|' || c === '&' || c === '(' || c === ')' || c === '`' || c === '{' || c === '}') {
      endSegment(i, i + 1);
      i += 1;
    } else if (c === '$' && text[i + 1] === '(') {
      endSegment(i, i + 2);
      i += 2;
    } else if (c === '$' && text[i + 1] === '{') {
      // ${VAR}: keep the whole reference inside the current word
      const end = text.indexOf('}', i + 2);
      const stop = end === -1 || end - i > 200 ? i + 1 : end;
      word += text.slice(i, stop + 1);
      inWord = true;
      i = stop + 1;
    } else if (c === ' ' || c === '\t' || c === '\r') {
      endWord();
      i += 1;
    } else {
      word += c;
      inWord = true;
      i += 1;
    }
  }
  endSegment(n, n);
  return segments;
}

/** File name of a program path without directory or a Windows extension, lower-cased. */
export function programName(word: string): string {
  const base = word.replace(/\\/g, '/').split('/').pop() ?? word;
  return base.toLowerCase().replace(/\.(?:exe|cmd|bat|ps1|sh|com)$/, '');
}

const WRAPPERS = new Set(['sudo', 'doas', 'env', 'nohup', 'time', 'exec', 'command', 'nice', 'stdbuf', 'setsid', 'timeout', 'call', 'start', 'winpty', 'npx', 'bunx', 'pnpx']);

/**
 * Words of a simple command with leading `VAR=value` assignments and common
 * wrappers (sudo, env, nohup, timeout N ...) removed, so `words[0]` is the
 * program that really runs. `npx`-style runners are also treated as wrappers
 * here; use the original segment when the runner itself matters.
 */
export function effectiveWords(words: readonly string[]): string[] {
  let k = 0;
  for (let guard = 0; guard < 8 && k < words.length; guard++) {
    const w = words[k] as string;
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
      k += 1;
      continue;
    }
    const name = programName(w);
    if (!WRAPPERS.has(name)) break;
    k += 1;
    // skip the wrapper's own flags and, for timeout, its duration
    while (k < words.length && /^-/.test(words[k] as string)) k += 1;
    if (name === 'timeout' && k < words.length && /^\d+[smhd]?$/.test(words[k] as string)) k += 1;
  }
  return words.slice(k);
}

/**
 * One-line form of a command for pattern rules: words re-joined with single
 * spaces, segments joined with " ; ", path separators normalised to "/" and
 * home-folder spellings folded to "~". Case is preserved.
 */
export function normalizeCommand(text: string): string {
  const joined = splitCommands(text)
    .map((s) => s.words.join(' '))
    .join(' ; ');
  return foldHome(joined.replace(/\\/g, '/'));
}

/** Fold common spellings of the home folder to "~" (best effort, static). */
export function foldHome(text: string): string {
  return text
    .replace(/\$\{?HOME\}?|\$env:USERPROFILE|\$env:HOME|%USERPROFILE%|%HOMEPATH%|\$\{?USERPROFILE\}?/gi, '~')
    .replace(/(?:[A-Za-z]:)?\/(?:Users|home)\/[^/\s"']{1,64}(?=\/)/g, '~')
    .replace(/\/root(?=\/)/g, '~');
}
