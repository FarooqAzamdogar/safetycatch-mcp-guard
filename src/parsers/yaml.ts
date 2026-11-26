// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// A YAML subset parser, enough for CI workflow files and Markdown front
// matter: block maps and lists, flow lists and maps, plain / quoted scalars
// and block scalars (| and >).
//
// Deliberately NOT supported: anchors and aliases are never expanded (an alias
// stays the literal text "*name", so "billion laughs" style expansion attacks
// cannot work), tags are ignored, complex keys ("? ") are rejected, and only
// the first document of a stream is read. Mapping keys are always strings, so
// the GitHub Actions key `on` stays "on".

import { type JsonObject, type JsonValue, type ParseLimits, ParseError, newObject } from './json.ts';

export interface YamlLimits extends ParseLimits {
  maxLines?: number;
}

export function parseYaml(text: string, limits: YamlLimits = {}): JsonValue {
  const maxDepth = limits.maxDepth ?? 64;
  const maxNodes = limits.maxNodes ?? 200_000;
  const maxLines = limits.maxLines ?? 50_000;
  const lines = (text.charCodeAt(0) === 0xfeff ? text.slice(1) : text).split(/\r?\n/);
  if (lines.length > maxLines) throw new ParseError('Too many lines', maxLines);
  let pos = 0;
  let nodes = 0;
  let sawContent = false;

  function fail(message: string): never {
    throw new ParseError(message, Math.min(pos + 1, lines.length));
  }
  function count(depth: number): void {
    nodes += 1;
    if (nodes > maxNodes) fail('Too many values');
    if (depth > maxDepth) fail('Nested too deeply');
  }

  /** Next line that carries content, without consuming it. */
  function peek(): { indent: number; content: string } | null {
    while (pos < lines.length) {
      const raw = lines[pos] as string;
      const trimmed = raw.trim();
      if (trimmed === '' || trimmed.startsWith('#')) {
        pos += 1;
        continue;
      }
      if (raw.startsWith('---') && (raw.length === 3 || /^---\s/.test(raw))) {
        if (!sawContent) {
          pos += 1;
          continue;
        }
        pos = lines.length; // a second document: stop
        return null;
      }
      if (trimmed === '...' && raw.startsWith('...')) {
        pos = lines.length;
        return null;
      }
      if (raw.startsWith('%') && !sawContent) {
        pos += 1;
        continue;
      }
      let indent = 0;
      while (raw[indent] === ' ') indent += 1;
      if (raw[indent] === '\t') fail('Tab used for indentation');
      sawContent = true;
      return { indent, content: raw.slice(indent).trimEnd() };
    }
    return null;
  }

  function parseNode(minIndent: number, depth: number): JsonValue {
    count(depth);
    const next = peek();
    if (next === null || next.indent < minIndent) return null;
    if (isSeqLine(next.content)) return parseSeq(next.indent, depth);
    if (next.content.startsWith('? ')) fail('Complex mapping keys are not supported');
    if (findKeySplit(next.content) !== -1) return parseMap(next.indent, depth);
    pos += 1;
    return parseValueText(next.content, next.indent - 1, depth);
  }

  function parseMap(indent: number, depth: number): JsonObject {
    const map = newObject();
    for (;;) {
      const next = peek();
      if (next === null || next.indent !== indent || isSeqLine(next.content)) break;
      const split = findKeySplit(next.content);
      if (split === -1) fail('Expected "key: value"');
      const key = unquoteKey(next.content.slice(0, split).trim());
      const rest = next.content.slice(split + 1).trim();
      pos += 1;
      map[key] = parseAfterKey(rest, indent, depth + 1);
    }
    return map;
  }

  function parseAfterKey(restIn: string, indent: number, depth: number): JsonValue {
    let rest = restIn;
    // anchors and tags are ignored (never expanded)
    for (let guard = 0; guard < 4; guard++) {
      const m = /^(?:&[^\s]+|![^\s]*)(?:\s+|$)/.exec(rest);
      if (m === null) break;
      rest = rest.slice(m[0].length);
    }
    if (rest === '' || rest.startsWith('#')) {
      const next = peek();
      if (next !== null && next.indent > indent) return parseNode(indent + 1, depth);
      if (next !== null && next.indent === indent && isSeqLine(next.content)) return parseSeq(indent, depth);
      return null;
    }
    return parseValueText(rest, indent, depth);
  }

  function parseSeq(indent: number, depth: number): JsonValue[] {
    const arr: JsonValue[] = [];
    for (;;) {
      const next = peek();
      if (next === null || next.indent !== indent || !isSeqLine(next.content)) break;
      count(depth + 1);
      const after = next.content === '-' ? '' : next.content.slice(1);
      const lead = after.length - after.trimStart().length;
      const rest = after.trim();
      const childIndent = indent + 1 + lead;
      if (rest === '' || rest.startsWith('#')) {
        pos += 1;
        const inner = peek();
        arr.push(inner !== null && inner.indent > indent ? parseNode(indent + 1, depth + 1) : null);
        continue;
      }
      if (isSeqLine(rest) || findKeySplit(rest) !== -1) {
        // Re-read the item as an ordinary line that starts where its text starts.
        lines[pos] = ' '.repeat(childIndent) + rest;
        arr.push(parseNode(childIndent, depth + 1));
        continue;
      }
      pos += 1;
      arr.push(parseValueText(rest, indent, depth + 1));
    }
    return arr;
  }

  /** Parse a value that starts on the current line. `indent` is the parent's indentation. */
  function parseValueText(rest: string, indent: number, depth: number): JsonValue {
    count(depth);
    const c = rest[0];
    if ((c === '|' || c === '>') && /^[|>](?:[+-]?\d?|\d[+-]?)\s*(?:#.*)?$/.test(rest)) {
      return blockScalar(rest, indent);
    }
    if (c === '[' || c === '{') {
      let buf = rest;
      let guard = 0;
      while (!balanced(buf)) {
        if (pos >= lines.length || guard > 5000) fail('Unterminated flow collection');
        buf += ` ${(lines[pos] as string).trim()}`;
        pos += 1;
        guard += 1;
      }
      return parseFlow(buf, depth);
    }
    if (c === '"' || c === "'") {
      let buf = rest;
      let end = closingQuote(buf, 0);
      let guard = 0;
      while (end === -1) {
        if (pos >= lines.length || guard > 500) fail('Unterminated quoted text');
        buf += ` ${(lines[pos] as string).trim()}`;
        pos += 1;
        guard += 1;
        end = closingQuote(buf, 0);
      }
      const tail = buf.slice(end + 1).trim();
      if (tail !== '' && !tail.startsWith('#')) fail('Unexpected text after quoted text');
      return unquote(buf.slice(0, end + 1));
    }
    let value = stripComment(rest);
    while (pos < lines.length) {
      const raw = lines[pos] as string;
      const trimmed = raw.trim();
      if (trimmed === '' || trimmed.startsWith('#')) break;
      let ind = 0;
      while (raw[ind] === ' ') ind += 1;
      if (ind <= indent) break;
      value += ` ${stripComment(trimmed)}`;
      pos += 1;
    }
    return typePlain(value);
  }

  function blockScalar(header: string, parentIndent: number): string {
    const m = /^([|>])([+-]?)(\d?)([+-]?)/.exec(header);
    const style = m?.[1] ?? '|';
    const chomp = (m?.[2] || m?.[4]) ?? '';
    const explicit = m?.[3] ?? '';
    let blockIndent = explicit !== '' ? parentIndent + Number(explicit) : -1;
    const out: string[] = [];
    while (pos < lines.length) {
      const raw = lines[pos] as string;
      if (raw.trim() === '') {
        out.push('');
        pos += 1;
        continue;
      }
      let ind = 0;
      while (raw[ind] === ' ') ind += 1;
      if (blockIndent === -1) {
        if (ind <= parentIndent) break;
        blockIndent = ind;
      }
      if (ind < blockIndent) break;
      out.push(raw.slice(blockIndent));
      pos += 1;
    }
    let trailing = 0;
    while (out.length > 0 && out[out.length - 1] === '') {
      out.pop();
      trailing += 1;
    }
    let body: string;
    if (style === '|') {
      body = out.join('\n');
    } else {
      body = '';
      for (let k = 0; k < out.length; k++) {
        const line = out[k] as string;
        if (k === 0) body = line;
        else if (line === '') body += '\n';
        else body += (out[k - 1] === '' ? '' : ' ') + line;
      }
    }
    if (out.length === 0) return '';
    if (chomp === '-') return body;
    if (chomp === '+') return body + '\n'.repeat(trailing + 1);
    return `${body}\n`;
  }

  function parseFlow(src: string, depth: number): JsonValue {
    let k = 0;
    const ws = (): void => {
      while (k < src.length && /\s/.test(src[k] as string)) k += 1;
    };
    const scalar = (isKey: boolean): { text: string; quoted: boolean } => {
      ws();
      const c = src[k];
      if (c === '"' || c === "'") {
        const end = closingQuote(src, k);
        if (end === -1) fail('Unterminated quoted text');
        const text2 = unquote(src.slice(k, end + 1));
        k = end + 1;
        return { text: text2, quoted: true };
      }
      const start = k;
      while (k < src.length) {
        const ch = src[k] as string;
        if (ch === ',' || ch === ']' || ch === '}') break;
        if (ch === ':' && (isKey || k + 1 >= src.length || /[\s,\]}]/.test(src[k + 1] as string))) break;
        k += 1;
      }
      return { text: src.slice(start, k).trim(), quoted: false };
    };
    const value = (d: number): JsonValue => {
      count(d);
      ws();
      const c = src[k];
      if (c === '[') {
        k += 1;
        const arr: JsonValue[] = [];
        for (;;) {
          ws();
          if (k >= src.length) fail('Unterminated flow list');
          if (src[k] === ']') {
            k += 1;
            return arr;
          }
          arr.push(value(d + 1));
          ws();
          if (src[k] === ',') {
            k += 1;
            continue;
          }
          if (src[k] === ']') {
            k += 1;
            return arr;
          }
          fail('Expected "," or "]"');
        }
      }
      if (c === '{') {
        k += 1;
        const obj = newObject();
        for (;;) {
          ws();
          if (k >= src.length) fail('Unterminated flow map');
          if (src[k] === '}') {
            k += 1;
            return obj;
          }
          const key = scalar(true).text;
          ws();
          if (src[k] === ':') {
            k += 1;
            obj[key] = value(d + 1);
          } else {
            obj[key] = null;
          }
          ws();
          if (src[k] === ',') {
            k += 1;
            continue;
          }
          if (src[k] === '}') {
            k += 1;
            return obj;
          }
          fail('Expected "," or "}"');
        }
      }
      const s = scalar(false);
      return s.quoted ? s.text : typePlain(s.text);
    };
    const v = value(depth);
    ws();
    if (k < src.length && src[k] !== '#') fail('Unexpected text after a flow value');
    return v;
  }

  const value = parseNode(0, 0);
  if (peek() !== null) fail('Unexpected content');
  return value;
}

function isSeqLine(content: string): boolean {
  return content === '-' || content.startsWith('- ');
}

/** Index of the ":" that separates a key from its value, or -1 when the line is not "key: value". */
function findKeySplit(s: string): number {
  if (s.length === 0) return -1;
  const c = s[0] as string;
  if (c === '"' || c === "'") {
    const end = closingQuote(s, 0);
    if (end === -1) return -1;
    let k = end + 1;
    while (s[k] === ' ') k += 1;
    return s[k] === ':' && (k + 1 >= s.length || s[k + 1] === ' ' || s[k + 1] === '\t') ? k : -1;
  }
  if ('[{&*!|>%@`#,'.includes(c)) return -1;
  for (let k = 0; k < s.length; k++) {
    const ch = s[k];
    if (ch === ':' && (k + 1 === s.length || s[k + 1] === ' ' || s[k + 1] === '\t')) return k;
    if (ch === '#' && k > 0 && (s[k - 1] === ' ' || s[k - 1] === '\t')) return -1;
  }
  return -1;
}

/** Index of the quote that closes the quote at `start`, or -1. */
function closingQuote(s: string, start: number): number {
  const q = s[start];
  for (let k = start + 1; k < s.length; k++) {
    const ch = s[k];
    if (q === '"' && ch === '\\') {
      k += 1;
    } else if (ch === q) {
      if (q === "'" && s[k + 1] === "'") k += 1;
      else return k;
    }
  }
  return -1;
}

function balanced(s: string): boolean {
  let depth = 0;
  for (let k = 0; k < s.length; k++) {
    const ch = s[k];
    if (ch === '"' || ch === "'") {
      const end = closingQuote(s, k);
      if (end === -1) return false;
      k = end;
    } else if (ch === '[' || ch === '{') {
      depth += 1;
    } else if (ch === ']' || ch === '}') {
      depth -= 1;
      if (depth <= 0) return true;
    } else if (ch === '#' && k > 0 && /\s/.test(s[k - 1] as string) && depth === 0) {
      return true;
    }
  }
  return depth <= 0;
}

function stripComment(s: string): string {
  const m = /\s#/.exec(s);
  return (m === null ? s : s.slice(0, m.index)).trim();
}

function unquoteKey(key: string): string {
  const c = key[0];
  return c === '"' || c === "'" ? unquote(key) : key;
}

const ESCAPES: Record<string, string> = {
  n: '\n',
  t: '\t',
  r: '\r',
  '0': '\0',
  a: '\u0007',
  b: '\b',
  e: '\u001b',
  f: '\f',
  v: '\v',
  _: '\u{A0}',
  N: '\u0085',
  L: '\u{2028}',
  P: '\u{2029}',
  ' ': ' ',
  '"': '"',
  '/': '/',
  '\\': '\\',
};

function unquote(s: string): string {
  const q = s[0];
  const inner = s.slice(1, -1);
  if (q === "'") return inner.replace(/''/g, "'");
  let out = '';
  for (let k = 0; k < inner.length; k++) {
    const ch = inner[k] as string;
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    const e = inner[k + 1] ?? '';
    const len = e === 'x' ? 2 : e === 'u' ? 4 : e === 'U' ? 8 : 0;
    if (len > 0) {
      const hex = inner.slice(k + 2, k + 2 + len);
      const cp = /^[0-9a-fA-F]+$/.test(hex) && hex.length === len ? parseInt(hex, 16) : -1;
      if (cp >= 0 && cp <= 0x10ffff) {
        out += String.fromCodePoint(cp);
        k += 1 + len;
        continue;
      }
    }
    out += ESCAPES[e] ?? e;
    k += 1;
  }
  return out;
}

function typePlain(s: string): JsonValue {
  if (s === '' || s === '~' || s === 'null' || s === 'Null' || s === 'NULL') return null;
  if (s === 'true' || s === 'True' || s === 'TRUE') return true;
  if (s === 'false' || s === 'False' || s === 'FALSE') return false;
  if (s.length < 16 && /^[-+]?(?:0|[1-9]\d*)$/.test(s)) return Number(s);
  if (s.length < 24 && /^[-+]?(?:\d+\.\d*|\.\d+)(?:[eE][-+]?\d+)?$/.test(s)) return Number(s);
  return s;
}
