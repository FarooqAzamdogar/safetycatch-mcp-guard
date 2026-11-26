// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// A TOML subset parser, enough for Codex CLI's config.toml and Gemini CLI
// custom commands: tables, arrays of tables, dotted and quoted keys, basic and
// literal strings (single and multi-line), integers, floats, booleans, arrays
// and inline tables. Dates and times are kept as strings.
//
// It is lenient on purpose (a later duplicate key wins instead of being an
// error) because the goal is to see everything a config could mean, and strict
// about resource limits because the input may be hostile.

import { type JsonObject, type JsonValue, type ParseLimits, ParseError, isObject, newObject } from './json.ts';

const MAX_KEY_PARTS = 16;

export function parseToml(text: string, limits: ParseLimits = {}): JsonObject {
  const maxDepth = limits.maxDepth ?? 32;
  const maxNodes = limits.maxNodes ?? 200_000;
  const n = text.length;
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  let nodes = 0;
  const root = newObject();
  let current = root;

  function lineNo(): number {
    let line = 1;
    for (let k = 0; k < i && k < n; k++) if (text.charCodeAt(k) === 10) line += 1;
    return line;
  }
  function fail(message: string): never {
    throw new ParseError(message, lineNo());
  }
  function count(): void {
    nodes += 1;
    if (nodes > maxNodes) fail('Too many values');
  }
  function skipSpaces(): void {
    while (i < n && (text[i] === ' ' || text[i] === '\t')) i += 1;
  }
  function skipComment(): void {
    if (text[i] === '#') {
      const end = text.indexOf('\n', i);
      i = end === -1 ? n : end;
    }
  }
  /** Skip spaces, comments and line breaks. */
  function skipBlank(): void {
    for (;;) {
      skipSpaces();
      skipComment();
      if (text[i] === '\n' || text[i] === '\r') i += 1;
      else return;
    }
  }
  function endOfLine(): void {
    skipSpaces();
    skipComment();
    if (i >= n) return;
    if (text[i] === '\r') i += 1;
    if (text[i] === '\n') {
      i += 1;
      return;
    }
    fail('Unexpected text at the end of the line');
  }

  function basicString(multi: boolean): string {
    let out = '';
    for (;;) {
      if (i >= n) fail('Unterminated string');
      const c = text[i] as string;
      if (multi) {
        if (text.startsWith('"""', i)) {
          // up to two extra quotes right before the closing """ belong to the content
          let quotes = 3;
          while (quotes < 5 && text[i + quotes] === '"') quotes += 1;
          out += '"'.repeat(quotes - 3);
          i += quotes;
          return out;
        }
      } else if (c === '"') {
        i += 1;
        return out;
      } else if (c === '\n') {
        fail('Line break inside a string');
      }
      if (c === '\\') {
        const e = text[i + 1];
        i += 2;
        if (e === 'n') out += '\n';
        else if (e === 't') out += '\t';
        else if (e === 'r') out += '\r';
        else if (e === 'b') out += '\b';
        else if (e === 'f') out += '\f';
        else if (e === 'e') out += '\u001b';
        else if (e === '"') out += '"';
        else if (e === '\\') out += '\\';
        else if (e === 'u' || e === 'U' || e === 'x') {
          const len = e === 'u' ? 4 : e === 'U' ? 8 : 2;
          const hex = text.slice(i, i + len);
          if (hex.length !== len || !/^[0-9a-fA-F]+$/.test(hex)) fail('Bad unicode escape');
          const cp = parseInt(hex, 16);
          if (cp > 0x10ffff) fail('Bad unicode escape');
          out += String.fromCodePoint(cp);
          i += len;
        } else if (multi && (e === '\n' || e === '\r' || e === ' ' || e === '\t')) {
          // line-ending backslash: skip following whitespace
          while (i < n && /\s/.test(text[i] as string)) i += 1;
        } else {
          fail('Bad escape in string');
        }
      } else {
        out += c;
        i += 1;
      }
    }
  }

  function literalString(multi: boolean): string {
    if (multi) {
      const end = text.indexOf("'''", i);
      if (end === -1) fail('Unterminated string');
      const out = text.slice(i, end);
      i = end + 3;
      return out;
    }
    const end = text.indexOf("'", i);
    const nl = text.indexOf('\n', i);
    if (end === -1 || (nl !== -1 && nl < end)) fail('Unterminated string');
    const out = text.slice(i, end);
    i = end + 1;
    return out;
  }

  function parseString(): string {
    if (text.startsWith('"""', i)) {
      i += 3;
      if (text[i] === '\r') i += 1;
      if (text[i] === '\n') i += 1;
      return basicString(true);
    }
    if (text[i] === '"') {
      i += 1;
      return basicString(false);
    }
    if (text.startsWith("'''", i)) {
      i += 3;
      if (text[i] === '\r') i += 1;
      if (text[i] === '\n') i += 1;
      return literalString(true);
    }
    i += 1;
    return literalString(false);
  }

  function parseKeyPath(): string[] {
    const parts: string[] = [];
    for (;;) {
      skipSpaces();
      const c = text[i];
      if (c === '"' || c === "'") {
        if (text.startsWith('"""', i) || text.startsWith("'''", i)) fail('Multi-line string used as a key');
        parts.push(parseString());
      } else {
        const start = i;
        while (i < n && /[A-Za-z0-9_-]/.test(text[i] as string)) i += 1;
        if (i === start) fail('Expected a key');
        parts.push(text.slice(start, i));
      }
      if (parts.length > MAX_KEY_PARTS) fail('Key has too many parts');
      skipSpaces();
      if (text[i] === '.') {
        i += 1;
        continue;
      }
      return parts;
    }
  }

  /** Walk to (creating when needed) the table at `path`, starting from `from`. */
  function descend(from: JsonObject, path: readonly string[]): JsonObject {
    let table = from;
    for (const key of path) {
      const existing = Object.hasOwn(table, key) ? table[key] : undefined;
      if (isObject(existing)) {
        table = existing;
      } else if (Array.isArray(existing) && existing.length > 0 && isObject(existing[existing.length - 1])) {
        table = existing[existing.length - 1] as JsonObject;
      } else {
        const next = newObject();
        count();
        table[key] = next;
        table = next;
      }
    }
    return table;
  }

  function parseScalarToken(): JsonValue {
    const start = i;
    while (i < n && !/[\s,\]}#]/.test(text[i] as string)) i += 1;
    let token = text.slice(start, i);
    if (token.length === 0) fail('Expected a value');
    // "1979-05-27 07:32:00": a date followed by a space and a time
    if (/^\d{4}-\d{2}-\d{2}$/.test(token) && /^ \d{2}:\d{2}/.test(text.slice(i, i + 6))) {
      i += 1;
      const s2 = i;
      while (i < n && !/[\s,\]}#]/.test(text[i] as string)) i += 1;
      token += ` ${text.slice(s2, i)}`;
    }
    if (token === 'true') return true;
    if (token === 'false') return false;
    if (/^[+-]?(?:inf|nan)$/.test(token)) return token;
    if (/^\d{4}-\d{2}-\d{2}/.test(token) || /^\d{2}:\d{2}/.test(token)) return token;
    const plain = token.replace(/_/g, '');
    if (/^0x[0-9a-fA-F]+$/.test(plain)) return parseInt(plain.slice(2), 16);
    if (/^0o[0-7]+$/.test(plain)) return parseInt(plain.slice(2), 8);
    if (/^0b[01]+$/.test(plain)) return parseInt(plain.slice(2), 2);
    if (/^[+-]?\d+$/.test(plain)) return Number(plain);
    if (/^[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(plain)) return Number(plain);
    return fail(`Unknown value "${token.slice(0, 20)}"`);
  }

  function parseValue(depth: number): JsonValue {
    if (depth > maxDepth) fail('Nested too deeply');
    count();
    const c = text[i];
    if (c === '"' || c === "'") return parseString();
    if (c === '[') {
      i += 1;
      const arr: JsonValue[] = [];
      for (;;) {
        skipBlank();
        if (i >= n) fail('Unterminated array');
        if (text[i] === ']') {
          i += 1;
          return arr;
        }
        arr.push(parseValue(depth + 1));
        skipBlank();
        if (text[i] === ',') {
          i += 1;
          continue;
        }
        if (text[i] === ']') {
          i += 1;
          return arr;
        }
        fail('Expected "," or "]" in array');
      }
    }
    if (c === '{') {
      i += 1;
      const table = newObject();
      for (;;) {
        skipBlank();
        if (i >= n) fail('Unterminated inline table');
        if (text[i] === '}') {
          i += 1;
          return table;
        }
        const path = parseKeyPath();
        if (text[i] !== '=') fail('Expected "=" after a key');
        i += 1;
        skipSpaces();
        const last = path[path.length - 1] as string;
        descend(table, path.slice(0, -1))[last] = parseValue(depth + 1);
        skipBlank();
        if (text[i] === ',') {
          i += 1;
          continue;
        }
        if (text[i] === '}') {
          i += 1;
          return table;
        }
        fail('Expected "," or "}" in inline table');
      }
    }
    return parseScalarToken();
  }

  for (;;) {
    skipBlank();
    if (i >= n) break;
    if (text.startsWith('[[', i)) {
      i += 2;
      const path = parseKeyPath();
      if (!text.startsWith(']]', i)) fail('Expected "]]"');
      i += 2;
      endOfLine();
      const parent = descend(root, path.slice(0, -1));
      const last = path[path.length - 1] as string;
      const existing = Object.hasOwn(parent, last) ? parent[last] : undefined;
      const list: JsonValue[] = Array.isArray(existing) ? existing : [];
      const table = newObject();
      count();
      list.push(table);
      parent[last] = list;
      current = table;
    } else if (text[i] === '[') {
      i += 1;
      const path = parseKeyPath();
      if (text[i] !== ']') fail('Expected "]"');
      i += 1;
      endOfLine();
      current = descend(root, path);
    } else {
      const path = parseKeyPath();
      if (text[i] !== '=') fail('Expected "=" after a key');
      i += 1;
      skipSpaces();
      const value = parseValue(0);
      const last = path[path.length - 1] as string;
      descend(current, path.slice(0, -1))[last] = value;
      endOfLine();
    }
  }
  return root;
}
