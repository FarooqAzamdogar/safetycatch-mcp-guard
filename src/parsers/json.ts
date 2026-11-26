// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// A small JSON / JSONC parser for hostile input.
//
// Why not JSON.parse: agent config files are often "JSON with comments"
// (VS Code settings, mcp.json), and we want hard limits on nesting depth and
// node count. Objects are created without a prototype, so a key such as
// "__proto__" is just data and can never pollute Object.prototype.

export type JsonValue = null | boolean | number | string | JsonValue[] | JsonObject;
export interface JsonObject {
  [key: string]: JsonValue;
}

export class ParseError extends Error {
  readonly line: number;
  constructor(message: string, line: number) {
    super(`${message} (line ${line})`);
    this.name = 'ParseError';
    this.line = line;
  }
}

export interface ParseLimits {
  /** Maximum nesting of arrays and objects. */
  maxDepth?: number;
  /** Maximum number of values (scalars, arrays, objects) in the document. */
  maxNodes?: number;
}

export const DEFAULT_MAX_DEPTH = 64;
export const DEFAULT_MAX_NODES = 500_000;

export function newObject(): JsonObject {
  return Object.create(null) as JsonObject;
}

export function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Parse JSON, also accepting comments, trailing commas and a leading BOM. */
export function parseJsonc(text: string, limits: ParseLimits = {}): JsonValue {
  const maxDepth = limits.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxNodes = limits.maxNodes ?? DEFAULT_MAX_NODES;
  const n = text.length;
  let i = 0;
  let nodes = 0;

  const lineNo = (): number => {
    let line = 1;
    for (let k = 0; k < i && k < n; k++) if (text.charCodeAt(k) === 10) line += 1;
    return line;
  };
  const fail = (message: string): never => {
    throw new ParseError(message, lineNo());
  };

  const skip = (): void => {
    for (;;) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d || c === 0xfeff) {
        i += 1;
      } else if (c === 0x2f /* / */ && text.charCodeAt(i + 1) === 0x2f) {
        const end = text.indexOf('\n', i + 2);
        i = end === -1 ? n : end + 1;
      } else if (c === 0x2f && text.charCodeAt(i + 1) === 0x2a /* * */) {
        const end = text.indexOf('*/', i + 2);
        if (end === -1) fail('Unterminated comment');
        i = end + 2;
      } else {
        return;
      }
    }
  };

  const parseString = (): string => {
    // text[i] is the opening quote
    i += 1;
    let out = '';
    let start = i;
    for (;;) {
      if (i >= n) fail('Unterminated string');
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        out += text.slice(start, i);
        i += 1;
        return out;
      }
      if (c === 0x0a) fail('Line break inside a string');
      if (c === 0x5c) {
        out += text.slice(start, i);
        const e = text[i + 1];
        i += 2;
        switch (e) {
          case '"':
            out += '"';
            break;
          case '\\':
            out += '\\';
            break;
          case '/':
            out += '/';
            break;
          case 'b':
            out += '\b';
            break;
          case 'f':
            out += '\f';
            break;
          case 'n':
            out += '\n';
            break;
          case 'r':
            out += '\r';
            break;
          case 't':
            out += '\t';
            break;
          case 'u': {
            const hex = text.slice(i, i + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('Bad \\u escape');
            out += String.fromCharCode(parseInt(hex, 16));
            i += 4;
            break;
          }
          default:
            fail('Bad escape in string');
        }
        start = i;
      } else {
        i += 1;
      }
    }
  };

  const numberRe = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;

  const parseValue = (depth: number): JsonValue => {
    if (depth > maxDepth) fail('Nested too deeply');
    nodes += 1;
    if (nodes > maxNodes) fail('Too many values');
    skip();
    if (i >= n) fail('Unexpected end of input');
    const c = text[i];
    if (c === '{') {
      i += 1;
      const obj = newObject();
      skip();
      if (text[i] === '}') {
        i += 1;
        return obj;
      }
      for (;;) {
        skip();
        if (text[i] !== '"') fail('Expected a quoted key');
        const key = parseString();
        skip();
        if (text[i] !== ':') fail('Expected ":" after a key');
        i += 1;
        obj[key] = parseValue(depth + 1);
        skip();
        if (text[i] === ',') {
          i += 1;
          skip();
          if (text[i] === '}') {
            i += 1;
            return obj;
          }
          continue;
        }
        if (text[i] === '}') {
          i += 1;
          return obj;
        }
        fail('Expected "," or "}" in object');
      }
    }
    if (c === '[') {
      i += 1;
      const arr: JsonValue[] = [];
      skip();
      if (text[i] === ']') {
        i += 1;
        return arr;
      }
      for (;;) {
        arr.push(parseValue(depth + 1));
        skip();
        if (text[i] === ',') {
          i += 1;
          skip();
          if (text[i] === ']') {
            i += 1;
            return arr;
          }
          continue;
        }
        if (text[i] === ']') {
          i += 1;
          return arr;
        }
        fail('Expected "," or "]" in array');
      }
    }
    if (c === '"') return parseString();
    if (text.startsWith('true', i)) {
      i += 4;
      return true;
    }
    if (text.startsWith('false', i)) {
      i += 5;
      return false;
    }
    if (text.startsWith('null', i)) {
      i += 4;
      return null;
    }
    numberRe.lastIndex = i;
    const m = numberRe.exec(text);
    if (m !== null && m[0].length > 0) {
      i += m[0].length;
      return Number(m[0]);
    }
    return fail('Unexpected character');
  };

  const value = parseValue(0);
  skip();
  if (i < n) fail('Unexpected text after the end of the document');
  return value;
}

/** Parse and return an object, or throw when the document is not an object. */
export function parseJsoncObject(text: string, limits: ParseLimits = {}): JsonObject {
  const value = parseJsonc(text, limits);
  if (!isObject(value)) throw new ParseError('Expected an object at the top level', 1);
  return value;
}

// ---------- typed access helpers (never throw) ----------

export function getObject(value: unknown, key: string): JsonObject | undefined {
  if (!isObject(value)) return undefined;
  const v = Object.hasOwn(value, key) ? value[key] : undefined;
  return isObject(v) ? v : undefined;
}

export function getString(value: unknown, key: string): string | undefined {
  if (!isObject(value)) return undefined;
  const v = Object.hasOwn(value, key) ? value[key] : undefined;
  return typeof v === 'string' ? v : undefined;
}

export function getValue(value: unknown, key: string): JsonValue | undefined {
  if (!isObject(value)) return undefined;
  return Object.hasOwn(value, key) ? value[key] : undefined;
}

/** A string array; a lone string becomes a one-element array. Non-strings are dropped. */
export function getStringArray(value: unknown, key: string): string[] {
  const v = getValue(value, key);
  if (typeof v === 'string') return [v];
  if (!Array.isArray(v)) return [];
  const out: string[] = [];
  for (const item of v) {
    if (typeof item === 'string') out.push(item);
    else if (typeof item === 'number' || typeof item === 'boolean') out.push(String(item));
  }
  return out;
}

/** String-to-string map; numbers and booleans are converted, everything else dropped. */
export function getStringMap(value: unknown, key: string): Record<string, string> {
  const v = getObject(value, key);
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  if (v === undefined) return out;
  for (const k of Object.keys(v)) {
    const item = v[k];
    if (typeof item === 'string') out[k] = item;
    else if (typeof item === 'number' || typeof item === 'boolean') out[k] = String(item);
  }
  return out;
}

/** Follow a path of keys through nested objects. */
export function getPath(value: unknown, path: readonly string[]): JsonValue | undefined {
  let cur: unknown = value;
  for (const key of path) {
    if (!isObject(cur) || !Object.hasOwn(cur, key)) return undefined;
    cur = cur[key];
  }
  return cur as JsonValue | undefined;
}

/** Deterministic JSON text: object keys sorted, no whitespace. */
export function canonicalJson(value: unknown): string {
  const seen = new Set<unknown>();
  const walk = (v: unknown, depth: number): string => {
    if (depth > DEFAULT_MAX_DEPTH) return '"[too deep]"';
    if (v === null || v === undefined) return 'null';
    if (typeof v === 'string') return JSON.stringify(v);
    if (typeof v === 'number') return Number.isFinite(v) ? String(v) : 'null';
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (typeof v !== 'object') return 'null';
    if (seen.has(v)) return '"[cycle]"';
    seen.add(v);
    let out: string;
    if (Array.isArray(v)) {
      out = `[${v.map((item) => walk(item, depth + 1)).join(',')}]`;
    } else {
      const obj = v as Record<string, unknown>;
      const keys = Object.keys(obj).sort();
      out = `{${keys.map((k) => `${JSON.stringify(k)}:${walk(obj[k], depth + 1)}`).join(',')}}`;
    }
    seen.delete(v);
    return out;
  };
  return walk(value, 0);
}
