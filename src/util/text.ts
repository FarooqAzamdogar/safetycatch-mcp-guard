// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Text helpers. Everything that reaches a terminal, JSON or SARIF goes through
// `sanitize` (no invisible or control characters) and, for anything that could
// hold a credential, `redact`.

import { engine } from '../engine.ts';

/** Characters that cannot be seen or that change how text is drawn. */
export function isInvisibleCodePoint(cp: number): boolean {
  return (
    (cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) ||
    (cp >= 0x7f && cp <= 0x9f) ||
    cp === 0xad ||
    cp === 0x34f ||
    cp === 0x61c ||
    cp === 0x115f ||
    cp === 0x1160 ||
    cp === 0x17b4 ||
    cp === 0x17b5 ||
    (cp >= 0x180b && cp <= 0x180f) ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x2028 && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x206f) ||
    cp === 0x3164 ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    cp === 0xfeff ||
    cp === 0xffa0 ||
    (cp >= 0xfff9 && cp <= 0xfffb) ||
    (cp >= 0x1bca0 && cp <= 0x1bca3) ||
    (cp >= 0x1d173 && cp <= 0x1d17a) ||
    (cp >= 0xe0000 && cp <= 0xe0fff)
  );
}

export function codePointLabel(cp: number): string {
  return `<U+${cp.toString(16).toUpperCase().padStart(4, '0')}>`;
}

/**
 * Make untrusted text safe to print: invisible and control characters become
 * `<U+XXXX>`, line breaks become spaces, and the result is cut to `max`
 * characters. Lone surrogates are replaced too.
 */
export function sanitize(value: unknown, max = 160): string {
  const text = typeof value === 'string' ? value : String(value ?? '');
  let out = '';
  let count = 0;
  for (const ch of text) {
    if (count >= max) {
      out += '\u{2026}';
      break;
    }
    const cp = ch.codePointAt(0) ?? 0;
    if (cp === 0x0a || cp === 0x0d || cp === 0x09) {
      out += ' ';
    } else if (isInvisibleCodePoint(cp) || (cp >= 0xd800 && cp <= 0xdfff)) {
      out += codePointLabel(cp);
    } else {
      out += ch;
    }
    count += 1;
  }
  return out.replace(/ {2,}/g, ' ').trim();
}

/** Replace anything that looks like a credential with `[REDACTED:<type>]`. */
export function redact(text: string): string {
  if (text.length === 0) return text;
  try {
    return engine().scanSecrets(text).redacted;
  } catch {
    return '[REDACTED:unreadable]';
  }
}

/**
 * Engine-free masking for file paths: hides long token-like runs (letters and digits mixed).
 * Used where loading the engine just to print a path would be wasteful.
 */
export function maskTokens(text: string): string {
  return text.replace(/[A-Za-z0-9+=_-]{24,}/g, (run) => (/[A-Za-z]/.test(run) && /[0-9]/.test(run) ? '[REDACTED]' : run));
}

/** Sanitised and redacted excerpt for the `evidence` field. */
export function evidence(value: unknown, max = 160): string {
  const text = typeof value === 'string' ? value : String(value ?? '');
  // Redact on a bounded slice so a huge input cannot make this slow.
  return sanitize(redact(text.slice(0, 4000)), max);
}

/** 1-based line number of a character offset. */
export function lineAt(text: string, index: number): number {
  let line = 1;
  const end = Math.min(index, text.length);
  for (let i = 0; i < end; i++) if (text.charCodeAt(i) === 10) line += 1;
  return line;
}

/** 1-based line of the first occurrence of `needle`, or undefined. */
export function lineOf(text: string, needle: string): number | undefined {
  if (needle.length === 0) return undefined;
  const at = text.indexOf(needle);
  return at === -1 ? undefined : lineAt(text, at);
}

/** Cut text to `max` UTF-16 units without splitting a surrogate pair. */
export function cap(text: string, max: number): { text: string; truncated: boolean } {
  if (text.length <= max) return { text, truncated: false };
  let end = max;
  const code = text.charCodeAt(end - 1);
  if (code >= 0xd800 && code <= 0xdbff) end -= 1;
  return { text: text.slice(0, end), truncated: true };
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}
