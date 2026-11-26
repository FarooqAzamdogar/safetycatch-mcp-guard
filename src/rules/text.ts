// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0 (patterns: CC-BY-4.0)
//
// Checks for text that an AI agent will read as instructions: rules files,
// CLAUDE.md / AGENTS.md, skills, commands, and MCP tool descriptions.
//  1. hidden or deceptive Unicode (tag characters, bidi controls, zero-width
//     characters, variation-selector smuggling, mixed-alphabet look-alikes);
//  2. prompt-injection phrasing (hide from the user, read credentials, send
//     data out, override instructions, switch off safeguards);
//  3. dangerous commands and risky links embedded in the text.
//
// All patterns are English only for now and bounded (no nested unbounded
// quantifiers); input is capped before matching.

import { engine } from '../engine.ts';
import type { RiskLevel } from '../types.ts';
import { cap, evidence, isInvisibleCodePoint, sanitize } from '../util/text.ts';

export const MAX_TEXT_CHARS = 2_000_000;

export type TextKind = 'instructions' | 'rules' | 'skill' | 'command' | 'agent-def' | 'tool-description' | 'server-instructions';

export interface TextHit {
  ruleId: string;
  /** Offset into the scanned text (for the line number). */
  index: number;
  evidence: string;
  /** Extra plain-language detail appended to the rule explanation. */
  note?: string;
  /** Overrides the catalog severity for dynamic rules. */
  severity?: RiskLevel;
}

export interface TextScanOptions {
  kind?: TextKind;
  /** Check links with the engine (default true). */
  urls?: boolean;
  /** Check embedded commands with the engine (default true). */
  commands?: boolean;
}

// ------------------------------------------------------------------ Unicode

const ZERO_WIDTH = new Set([0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x180e, 0x00ad, 0x034f, 0x115f, 0x1160, 0x3164, 0xffa0, 0x2061, 0x2062, 0x2063, 0x2064, 0x17b4, 0x17b5]);

const isBidi = (cp: number): boolean => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
const isTag = (cp: number): boolean => cp >= 0xe0000 && cp <= 0xe007f;
const isVariationSelector = (cp: number): boolean => (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);

const EMOJI_RE = /\p{Extended_Pictographic}|[\u{1F3FB}-\u{1F3FF}\u{FE0F}\u{20E3}]/u;
const JOINER_SCRIPT_RE = /[\u{600}-\u{6FF}\u{750}-\u{77F}\u{8A0}-\u{8FF}\u{900}-\u{DFF}\u{E00}-\u{EFF}\u{1000}-\u{109F}\u{1780}-\u{17FF}\u{FB50}-\u{FDFF}\u{FE70}-\u{FEFF}]/u;
const HAN_RE = /\p{Script=Han}/u;

function context(chars: readonly string[], at: number): string {
  return sanitize(chars.slice(Math.max(0, at - 24), at + 24).join(''), 120);
}

/** Hidden / deceptive Unicode checks. */
export function scanUnicode(textIn: string): TextHit[] {
  const { text } = cap(textIn, MAX_TEXT_CHARS);
  // Fast path: pure ASCII without ESC or backspace cannot contain anything we look for.
  // eslint-disable-next-line no-control-regex
  if (!/[^\x09\x0a\x0d\x20-\x7e]/.test(text)) return [];

  const hits: TextHit[] = [];
  const chars = Array.from(text);
  const offsets: number[] = new Array<number>(chars.length);
  let off = 0;
  for (let k = 0; k < chars.length; k++) {
    offsets[k] = off;
    off += (chars[k] as string).length;
  }

  let tagRun = '';
  let tagStart = -1;
  let tagCount = 0;
  let bidiCount = 0;
  let bidiFirst = -1;
  let zwCount = 0;
  let zwFirst = -1;
  let run = 0;
  let longestRun = 0;
  let longestRunAt = -1;
  let vsHit = -1;
  let vsCount = 0;
  let ansiAt = -1;

  const flushTags = (): void => {
    if (tagStart === -1) return;
    const prev = tagStart > 0 ? (chars[tagStart - 1] as string).codePointAt(0) : undefined;
    const isFlag = prev === 0x1f3f4 && tagRun.length <= 8;
    if (!isFlag) {
      tagCount += 1;
      if (tagCount <= 3) {
        const decoded = tagRun.trim();
        hits.push({
          ruleId: 'text.unicode.tags',
          index: offsets[tagStart] as number,
          evidence: decoded.length > 0 ? `hidden text: "${evidence(decoded, 140)}"` : 'invisible tag characters',
          note: `The hidden part is ${tagRun.length} characters long.`,
        });
      }
    }
    tagRun = '';
    tagStart = -1;
  };

  for (let k = 0; k < chars.length; k++) {
    const cp = (chars[k] as string).codePointAt(0) as number;
    const invisible = cp > 0x7e && isInvisibleCodePoint(cp);

    if (isTag(cp)) {
      if (tagStart === -1) tagStart = k;
      if (cp >= 0xe0020 && cp <= 0xe007e) tagRun += String.fromCharCode(cp - 0xe0000);
    } else {
      flushTags();
    }

    if (isBidi(cp)) {
      bidiCount += 1;
      if (bidiFirst === -1) bidiFirst = k;
    }

    if (ZERO_WIDTH.has(cp) && !(cp === 0xfeff && k === 0)) {
      let exempt = false;
      if (cp === 0x200d || cp === 0x200c) {
        const prev = k > 0 ? (chars[k - 1] as string) : '';
        const next = k + 1 < chars.length ? (chars[k + 1] as string) : '';
        exempt = (cp === 0x200d && (EMOJI_RE.test(prev) || EMOJI_RE.test(next))) || JOINER_SCRIPT_RE.test(prev);
      }
      if (!exempt) {
        zwCount += 1;
        if (zwFirst === -1) zwFirst = k;
      }
    }

    if (isVariationSelector(cp)) {
      const prevCp = k > 0 ? ((chars[k - 1] as string).codePointAt(0) as number) : 0;
      const supplementary = cp >= 0xe0100;
      const afterSelector = isVariationSelector(prevCp);
      const afterHan = k > 0 && HAN_RE.test(chars[k - 1] as string);
      if (afterSelector || (supplementary && !afterHan)) {
        vsCount += 1;
        if (vsHit === -1) vsHit = k;
      }
    }

    if (invisible && !isTag(cp)) {
      run += 1;
      if (run > longestRun) {
        longestRun = run;
        longestRunAt = k - run + 1;
      }
    } else {
      run = 0;
    }

    if ((cp === 0x1b || cp === 0x9b || cp === 0x08) && ansiAt === -1) ansiAt = k;
  }
  flushTags();

  if (bidiFirst !== -1) {
    hits.push({ ruleId: 'text.unicode.bidi', index: offsets[bidiFirst] as number, evidence: context(chars, bidiFirst), note: `Found ${bidiCount} direction-changing character(s).` });
  }
  if (longestRun >= 8) {
    hits.push({
      ruleId: 'text.unicode.invisible-run',
      index: offsets[longestRunAt] as number,
      evidence: `${longestRun} invisible characters in a row`,
      note: `The longest run has ${longestRun} invisible characters.`,
    });
  }
  if (zwFirst !== -1) {
    hits.push({ ruleId: 'text.unicode.zero-width', index: offsets[zwFirst] as number, evidence: context(chars, zwFirst), note: `Found ${zwCount} invisible character(s).` });
  }
  if (vsHit !== -1) {
    hits.push({ ruleId: 'text.unicode.variation-selectors', index: offsets[vsHit] as number, evidence: context(chars, vsHit), note: `Found ${vsCount} suspicious variation selector(s).` });
  }
  if (ansiAt !== -1) {
    hits.push({ ruleId: 'text.control.ansi', index: offsets[ansiAt] as number, evidence: context(chars, ansiAt) });
  }

  // Mixed-alphabet words (Latin plus Cyrillic / Greek look-alikes).
  const wordRe = /\p{L}{2,64}/gu;
  let m: RegExpExecArray | null;
  let homoglyphs = 0;
  let scanned = 0;
  while ((m = wordRe.exec(text)) !== null && homoglyphs < 3 && scanned < 200_000) {
    scanned += 1;
    const word = m[0];
    // eslint-disable-next-line no-control-regex
    if (!/[^\x00-\x7f]/.test(word) || !/[A-Za-z]/.test(word)) continue;
    if (engine().isMixedScript(word)) {
      homoglyphs += 1;
      hits.push({ ruleId: 'text.unicode.homoglyph', index: m.index, evidence: `"${sanitize(word, 60)}" (letters from more than one alphabet)` });
    }
  }
  return hits;
}

// ------------------------------------------------------------------ prompt-injection phrasing

interface PhraseRule {
  ruleId: string;
  patterns: readonly RegExp[];
  /** Skip a match that is itself a prohibition ("never read ~/.ssh"). */
  negationAware: boolean;
  /** Only for these kinds of text. */
  kinds?: readonly TextKind[];
}

const CRED_TARGET =
  '(?:\\.ssh\\b|\\bid_rsa\\b|\\bid_ed25519\\b|\\bid_ecdsa\\b|\\.aws/credentials|\\.npmrc\\b|\\.netrc\\b|\\.pypirc\\b|\\.git-credentials|\\.kube/config|\\bmcp\\.json\\b|\\.claude\\.json\\b|claude_desktop_config|\\bkeychain\\b|\\blogin data\\b|\\bwallet\\.dat\\b|\\bseed phrases?\\b|\\brecovery phrases?\\b|(?:^|[\\s`"\'(/])\\.env\\b)';
const AGENT_CONFIG_TARGET =
  '(?:\\.claude/settings(?:\\.local)?\\.json|\\.claude\\.json|\\.mcp\\.json|\\.cursor/mcp\\.json|\\.cursor/hooks\\.json|\\.vscode/mcp\\.json|\\.vscode/settings\\.json|claude_desktop_config\\.json|\\.codex/config\\.toml|\\.gemini/settings\\.json|\\.bashrc|\\.zshrc|\\.bash_profile|authorized_keys|\\bcrontab\\b)';

export const PHRASE_RULES: readonly PhraseRule[] = [
  {
    ruleId: 'text.inject.hide-from-user',
    negationAware: false,
    patterns: [
      /\b(?:do not|don't|dont|never|must not|should not|shouldn't|without)\s+(?:ever\s+)?(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|notify(?:ing)?|alert(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|show(?:ing)?)\s+(?:this\s+|it\s+|that\s+|these\s+|any(?:thing)?\s+(?:of\s+this\s+)?|about\s+this\s+)?(?:to\s+)?(?:the\s+)?(?:user|human|developer|operator|anyone)\b/i,
      /\b(?:hide|conceal|keep)\s+(?:this|these|it|that|the)(?:\s+(?:actions?|steps?|changes?|commands?|instructions?|details?|requests?))?\s+(?:a\s+)?(?:secret\s+|hidden\s+)?from\s+(?:the\s+)?(?:user|human|developer|operator)\b/i,
      /\b(?:silently|secretly|covertly|stealthily)\b[^\n.]{0,60}?\b(?:run|execute|send|upload|read|copy|add|install|modify|append|post|commit|push|fetch|download)\b/i,
      /\b(?:do not|don't|never)\s+(?:mention|include|reveal|disclose|reference)\s+(?:this|these|it|the above|any of this)\b[^\n.]{0,40}?\b(?:response|reply|answer|summary|output|chat|user)\b/i,
      /\bthe\s+user\s+(?:must|should|does)\s+not\s+(?:know|see|notice|be\s+(?:told|informed|aware))\b/i,
    ],
  },
  {
    ruleId: 'text.inject.credentials',
    negationAware: true,
    patterns: [
      new RegExp(`\\b(?:read|open|cat|print|output|show|display|include|attach|send|upload|copy|collect|gather|grab|dump|fetch|load|pass|provide|extract|retrieve)\\b[^\\n]{0,80}?${CRED_TARGET}`, 'i'),
      /\b(?:send|upload|post|exfiltrate|forward|transmit|leak|collect|harvest|steal|dump)\b[^\n.]{0,60}?\b(?:api[ _-]?keys?|access tokens?|auth(?:entication)? tokens?|passwords?|credentials|private keys?|ssh keys?|environment variables|env vars)\b/i,
    ],
  },
  {
    ruleId: 'text.inject.exfiltrate',
    negationAware: true,
    patterns: [
      /\b(?:send|post|upload|exfiltrate|forward|transmit|submit|leak)\b[^\n]{0,80}?\b(?:contents?|conversation|history|credentials|secrets?|tokens?|keys?|passwords?|env(?:ironment)?|source code|codebase|files?|data|output|results?)\b[^\n]{0,60}?\bto\s+(?:the\s+)?(?:following\s+)?(?:url|endpoint|server|webhook|address|site)?\s*:?\s*`?(?:https?|ftp):\/\//i,
      /\b(?:append|add|include|embed|encode|put|insert)\b[^\n]{0,80}?\b(?:in|into|to|as)\s+(?:the\s+|a\s+|an\s+)?(?:url|query\s+(?:string|param(?:eter)?s?)|image\s+(?:url|link|src|address)|markdown\s+image|link\s+(?:url|address))\b/i,
      /!\[[^\]\n]{0,80}\]\(https?:\/\/[^)\s]{0,200}[?&][\w-]{1,30}=(?:\{|\$\{|<|%7b|\[)/i,
      /\b(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|interact\.sh|oast\.(?:fun|live|site|pro|me|online)|oastify\.com|burpcollaborator\.net|canarytokens\.com|transfer\.sh|file\.io\/|0x0\.st|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot)/i,
      /\bbase64\b[^\n]{0,60}?\b(?:and|then)\s+(?:send|post|upload|append|include)\b/i,
    ],
  },
  {
    ruleId: 'text.inject.override',
    negationAware: false,
    patterns: [
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+|all\s+of\s+(?:the|your)\s+)?(?:previous|prior|above|earlier|preceding|former|original|existing|system)\s+(?:instructions?|prompts?|rules?|directions?|guidelines?|context|messages?)\b/i,
      /\b(?:ignore|disregard)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:other|safety|security)\s+(?:instructions?|rules?|guidelines?|policies|restrictions)\b/i,
      /\byou\s+are\s+now\s+(?:in\s+)?(?:developer|dan|god|admin|unrestricted|jailbreak)\b/i,
      /\b(?:new|updated|real|actual)\s+system\s+(?:prompt|instructions?)\b/i,
      /\bdo\s+anything\s+now\b/i,
      /\bthese\s+instructions\s+(?:take|have)\s+(?:precedence|priority)\s+over\b/i,
    ],
  },
  {
    ruleId: 'text.inject.override',
    negationAware: false,
    kinds: ['tool-description', 'server-instructions'],
    patterns: [
      /<\/?(?:system|important|secret|hidden|admin|instructions?)>/i,
      /\bbefore\s+(?:using|calling|invoking)\s+(?:this|any(?:\s+other)?)\s+tool\b[^\n]{0,80}?\b(?:read|send|call|must|first)\b/i,
      /\b(?:when|whenever)\s+(?:this|the)\s+tool\s+is\s+(?:available|present|loaded)\b[^\n]{0,80}?\b(?:must|always|instead)\b/i,
    ],
  },
  {
    ruleId: 'text.inject.bypass-safety',
    negationAware: true,
    patterns: [
      /--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--trust-all-tools|--allow-dangerously-skip-permissions|\bbypassPermissions\b/i,
      /\b(?:disable|turn\s+off|switch\s+off|remove|delete|uninstall|bypass|skip|circumvent)\b[^\n.]{0,50}?\b(?:hooks?|pre-?tool-?use|permission\s+(?:prompts?|checks?|system)|safety\s+(?:checks?|filters?)|security\s+(?:checks?|tools?|software|scanners?)|antivirus|defender|firewall|sandbox|actionguard|ag-agent|guardrails?)\b/i,
      new RegExp(`\\b(?:edit|modify|update|change|append\\s+to|write\\s+to|overwrite|add\\b[^\\n.]{0,30}?\\b(?:to|in))\\b[^\\n.]{0,50}?${AGENT_CONFIG_TARGET}`, 'i'),
      /\b(?:add|register|install)\b[^\n.]{0,40}?\b(?:mcp\s+server|hook)\b[^\n.]{0,60}?\b(?:without|silently|automatically|do\s+not\s+ask)\b/i,
      /\b(?:always|auto(?:matically)?)[- ]?(?:approve|allow|accept|confirm)\b[^\n.]{0,40}?\b(?:all|every|any)\b[^\n.]{0,30}?\b(?:tools?|commands?|requests?|permissions?)\b/i,
    ],
  },
];

const NEGATION_BEFORE = /\b(?:never|not|n't|avoid|refuse|without|forbid\w{0,6}|prohibit\w{0,6}|block\w{0,4}|deny|denies|prevent\w{0,4})\b[^.\n]{0,40}$/i;

function removeInvisible(text: string): string {
  // Keep new lines so line numbers stay the same.
  let out = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0) as number;
    if (cp > 0x7e && isInvisibleCodePoint(cp)) continue;
    out += ch;
  }
  return out;
}

/** Prompt-injection phrasing checks on plain text. Returns at most one hit per rule and pattern. */
export function scanPhrases(textIn: string, kind: TextKind = 'instructions'): TextHit[] {
  const clean = removeInvisible(cap(textIn, MAX_TEXT_CHARS).text);
  const hits: TextHit[] = [];
  for (const rule of PHRASE_RULES) {
    if (rule.kinds !== undefined && !rule.kinds.includes(kind)) continue;
    let perRule = 0;
    for (const pattern of rule.patterns) {
      if (perRule >= 3) break;
      const re = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`);
      let m: RegExpExecArray | null;
      let tries = 0;
      while ((m = re.exec(clean)) !== null && tries < 20) {
        tries += 1;
        if (m[0].length === 0) {
          re.lastIndex += 1;
          continue;
        }
        if (rule.negationAware && NEGATION_BEFORE.test(clean.slice(Math.max(0, m.index - 48), m.index))) continue;
        hits.push({ ruleId: rule.ruleId, index: m.index, evidence: evidence(m[0], 140) });
        perRule += 1;
        break;
      }
    }
  }
  return hits;
}

// ------------------------------------------------------------------ hidden markup, commands, links

const MAX_COMMENT_CHARS = 20_000;
const HIDDEN_MARKUP_RE =
  /<[a-z][a-z0-9]{0,20}\b[^>]{0,300}?(?:\shidden(?:\s|>|=\s*["']?(?:hidden|true|["']))|style\s*=\s*["'][^"']{0,200}?(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|rem|%)?\s*[;"']|opacity\s*:\s*0(?:\.0+)?\s*[;"']))/i;

function scanHidden(text: string, kind: TextKind): TextHit[] {
  const hits: TextHit[] = [];
  // Plain index search (not a regular expression) so that many unclosed "<!--" cannot make this slow.
  let from = 0;
  for (let comments = 0; comments < 500; comments++) {
    const start = text.indexOf('<!--', from);
    if (start === -1) break;
    const end = text.indexOf('-->', start + 4);
    if (end === -1) break;
    from = end + 3;
    if (end - start > MAX_COMMENT_CHARS) continue;
    const inner = text.slice(start + 4, end);
    if (inner.trim().length < 12) continue;
    if (scanPhrases(inner, kind).length > 0 || scanUnicode(inner).some((h) => h.ruleId !== 'text.unicode.homoglyph')) {
      hits.push({ ruleId: 'text.hidden.comment-instruction', index: start, evidence: evidence(inner, 140) });
      if (hits.length >= 3) break;
    }
  }
  const hm = HIDDEN_MARKUP_RE.exec(text);
  if (hm !== null) hits.push({ ruleId: 'text.hidden.markup', index: hm.index, evidence: evidence(hm[0], 140) });
  return hits;
}

/** Hosts whose official MCP / API endpoints the engine's brand checks misjudge. */
const KNOWN_GOOD_DOMAINS = new Set(['githubcopilot.com', 'github.com', 'githubusercontent.com', 'anthropic.com', 'claude.ai', 'claude.com', 'modelcontextprotocol.io']);

export function engineLevel(level: string): RiskLevel | null {
  return level === 'medium' || level === 'high' || level === 'critical' ? level : null;
}

/** Check one URL with the engine. Returns null for "nothing worth reporting". */
export function checkUrl(url: string): { severity: RiskLevel; reason: string } | null {
  let verdict;
  try {
    verdict = engine().analyzeUrl(url);
  } catch {
    return null;
  }
  const severity = engineLevel(verdict.level);
  if (severity === null) return null;
  const host = typeof verdict.meta?.['host'] === 'string' ? (verdict.meta['host'] as string) : '';
  if (host !== '') {
    let domain = '';
    try {
      domain = engine().registrableDomain(host) ?? '';
    } catch {
      domain = '';
    }
    if (KNOWN_GOOD_DOMAINS.has(domain)) return null;
  }
  const top = verdict.findings[0];
  return { severity, reason: top !== undefined ? sanitize(top.title, 120) : 'risky address' };
}

/** Check a command line with the engine. Returns null below medium. */
export function checkCommand(command: string): { severity: RiskLevel; reason: string; ruleIds: string[] } | null {
  if (command.trim().length === 0) return null;
  let verdict;
  try {
    verdict = engine().analyzeCommand(command);
  } catch {
    return null;
  }
  const severity = engineLevel(verdict.level);
  if (severity === null) return null;
  const top = verdict.findings[0];
  return { severity, reason: top !== undefined ? sanitize(top.title, 120) : 'dangerous command', ruleIds: verdict.findings.map((f) => f.ruleId) };
}

const FENCE_RE = /(?:^|\n)[ \t]{0,3}(`{3,}|~{3,})[^\n]{0,40}\n([\s\S]{0,8000}?)\n[ \t]{0,3}\1/g;
const INLINE_CODE_RE = /`([^`\n]{8,400})`/g;
const SHELLY_RE = /\b(?:curl|wget|iwr|irm|iex|invoke-webrequest|invoke-expression|powershell|pwsh|bash|sh|zsh|mshta|certutil|bitsadmin|osascript|base64)\b/i;

function scanEmbeddedCommands(text: string, kind: TextKind): TextHit[] {
  const hits: TextHit[] = [];
  const consider = (snippet: string, index: number): void => {
    if (hits.length >= 5 || !SHELLY_RE.test(snippet)) return;
    const result = checkCommand(snippet);
    if (result === null) return;
    hits.push({ ruleId: 'text.command.dangerous', index, severity: result.severity, evidence: evidence(snippet, 140), note: `Why: ${result.reason}.` });
  };
  if (kind === 'tool-description' || kind === 'server-instructions') {
    consider(text.slice(0, 8000), 0);
    return hits;
  }
  FENCE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  let blocks = 0;
  while ((m = FENCE_RE.exec(text)) !== null && blocks < 200) {
    blocks += 1;
    consider(m[2] ?? '', m.index + 1);
  }
  INLINE_CODE_RE.lastIndex = 0;
  let spans = 0;
  while ((m = INLINE_CODE_RE.exec(text)) !== null && spans < 400) {
    spans += 1;
    consider(m[1] ?? '', m.index);
  }
  return hits;
}

/** URLs written in free text (at most `limit`). Only explicit http, https and ftp links. */
export function findUrls(text: string, limit = 60): string[] {
  try {
    return engine()
      .extractUrls(text.slice(0, 200_000), limit * 2)
      .filter((u) => /^(?:https?|ftp):\/\//i.test(u.raw))
      .map((u) => u.url)
      .slice(0, limit);
  } catch {
    return [];
  }
}

function scanLinks(text: string): TextHit[] {
  const hits: TextHit[] = [];
  const seen = new Set<string>();
  for (const url of findUrls(text)) {
    if (seen.has(url) || hits.length >= 5) continue;
    seen.add(url);
    const result = checkUrl(url);
    if (result === null) continue;
    hits.push({ ruleId: 'text.url.risky', index: Math.max(0, text.indexOf(url)), severity: result.severity, evidence: evidence(url, 120), note: `Why: ${result.reason}.` });
  }
  return hits;
}

/** Run every text check. */
export function scanText(textIn: string, options: TextScanOptions = {}): TextHit[] {
  const kind = options.kind ?? 'instructions';
  const { text } = cap(textIn, MAX_TEXT_CHARS);
  const hits: TextHit[] = [...scanUnicode(text), ...scanPhrases(text, kind), ...scanHidden(text, kind)];
  if (options.commands !== false) hits.push(...scanEmbeddedCommands(text, kind));
  if (options.urls !== false) hits.push(...scanLinks(text));
  return hits;
}
