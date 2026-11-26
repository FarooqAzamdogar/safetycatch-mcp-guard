// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Generate docs/RULES.md from the rule catalog:  pnpm run docs:rules
// A test compares the file with this output, so the document cannot drift.

import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { RULES, type RuleCategory } from '../src/rules/catalog.ts';

const CATEGORY_TITLES: Readonly<Record<RuleCategory, string>> = {
  mcp: 'MCP servers',
  secret: 'Secrets',
  hook: 'Hooks and helper commands',
  permission: 'Permissions',
  settings: 'Settings',
  text: 'Instruction text (rules files, skills, tool descriptions)',
  skill: 'Skills, commands and sub-agents',
  'ai-cli': 'AI CLI misuse in project code',
  config: 'Files that could not be checked',
  action: 'Live actions (Claude Code hook) and automatic commands',
};

const SURFACE_NAMES = { scan: '`scan`', probe: '`--probe`', hook: 'Claude Code hook' } as const;

export function renderRulesDoc(): string {
  const out: string[] = [
    '# Rules',
    '',
    '<!-- Generated from src/rules/catalog.ts by "pnpm run docs:rules". Do not edit by hand. -->',
    '',
    `safetycatch-mcp-guard has ${RULES.length} rules. Each one is declarative data in \`src/rules/catalog.ts\`: an id, a severity, a plain-language title, an explanation, fix advice and the places where it applies. Detection code refers to rules only by id.`,
    '',
    'Severity scale (shared by the whole SafetyCatch suite): `low`, `medium`, `high`, `critical`. Rules marked *dynamic* take their severity from the engine verdict (`analyzeCommand`, `analyzeUrl`) or from where the file lives (a project file is treated more strictly than your own).',
    '',
    'Where a rule applies: `scan` (static check of files), `--probe` (tool descriptions and instructions returned by a started MCP server), Claude Code hook (live tool calls).',
    '',
    'Exit codes: `scan` exits 1 when the worst finding is `medium` and 2 when it is `high` or `critical`. The hook blocks `high` and `critical` and asks for `medium` (both configurable).',
    '',
    '## How to add a rule',
    '',
    '1. Add an entry to `RULES` in `src/rules/catalog.ts` (id, severity, category, title, explanation, fix, surfaces). Write for a non-expert: what was seen, why it is risky, what to do.',
    '2. Report it from the detection code in `src/rules/` with `{ ruleId, evidence, note }`. Evidence must go through `evidence()` so it is sanitised and redacted.',
    '3. Add one positive and one negative case to `test/rule-cases.ts`. Build attack-like samples at run time (`arm()`, `tags()`, `cp()`); never type them into a file.',
    '4. Run `pnpm run docs:rules` and `pnpm run check`.',
    '',
    'Regular expressions must be bounded (no nested unbounded quantifiers) and run on capped input.',
    '',
  ];
  const categories = [...new Set(RULES.map((r) => r.category))];
  for (const category of categories) {
    out.push(`## ${CATEGORY_TITLES[category]}`, '');
    for (const r of RULES.filter((x) => x.category === category)) {
      out.push(`### \`${r.id}\``, '', `**${r.title}** - severity: ${r.severity}${r.dynamic === true ? ' (dynamic)' : ''} - applies to: ${r.surfaces.map((s) => SURFACE_NAMES[s]).join(', ')}`, '', r.explanation, '', `*What to do:* ${r.fix}`, '');
    }
  }
  out.push('---', '', 'Rule texts and patterns are licensed under CC-BY-4.0 (see `src/rules/README.md`).', '');
  return out.join('\n');
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const target = fileURLToPath(new URL('../docs/RULES.md', import.meta.url));
  writeFileSync(target, renderRulesDoc());
  console.log(`wrote ${target}`);
}
