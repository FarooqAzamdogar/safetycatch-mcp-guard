// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { renderAgentsDoc } from '../scripts/gen-agents-doc.ts';
import { renderRulesDoc } from '../scripts/gen-rules-doc.ts';
import { RULES, getRule, hasRule } from '../src/rules/catalog.ts';
import { RULE_CASES } from './rule-cases.ts';

describe('rule catalog', () => {
  test('ids are unique and follow the naming scheme', () => {
    const ids = RULES.map((r) => r.id);
    assert.equal(new Set(ids).size, ids.length);
    for (const id of ids) assert.match(id, /^[a-z]+(?:\.[a-z0-9-]+)+$/);
  });

  test('every rule has a plain title, an explanation and fix advice', () => {
    for (const r of RULES) {
      assert.ok(r.title.length >= 10 && r.title.length <= 90, `${r.id}: title length`);
      assert.ok(r.explanation.length >= 60, `${r.id}: explanation too short`);
      assert.ok(r.fix.length >= 20, `${r.id}: fix too short`);
      assert.ok(['low', 'medium', 'high', 'critical'].includes(r.severity), `${r.id}: severity`);
      assert.ok(r.surfaces.length > 0, `${r.id}: surfaces`);
      // plain language: no unexplained jargon in the headline
      assert.doesNotMatch(r.title, /\b(?:RCE|TOCTOU|exfil|payload|C2|LOLBin)\b/i, `${r.id}: jargon in title`);
    }
  });

  test('getRule and hasRule', () => {
    assert.equal(getRule('text.unicode.tags').severity, 'critical');
    assert.equal(hasRule('nope.nope'), false);
    assert.throws(() => getRule('nope.nope'));
  });

  test('every rule has a positive and a negative test case, and every case names a real rule', () => {
    const covered = new Set(RULE_CASES.map((c) => c.rule));
    assert.deepEqual(
      RULES.map((r) => r.id).filter((id) => !covered.has(id)),
      [],
    );
    for (const c of RULE_CASES) assert.ok(hasRule(c.rule), `unknown rule in cases: ${c.rule}`);
    assert.equal(covered.size, RULE_CASES.length, 'one case entry per rule');
  });

  test('docs/SUPPORTED_AGENTS.md is generated from the registry and up to date', () => {
    const onDisk = readFileSync(fileURLToPath(new URL('../docs/SUPPORTED_AGENTS.md', import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
    assert.equal(onDisk, renderAgentsDoc(), 'run "pnpm run docs:agents"');
  });

  test('docs/RULES.md is generated from the catalog and up to date', () => {
    const onDisk = readFileSync(fileURLToPath(new URL('../docs/RULES.md', import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
    assert.equal(onDisk, renderRulesDoc(), 'run "pnpm run docs:rules"');
  });
});

describe('rules: positive cases', () => {
  for (const c of RULE_CASES) {
    test(`${c.rule} is reported`, async () => {
      const ids = await c.positive();
      assert.ok(ids.includes(c.rule), `expected ${c.rule}, got [${ids.join(', ')}]`);
    });
  }
});

describe('rules: negative cases', () => {
  for (const c of RULE_CASES) {
    test(`${c.rule} is not reported`, async () => {
      const ids = await c.negative();
      assert.ok(!ids.includes(c.rule), `did not expect ${c.rule}, got [${ids.join(', ')}]`);
    });
  }
});
