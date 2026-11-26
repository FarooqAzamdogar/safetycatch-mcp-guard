// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { splitFrontMatter } from '../src/parsers/frontmatter.ts';
import { ParseError, canonicalJson, getPath, getString, getStringArray, getStringMap, isObject, parseJsonc, parseJsoncObject } from '../src/parsers/json.ts';
import { effectiveWords, foldHome, normalizeCommand, programName, splitCommands } from '../src/parsers/shell.ts';
import { parseToml } from '../src/parsers/toml.ts';
import { parseYaml } from '../src/parsers/yaml.ts';
import { cp } from './helpers.ts';

describe('JSON / JSONC parser', () => {
  test('parses plain JSON like JSON.parse', () => {
    const text = '{"a": [1, 2.5, -3e2, true, false, null], "b": {"c": "d\\n\\u0041"}}';
    assert.deepEqual(JSON.parse(JSON.stringify(parseJsonc(text))), JSON.parse(text));
  });

  test('accepts line comments, block comments and trailing commas', () => {
    const doc = parseJsoncObject('// settings\n{\n  /* servers */ "servers": { "a": { "command": "node", }, },\n  "list": [1, 2, ],\n}\n');
    assert.equal(getPath(doc, ['servers', 'a', 'command']), 'node');
    assert.deepEqual(getStringArray(doc, 'list'), ['1', '2']);
  });

  test('skips a byte order mark', () => {
    assert.deepEqual(JSON.parse(JSON.stringify(parseJsonc(`${cp(0xfeff)}{"a":1}`))), { a: 1 });
  });

  test('does not treat // inside a string as a comment', () => {
    assert.equal(getString(parseJsoncObject('{"url": "https://example.com/x"}'), 'url'), 'https://example.com/x');
  });

  test('keys named __proto__ and constructor are plain data and pollute nothing', () => {
    const doc = parseJsoncObject('{"__proto__": {"polluted": true}, "constructor": {"prototype": {"polluted": true}}}');
    assert.equal(({} as Record<string, unknown>)['polluted'], undefined);
    assert.equal(Object.getPrototypeOf(doc), null);
    assert.ok(Object.hasOwn(doc, '__proto__'));
    assert.ok(isObject(doc['__proto__']));
  });

  test('rejects nesting deeper than the limit instead of overflowing the stack', () => {
    const deep = '['.repeat(100_000) + ']'.repeat(100_000);
    assert.throws(() => parseJsonc(deep), ParseError);
    assert.throws(() => parseJsonc('{"a":'.repeat(70) + '1' + '}'.repeat(70)), /Nested too deeply/);
  });

  test('rejects documents with too many values', () => {
    assert.throws(() => parseJsonc(`[${'1,'.repeat(50)}1]`, { maxNodes: 20 }), /Too many values/);
  });

  test('reports the line of a syntax error', () => {
    try {
      parseJsonc('{\n  "a": 1,\n  "b" 2\n}');
      assert.fail('should have thrown');
    } catch (err) {
      assert.ok(err instanceof ParseError);
      assert.equal(err.line, 3);
    }
  });

  for (const bad of ['', '{', '{"a":}', '{"a" 1}', '[1 2]', '{"a":1} x', '"unterminated', '{"a":"line\nbreak"}', '{a:1}', 'undefined', '{"a":01}', '/* never closed', '{"a":"\\x"}', '{"a":"\\u12G4"}']) {
    test(`rejects malformed input ${JSON.stringify(bad.slice(0, 16))}`, () => {
      assert.throws(() => parseJsonc(bad), ParseError);
    });
  }

  test('parseJsoncObject refuses a non-object document', () => {
    assert.throws(() => parseJsoncObject('[1]'), ParseError);
  });

  test('typed getters never throw on wrong shapes', () => {
    const doc = parseJsoncObject('{"s": 5, "arr": "single", "map": {"a": 1, "b": true, "c": [1]}}');
    assert.equal(getString(doc, 's'), undefined);
    assert.deepEqual(getStringArray(doc, 'arr'), ['single']);
    assert.deepEqual({ ...getStringMap(doc, 'map') }, { a: '1', b: 'true' });
    assert.equal(getPath(null, ['a']), undefined);
    assert.deepEqual(getStringArray(undefined, 'x'), []);
  });

  test('canonicalJson sorts keys and is stable', () => {
    assert.equal(canonicalJson({ b: 1, a: [2, { d: null, c: 'x' }] }), '{"a":[2,{"c":"x","d":null}],"b":1}');
    assert.equal(canonicalJson({ a: 1, b: 2 }), canonicalJson({ b: 2, a: 1 }));
  });
});

describe('TOML subset parser', () => {
  test('parses a Codex-style config', () => {
    const doc = parseToml(
      [
        '# comment',
        'model = "gpt-test"',
        'approval_policy = "never" # trailing comment',
        'notify = ["python3", "/tmp/notify.py"]',
        'count = 1_000',
        'ratio = 0.5',
        'flag = true',
        '',
        '[mcp_servers.docs]',
        'command = "npx"',
        'args = [',
        '  "-y",',
        '  "docs-mcp@1.2.3", # pinned',
        ']',
        'env = { TOKEN = "abc", "quoted key" = "v" }',
        '',
        '[mcp_servers."my server"]',
        "url = 'https://mcp.example.com/mcp'",
        '',
        '[projects."/home/user/app"]',
        'trust_level = "trusted"',
        '',
        '[[profiles]]',
        'name = "a"',
        '[[profiles]]',
        'name = "b"',
      ].join('\n'),
    );
    assert.equal(getString(doc, 'approval_policy'), 'never');
    assert.deepEqual(getStringArray(doc, 'notify'), ['python3', '/tmp/notify.py']);
    assert.equal(doc['count'], 1000);
    assert.equal(doc['flag'], true);
    assert.deepEqual(getStringArray(getPath(doc, ['mcp_servers', 'docs']), 'args'), ['-y', 'docs-mcp@1.2.3']);
    assert.equal(getPath(doc, ['mcp_servers', 'docs', 'env', 'quoted key']), 'v');
    assert.equal(getPath(doc, ['mcp_servers', 'my server', 'url']), 'https://mcp.example.com/mcp');
    assert.equal(getPath(doc, ['projects', '/home/user/app', 'trust_level']), 'trusted');
    assert.equal((doc['profiles'] as unknown[]).length, 2);
  });

  test('handles string forms: escapes, literal and multi-line strings', () => {
    const doc = parseToml(['a = "tab\\there \\"q\\" \\u{41}"'.replace('\\u{41}', '\\x41'), "b = 'C:\\Users\\x'", 'c = """', 'line one', 'line two"""', "d = '''", 'raw \\n text', "'''", 'e = """ends with quote""""'].join('\n'));
    assert.equal(doc['a'], 'tab\there "q" A');
    assert.equal(doc['b'], 'C:\\Users\\x');
    assert.equal(doc['c'], 'line one\nline two');
    assert.equal(doc['d'], 'raw \\n text\n');
    assert.equal(doc['e'], 'ends with quote"');
  });

  test('handles dotted keys, numbers in other bases and dates', () => {
    const doc = parseToml('a.b.c = 1\nhex = 0xFF\noct = 0o17\nbin = 0b101\nneg = -4\nexp = 1e3\nwhen = 2026-11-26T10:00:00Z\nday = 2026-11-26 10:00:00');
    assert.equal(getPath(doc, ['a', 'b', 'c']), 1);
    assert.equal(doc['hex'], 255);
    assert.equal(doc['oct'], 15);
    assert.equal(doc['bin'], 5);
    assert.equal(doc['neg'], -4);
    assert.equal(doc['exp'], 1000);
    assert.equal(doc['when'], '2026-11-26T10:00:00Z');
    assert.equal(doc['day'], '2026-11-26 10:00:00');
  });

  test('a table named __proto__ is plain data', () => {
    const doc = parseToml('[__proto__]\npolluted = true\n[a.constructor.prototype]\npolluted = true\n');
    assert.equal(({} as Record<string, unknown>)['polluted'], undefined);
    assert.equal(getPath(doc, ['__proto__', 'polluted']), true);
  });

  for (const bad of ['a = ', 'a = "unterminated', '[table', 'a = [1, 2', 'a = {b = 1', '= 1', 'a = what', 'a = 1 2', '[[x]', 'a = """never closed', "a = 'line\nbreak'"]) {
    test(`rejects malformed input ${JSON.stringify(bad.slice(0, 18))}`, () => {
      assert.throws(() => parseToml(bad), ParseError);
    });
  }

  test('rejects arrays nested deeper than the limit', () => {
    assert.throws(() => parseToml(`a = ${'['.repeat(5000)}${']'.repeat(5000)}`), /Nested too deeply/);
  });
});

describe('YAML subset parser', () => {
  const workflow = [
    'name: AI review',
    'on:',
    '  pull_request_target:',
    '    types: [opened, synchronize]',
    '  issue_comment:',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  review:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@abc # v5',
    '      - name: Run',
    '        run: |',
    '          echo one',
    '          echo "two: three"',
    '        env:',
    '          TOKEN: ${{ secrets.TOKEN }}',
    '      - run: >-',
    '          folded',
    '          text',
  ].join('\n');

  test('parses a GitHub Actions workflow and keeps "on" as a key', () => {
    const doc = parseYaml(workflow);
    assert.ok(isObject(doc));
    assert.deepEqual(Object.keys(getPath(doc, ['on']) as object), ['pull_request_target', 'issue_comment']);
    assert.deepEqual(getPath(doc, ['on', 'pull_request_target', 'types']), ['opened', 'synchronize']);
    const steps = getPath(doc, ['jobs', 'review', 'steps']) as unknown[];
    assert.equal(steps.length, 3);
    assert.equal(getString(steps[0], 'uses'), 'actions/checkout@abc');
    assert.equal(getString(steps[1], 'run'), 'echo one\necho "two: three"\n');
    assert.equal(getPath(steps[1], ['env', 'TOKEN']), '${{ secrets.TOKEN }}');
    assert.equal(getString(steps[2], 'run'), 'folded text');
  });

  test('parses scalars with their types', () => {
    const doc = parseYaml('a: 1\nb: 2.5\nc: true\nd: null\ne: ~\nf: "quoted # not a comment"\ng: \'it\'\'s\'\nh: plain text # comment\ni: 0123\nj:\n');
    assert.deepEqual(JSON.parse(JSON.stringify(doc)), { a: 1, b: 2.5, c: true, d: null, e: null, f: 'quoted # not a comment', g: "it's", h: 'plain text', i: '0123', j: null });
  });

  test('parses lists at the same indentation as their key, nested lists and flow maps', () => {
    const doc = parseYaml('items:\n- a\n- b\nnested:\n  - - x\n    - y\n  - {k: v, n: 2}\nurls: [https://example.com/a, "b, c"]\n');
    assert.deepEqual(JSON.parse(JSON.stringify(doc)), { items: ['a', 'b'], nested: [['x', 'y'], { k: 'v', n: 2 }], urls: ['https://example.com/a', 'b, c'] });
  });

  test('parses flow collections that span lines', () => {
    assert.deepEqual(JSON.parse(JSON.stringify(parseYaml('a: [1,\n  2,\n  3]\nb: ok\n'))), { a: [1, 2, 3], b: 'ok' });
  });

  test('block scalar chomping: clip, strip and keep', () => {
    const doc = parseYaml('clip: |\n  x\n\nstrip: |-\n  x\n\nkeep: |+\n  x\n\nafter: 1\n');
    assert.deepEqual(JSON.parse(JSON.stringify(doc)), { clip: 'x\n', strip: 'x', keep: 'x\n\n', after: 1 });
  });

  test('aliases are never expanded (no expansion bombs)', () => {
    const bomb = ['a: &a ["x","x","x","x","x","x","x","x","x"]', 'b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]', 'c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]', 'd: [*c,*c,*c,*c,*c,*c,*c,*c,*c]'].join('\n');
    const doc = parseYaml(bomb);
    assert.ok(JSON.stringify(doc).length < 600);
    assert.deepEqual(getPath(doc, ['d']), Array(9).fill('*c'));
  });

  test('reads only the first document of a stream', () => {
    assert.deepEqual(JSON.parse(JSON.stringify(parseYaml('---\na: 1\n---\nb: 2\n'))), { a: 1 });
  });

  test('keys named __proto__ are plain data', () => {
    const doc = parseYaml('__proto__:\n  polluted: true\n');
    assert.equal(({} as Record<string, unknown>)['polluted'], undefined);
    assert.equal(getPath(doc, ['__proto__', 'polluted']), true);
  });

  test('rejects tabs for indentation, over-deep nesting and too many lines', () => {
    assert.throws(() => parseYaml('a:\n\tb: 1\n'), ParseError);
    let deep = '';
    for (let i = 0; i < 200; i++) deep += `${' '.repeat(i)}k${i}:\n`;
    assert.throws(() => parseYaml(deep), /Nested too deeply/);
    assert.throws(() => parseYaml('a: 1\n'.repeat(60), { maxLines: 50 }), /Too many lines/);
    assert.throws(() => parseYaml(`a: ${'['.repeat(300)}`), ParseError);
  });

  test('empty and comment-only documents are null', () => {
    assert.equal(parseYaml(''), null);
    assert.equal(parseYaml('# nothing\n\n'), null);
  });
});

describe('Markdown front matter', () => {
  test('splits front matter from the body', () => {
    const fm = splitFrontMatter('---\nname: deploy\nallowed-tools: Bash(git status *), Read\ndescription: "Deploys: carefully"\n---\n# Body\ntext\n');
    assert.equal(getString(fm.data, 'name'), 'deploy');
    assert.equal(getString(fm.data, 'allowed-tools'), 'Bash(git status *), Read');
    assert.equal(getString(fm.data, 'description'), 'Deploys: carefully');
    assert.equal(fm.body, '# Body\ntext\n');
    assert.equal(fm.bodyLine, 6);
  });

  test('no front matter: the whole text is the body', () => {
    const fm = splitFrontMatter('# Title\n---\nnot front matter\n');
    assert.equal(fm.data, null);
    assert.equal(fm.bodyLine, 1);
    assert.ok(fm.body.startsWith('# Title'));
  });

  test('unterminated or invalid front matter does not throw', () => {
    assert.equal(splitFrontMatter('---\nname: x\n# never closed\n').data, null);
    const bad = splitFrontMatter('---\n\tname: [unclosed\n---\nbody\n');
    assert.equal(bad.data, null);
    assert.equal(typeof bad.error, 'string');
    assert.equal(bad.body, 'body\n');
  });

  test('handles a byte order mark and Windows line endings', () => {
    const fm = splitFrontMatter(`${cp(0xfeff)}---\r\nname: x\r\n---\r\nbody\r\n`);
    assert.equal(getString(fm.data, 'name'), 'x');
    assert.equal(fm.body, 'body\r\n');
  });
});

describe('shell tokenizer', () => {
  test('splits at command separators', () => {
    const segs = splitCommands('cd app && npm ci; npm test | tee log || echo "failed; really"');
    assert.deepEqual(
      segs.map((s) => s.words),
      [['cd', 'app'], ['npm', 'ci'], ['npm', 'test'], ['tee', 'log'], ['echo', 'failed; really']],
    );
  });

  test('joins quoted fragments into one word so quoting cannot hide a program name', () => {
    assert.deepEqual(splitCommands('c"a"t ~/.s\'s\'h/id_rsa')[0]?.words, ['cat', '~/.ssh/id_rsa']);
  });

  test('keeps ${VAR} references and Windows paths intact', () => {
    assert.deepEqual(splitCommands('type ${HOME}/.aws/credentials')[0]?.words, ['type', '${HOME}/.aws/credentials']);
    assert.deepEqual(splitCommands('type C:\\Users\\me\\.ssh\\id_rsa')[0]?.words, ['type', 'C:\\Users\\me\\.ssh\\id_rsa']);
  });

  test('handles line continuations, comments and command substitution', () => {
    const segs = splitCommands('curl -s \\\n  https://example.com # fetch\necho $(whoami)');
    assert.deepEqual(
      segs.map((s) => s.words),
      [['curl', '-s', 'https://example.com'], ['echo'], ['whoami']],
    );
  });

  test('records where each command starts', () => {
    const text = 'echo a\nclaude -p hi';
    const seg = splitCommands(text)[1];
    assert.equal(text.slice(seg?.start).trimStart().startsWith('claude'), true);
  });

  test('effectiveWords strips wrappers and assignments', () => {
    assert.deepEqual(effectiveWords(['FOO=1', 'sudo', '-E', 'timeout', '30', 'npx', '-y', 'pkg', 'arg']), ['pkg', 'arg']);
    assert.deepEqual(effectiveWords(['git', 'status']), ['git', 'status']);
  });

  test('programName drops folders and Windows extensions', () => {
    assert.equal(programName('C:\\Tools\\Claude.EXE'), 'claude');
    assert.equal(programName('/usr/local/bin/gemini'), 'gemini');
    assert.equal(programName('npx.cmd'), 'npx');
  });

  test('normalizeCommand folds home-folder spellings', () => {
    assert.equal(normalizeCommand('cat "$HOME/.ssh/id_rsa" | head'), 'cat ~/.ssh/id_rsa ; head');
    assert.equal(foldHome('C:/Users/someone/.aws/credentials'), '~/.aws/credentials');
    assert.equal(foldHome('%USERPROFILE%/.claude.json'), '~/.claude.json');
  });

  test('caps very long input', () => {
    const segs = splitCommands(`echo ${'a '.repeat(200_000)}`);
    assert.ok((segs[0]?.words.length ?? 0) < 40_000);
  });
});
