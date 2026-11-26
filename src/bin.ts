// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Process entry point: wires the real terminal, environment and signals to
// `main`. All logic lives in cli.ts.

import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { type Io, isHookInvocation, main } from './cli.ts';
import { MAX_HOOK_INPUT_CHARS } from './hook/claude.ts';
import { EXIT } from './product.ts';

const argv = process.argv.slice(2);
const hook = isHookInvocation(argv);
const failOpen = argv.includes('--fail-open') || process.env['AG_AGENT_HOOK_FAIL_OPEN'] === '1';

/** Exit code for a crash: the hook must block (2), everything else reports an internal error. */
const crashCode = hook ? (failOpen ? EXIT.ok : EXIT.block) : EXIT.internal;

function readStdin(): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    let text = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk: string) => {
      text += chunk;
      if (text.length > MAX_HOOK_INPUT_CHARS) reject(new Error('input too large'));
    });
    process.stdin.on('end', () => resolve(text));
    process.stdin.on('error', reject);
  });
}

function confirm(question: string): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer.trim().toLowerCase() === 'yes');
    });
  });
}

const abort = new AbortController();
process.once('SIGINT', () => abort.abort());
process.once('SIGTERM', () => abort.abort());

const io: Io = {
  stdout: (text) => void process.stdout.write(text),
  stderr: (text) => void process.stderr.write(text),
  readStdin,
  env: process.env,
  cwd: process.cwd(),
  interactive: process.stdin.isTTY === true && process.stderr.isTTY === true,
  confirm,
  scriptPath: fileURLToPath(import.meta.url),
  stdin: process.stdin,
  stdoutStream: process.stdout,
  signal: abort.signal,
};

process.on('uncaughtException', () => {
  process.stderr.write('actionguard-agent: internal error\n');
  process.exit(crashCode);
});

main(argv, io).then(
  (code) => {
    process.exitCode = code;
  },
  () => {
    process.stderr.write('actionguard-agent: internal error\n');
    process.exitCode = crashCode;
  },
);
