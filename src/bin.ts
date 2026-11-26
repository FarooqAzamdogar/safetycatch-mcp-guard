// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Process entry point: wires the real terminal, environment and signals to
// `main`. All logic lives in cli.ts. The built command starts here through
// src/launcher.ts, which turns on Node's compile cache first.

import { realpathSync } from 'node:fs';
import { resolve as resolvePath } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { type Io, isHookInvocation, main } from './cli.ts';
import { MAX_HOOK_INPUT_CHARS } from './hook/claude.ts';
import { EXIT } from './product.ts';

const argv = process.argv.slice(2);
const hook = isHookInvocation(argv);
const failOpen = argv.includes('--fail-open') || process.env['SAFETYCATCH_AGENT_HOOK_FAIL_OPEN'] === '1';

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

/**
 * The script Node was started with (dist/safetycatch-agent.mjs, or src/bin.ts when run
 * from source), with symbolic links resolved. `hook print-config` writes it
 * into the hook command, so it must name the launcher, not the bundle chunk
 * this module is built into.
 */
function entryScript(): string {
  const main = process.argv[1];
  if (main === undefined || main === '') return fileURLToPath(import.meta.url);
  try {
    return realpathSync(main);
  } catch {
    return resolvePath(main);
  }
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
  scriptPath: entryScript(),
  stdin: process.stdin,
  stdoutStream: process.stdout,
  signal: abort.signal,
};

process.on('uncaughtException', () => {
  process.stderr.write('safetycatch-mcp-guard: internal error\n');
  process.exit(crashCode);
});

main(argv, io).then(
  (code) => {
    process.exitCode = code;
  },
  () => {
    process.stderr.write('safetycatch-mcp-guard: internal error\n');
    process.exitCode = crashCode;
  },
);
