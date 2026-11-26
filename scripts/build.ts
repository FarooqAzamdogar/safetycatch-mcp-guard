// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Bundle the CLI. dist/safetycatch-agent.mjs is a small launcher (src/launcher.ts) that
// turns on Node's compile cache and then imports the CLI (src/bin.ts), which
// esbuild writes to its own chunk so it is compiled after the cache is on. The
// engine is a second chunk, loaded only when a command needs it (see
// src/engine.ts): the Claude Code hook runs before every tool call and answers
// most of them (reading and editing ordinary files) without it.
import { build } from 'esbuild';
import { existsSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

if (existsSync(`${root}dist`)) rmSync(`${root}dist`, { recursive: true, force: true });

await build({
  entryPoints: { 'safetycatch-agent': `${root}src/launcher.ts` },
  outdir: `${root}dist`,
  outExtension: { '.js': '.mjs' },
  splitting: true,
  chunkNames: 'chunks/[name]-[hash]',
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  sourcemap: false,
  legalComments: 'none',
  banner: { js: '#!/usr/bin/env node\n// safetycatch-mcp-guard. Copyright 2026 The SafetyCatch Authors. Apache-2.0.' },
  logLevel: 'info',
});
