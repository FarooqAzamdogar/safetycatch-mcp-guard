// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Bundle the CLI into dist/ag-agent.mjs plus a lazily loaded chunk for the
// engine. Start-up time matters: the Claude Code hook runs before every tool
// call.
import { build } from 'esbuild';
import { existsSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

if (existsSync(`${root}dist`)) rmSync(`${root}dist`, { recursive: true, force: true });

await build({
  entryPoints: { 'ag-agent': `${root}src/bin.ts` },
  outdir: `${root}dist`,
  outExtension: { '.js': '.mjs' },
  // The engine goes into its own chunk and is loaded only when a command needs it
  // (see src/engine.ts); the hook answers most tool calls without it.
  splitting: true,
  chunkNames: 'chunks/[name]-[hash]',
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  sourcemap: false,
  legalComments: 'none',
  banner: { js: '#!/usr/bin/env node\n// actionguard-agent. Copyright 2026 The ActionGuard Authors. Apache-2.0.' },
  logLevel: 'info',
});
