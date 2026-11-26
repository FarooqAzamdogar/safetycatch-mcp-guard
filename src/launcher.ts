// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Entry point of the built `safetycatch-agent` command (dist/safetycatch-agent.mjs). It turns on
// Node's on-disk compile cache, so every start after the first reuses the
// compiled CLI (and, when a command needs it, the compiled engine) instead of
// compiling them again, and then loads the CLI (src/bin.ts). This matters most
// for the Claude Code hook, which starts a new process before every tool call.
// The build keeps the CLI in a separate file so that it is compiled after the
// cache is on. If the cache cannot be used (for example a read-only temp
// folder, or NODE_DISABLE_COMPILE_CACHE=1), the CLI simply starts without it.
// The cache holds compiled code only, never configuration or tool input.
import module from 'node:module';

try {
  module.enableCompileCache?.();
} catch {
  /* start without the cache */
}
await import('./bin.ts');
