// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Lazy access to actionguard-engine.
//
// The engine is the largest part of this tool (a 680 KB chunk of the build).
// The Claude Code hook runs before every tool call, and most of those calls
// (reading and editing ordinary files) need no engine at all; skipping it saves
// about 18 ms per call on the development laptop (docs/PERFORMANCE.md). So the
// engine is loaded only when a command really needs it: `await loadEngine()`
// once, then `engine()` anywhere in synchronous code.

type Engine = typeof import('actionguard-engine');

let loaded: Engine | undefined;

/** Load the engine (once). Call this before any code path that uses `engine()`. */
export async function loadEngine(): Promise<Engine> {
  loaded ??= await import('actionguard-engine');
  return loaded;
}

/**
 * The loaded engine. Throws when `loadEngine()` was not awaited first: a
 * missing check must surface as an error ("could not check"), never as a
 * silent "safe".
 */
export function engine(): Engine {
  if (loaded === undefined) throw new Error('actionguard-engine is not loaded; call loadEngine() first');
  return loaded;
}
