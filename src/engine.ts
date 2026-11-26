// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Lazy access to actionguard-engine.
//
// Importing the engine is the slowest part of starting this tool (it compiles
// several hundred Unicode-aware regular expressions when it loads). The Claude
// Code hook runs before every tool call, and most of those calls (reading and
// editing ordinary files) need no engine at all. So the engine is loaded only
// when a command really needs it: `await loadEngine()` once, then `engine()`
// anywhere in synchronous code.

type Engine = typeof import('actionguard-engine');

let loaded: Engine | undefined;

/** Load the engine (once). Call this before any code path that uses `engine()`. */
export async function loadEngine(): Promise<Engine> {
  loaded ??= await import('actionguard-engine');
  return loaded;
}

/** True once `loadEngine()` has finished. */
export function engineLoaded(): boolean {
  return loaded !== undefined;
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
