// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// The severity scale shared by the ActionGuard suite, from least to most
// severe. Kept here (instead of imported from the engine) so that code which
// only compares levels does not need the engine to be loaded.

import type { RiskLevel } from './types.ts';

export const LEVEL_RANK: Readonly<Record<RiskLevel, number>> = { safe: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** Negative when `a` is less severe than `b`, zero when equal, positive when more severe. */
export function compareLevels(a: RiskLevel, b: RiskLevel): number {
  return LEVEL_RANK[a] - LEVEL_RANK[b];
}

export function maxLevel(a: RiskLevel, b: RiskLevel): RiskLevel {
  return LEVEL_RANK[a] >= LEVEL_RANK[b] ? a : b;
}
