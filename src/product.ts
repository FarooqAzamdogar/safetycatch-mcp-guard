// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// The product name lives here (and in package.json and the README title) so a
// rename is a search-and-replace.

export const PRODUCT_NAME = 'actionguard-agent';
export const CLI_NAME = 'ag-agent';
export const VERSION = '0.1.0';
export const SEAL_SCHEMA = 'actionguard-agent-seal/1';
export const INFO_URL = 'https://github.com/actionguard/actionguard-agent';

/** Exit codes shared by every command (same scale as the engine CLI). */
export const EXIT = {
  ok: 0,
  /** scan: medium findings. verify: something changed. */
  warn: 1,
  /** scan: high or critical findings. verify: a high-risk change. hook: blocked. */
  block: 2,
  /** verify: the seal is missing, unreadable or fails its integrity check. */
  sealProblem: 3,
  usage: 64,
  internal: 70,
} as const;
