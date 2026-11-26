// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Watch: re-discover the agent files on a timer and report what was added,
// changed or removed, re-scanning each changed file. Polling (not file-system
// events) is used on purpose: it behaves the same on every platform, also
// notices files in folders that did not exist before, and cannot miss a
// change because an event was dropped.

import { discover, type Locations } from './agents/discover.ts';
import { canonicalJson } from './parsers/json.ts';
import { serverFingerprint, serverKey } from './rules/mcp.ts';
import { analyzeFile } from './scan.ts';
import type { Seal } from './seal.ts';
import type { AgentFinding, DiscoveredFile } from './types.ts';
import { sha256Hex } from './util/fs.ts';

export interface WatchEvent {
  type: 'added' | 'changed' | 'removed' | 'servers-changed';
  file: string;
  key: string;
  findings: AgentFinding[];
  /** Whether the new content matches the seal, when a seal was given. */
  seal?: 'matches' | 'differs';
}

interface Snapshot {
  display: string;
  /** Content hash, or for volatile files a hash of the MCP servers they define. */
  mark: string;
  volatile: boolean;
}

function markOf(file: DiscoveredFile): string {
  if (!file.volatile) return file.problem !== undefined ? `problem:${file.problem}:${file.size}` : file.sha256;
  // Large state files change constantly; only their MCP servers matter.
  const servers = analyzeFile(file).servers.map((s) => [serverKey(s), serverFingerprint(s)]);
  return sha256Hex(canonicalJson(servers));
}

export class Watcher {
  private readonly loc: Locations;
  private readonly seal: Seal | null;
  private state = new Map<string, Snapshot>();

  constructor(loc: Locations, seal: Seal | null = null) {
    this.loc = loc;
    this.seal = seal;
    this.state = this.snapshot().state;
  }

  get size(): number {
    return this.state.size;
  }

  private snapshot(): { state: Map<string, Snapshot>; files: Map<string, DiscoveredFile> } {
    const state = new Map<string, Snapshot>();
    const files = new Map<string, DiscoveredFile>();
    for (const file of discover(this.loc, { includeCode: false })) {
      state.set(file.key, { display: file.display, mark: markOf(file), volatile: file.volatile });
      files.set(file.key, file);
    }
    return { state, files };
  }

  private sealStatus(file: DiscoveredFile): 'matches' | 'differs' | undefined {
    if (this.seal === null || file.volatile) return undefined;
    const sealed = Object.hasOwn(this.seal.files, file.key) ? this.seal.files[file.key] : undefined;
    return sealed !== undefined && sealed.sha256 === file.sha256 ? 'matches' : 'differs';
  }

  /** Look again and return what changed since the previous look. */
  tick(): WatchEvent[] {
    const next = this.snapshot();
    const events: WatchEvent[] = [];
    for (const [key, snap] of next.state) {
      const before = this.state.get(key);
      if (before !== undefined && before.mark === snap.mark) continue;
      const file = next.files.get(key) as DiscoveredFile;
      const type: WatchEvent['type'] = before === undefined ? 'added' : snap.volatile ? 'servers-changed' : 'changed';
      const event: WatchEvent = { type, file: snap.display, key, findings: analyzeFile(file).findings };
      const status = this.sealStatus(file);
      if (status !== undefined) event.seal = status;
      events.push(event);
    }
    for (const [key, snap] of this.state) {
      if (!next.state.has(key)) events.push({ type: 'removed', file: snap.display, key, findings: [] });
    }
    this.state = next.state;
    return events;
  }
}
