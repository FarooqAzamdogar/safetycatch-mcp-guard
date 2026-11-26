// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Developer check: list non-ASCII characters in source and test files.
// Hidden or look-alike characters must be written as escapes that are built
// at run time (CONVENTIONS section 6), never typed into a file.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
let bad = 0;
const walk = (dir: string): void => {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else if (/\.(?:ts|json|yml|md)$/.test(name)) {
      const lines = readFileSync(p, 'utf8').split('\n');
      lines.forEach((line, i) => {
        for (const ch of line) {
          const cp = ch.codePointAt(0) ?? 0;
          if (cp > 0x7e || (cp < 0x20 && cp !== 9 && cp !== 13)) {
            bad += 1;
            console.log(`${p.slice(root.length)}:${i + 1}: U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
            break;
          }
        }
      });
    }
  }
};
for (const d of process.argv.slice(2).length > 0 ? process.argv.slice(2) : ['src', 'test', 'scripts']) walk(join(root, d));
console.log(bad === 0 ? 'ok: ASCII only' : `${bad} line(s) with non-ASCII characters`);
process.exitCode = bad === 0 ? 0 : 1;
