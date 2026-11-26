# Architecture

```
                 registry.ts (data: where agents keep files, verified or not)
                        |
   home / project --> discover.ts --> DiscoveredFile[] (text, sha256, size-capped)
                        |
                 parsers/ (JSONC, TOML subset, YAML subset, front matter, shell words)
                        |
   scan.ts  ----> rules/mcp.ts       MCP server definitions -> McpServer[] + findings
            ----> rules/settings.ts  permissions, hooks, env, front matter
            ----> rules/text.ts      hidden Unicode, injection phrasing, commands, links
            ----> rules/code.ts      AI CLI misuse in package.json, scripts, CI
                        |                     \
                 rules/catalog.ts              safetycatch-engine
                 (id, severity, text)          (analyzeCommand, analyzeUrl, scanSecrets)
                        |
   report.ts: text / JSON / SARIF        seal.ts: seal, integrity, compare
   watch.ts: poll, diff, re-scan         probe.ts: opt-in MCP client (tools/list only)
   hook/claude.ts: PreToolUse decision   mcp/server.ts: "safetycatch-agent mcp"
                        |
                     cli.ts (messages.ts holds all user-facing strings)
```

## Design decisions

- **Data first.** File locations, AI CLI flags and rules are declarative tables with a `verified` flag or a severity; `docs/SUPPORTED_AGENTS.md` and `docs/RULES.md` are generated from them and tests fail when they drift.
- **Read-only core.** `discover`, the parsers and the rules are pure functions over file contents. The only side effects in the whole tool are writing the seal, writing a requested SARIF file, and (with `--probe` and confirmation) starting MCP servers.
- **One finding shape.** Every surface (scan, probe, hook) reports rule ids from the same catalog, so text, JSON, SARIF and the hook reason stay consistent.
- **Small parsers instead of dependencies.** The formats agents use are simple; hand-written parsers with hard limits and prototype-free objects are easier to audit than general-purpose libraries. The trade-off is that unusual but valid files can end up as "could not check".
- **The seal separates files from servers.** Files are sealed by content hash. MCP servers are sealed by definition (one hash per part, so a change can be named) because the largest config file, `~/.claude.json`, is rewritten constantly and cannot be sealed as a whole.
- **Dual-era MCP.** The probe and the server implement the stateless 2026-07-28 revision and the earlier `initialize` handshake. The probe follows the specification's stdio rule: `server/discover` first, legacy fallback on any non-modern error or on silence, and one more discover when a slow-starting modern server refuses `initialize`.
- **Cheap start-up.** The hook starts a new process before every tool call, so start-up time is paid on every call. `dist/safetycatch-agent.mjs` is a tiny launcher (`src/launcher.ts`) that turns on Node's compile cache and then loads the CLI chunk, so later starts reuse compiled code. safetycatch-engine is loaded only when a command needs it (`src/engine.ts`) and is a separate chunk in the build; the hook answers file reads and writes from path rules without it. Measurements are in [PERFORMANCE.md](PERFORMANCE.md).
- **Polling watcher.** `watch` re-discovers on a timer instead of using file-system events: identical behaviour on every platform, new folders are picked up, and nothing is missed because an event was dropped.

## Exit codes

`0` ok, `1` medium findings or changes, `2` high / critical findings, a high-risk change or a blocked hook call, `3` seal problem, `64` usage error, `70` internal error. For the hook, every internal failure on a shell tool is `2`, because Claude Code treats other non-zero codes as non-blocking.
