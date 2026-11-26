# Performance

The Claude Code hook starts a new `safetycatch-agent` process before every tool call the agent makes, so its start-up time is paid hundreds of times a session. This page records what one hook call costs and what was done about it.

Measured on 2026-11-26 on the development laptop: Intel Core i5-8365U, Windows 11 (build 26300, Smart App Control on), Node 24.14.0, esbuild 0.28.2, safetycatch-engine 0.1.1. Another agent was rebuilding and benchmarking the engine on the same PC at the same time, so absolute times drift a lot between runs; every comparison below alternates the variants run by run to cancel that drift.

## Method

A small Node script pipes one Claude Code `PreToolUse` JSON input into `node dist/safetycatch-agent.mjs hook claude-pretooluse` with `child_process.spawnSync` and times the whole process with `process.hrtime.bigint()`. Each input runs twice per variant as warm-up (this also fills the compile cache), then 20 times per variant, alternating the order; the table shows the median. Inputs:

- file tool: `Read` of `src/index.ts`, and `Edit` of the same file (no engine needed);
- shell command: `Bash` with `git status --short` (loads the engine and runs `analyzeCommand`).

"Before" is the previous build (one bundle, no launcher) built from the same sources against the same engine; "after" is this version (launcher with compile cache, lazy engine chunk); "eager" is this version with the engine loaded on every hook call, to check whether lazy loading still pays now that engine 0.1.1 imports quickly.

## Hook latency per call (quiet run, median of 20)

| Tool call | Before | After | Eager engine (for comparison) |
|---|---|---|---|
| `Read` (file tool) | 87.3 ms | **83.0 ms** | 101.1 ms |
| `Edit` (file tool) | 89.1 ms | **85.3 ms** | 104.7 ms |
| `Bash` `git status` (shell) | 142.6 ms | **130.5 ms** | 132.1 ms |
| bare `node -e 0` (control) | 54.0 ms | | |

- The compile cache saves about 4 ms per file-tool call and about 12 ms per shell-command call (5-8%). Most of what remains is starting Node itself.
- Lazy engine loading still helps: loading the engine on every call would add about 18 ms (about 20%) to every file-tool call, so it stays.
- A later run on a much busier PC (bare `node -e 0` at 150 ms) showed the same direction for file tools (`Read` 267 → 243 ms, `Edit` 216 → 211 ms) and no measurable difference for the shell command (215 → 220 ms, within the noise of that run).

## Size

| | Before | After |
|---|---|---|
| `dist/safetycatch-agent.mjs` | 284,226 B (the whole CLI) | 242 B (launcher only) |
| CLI chunk | – | 280,110 B (`dist/chunks/bin-*.mjs`) |
| Engine chunk (lazy) | 721,983 B | 722,078 B |

The compile cache lives in Node's cache folder in the temp folder (`node-compile-cache`) and holds compiled code only, never configuration or tool input. It is turned off with `NODE_DISABLE_COMPILE_CACHE=1`; the CLI then starts as before.

## Reproduce

```sh
pnpm run build
echo '{"tool_name":"Read","tool_input":{"file_path":"src/index.ts"}}' | node dist/safetycatch-agent.mjs hook claude-pretooluse
```

Then time repeated runs of the same command, alternating with another build or with `NODE_DISABLE_COMPILE_CACHE=1`.
