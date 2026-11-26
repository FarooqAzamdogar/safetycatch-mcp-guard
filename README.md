# safetycatch-mcp-guard

**A guard for people who use AI coding agents and MCP tools.** `safetycatch-agent` checks the configuration and instruction files of Claude Code, Cursor, VS Code / GitHub Copilot, Windsurf (Devin Desktop), Gemini CLI, Codex CLI, Claude Desktop and others for risky settings, hidden instructions and tampering, remembers the state you approved, tells you what changed, and can stop dangerous actions in Claude Code before they run.

It is part of the [SafetyCatch](../README.md) suite and uses the shared [safetycatch-engine](../safetycatch-engine/README.md) for command, link and secret checks.

- **Status:** 0.1.0, not published to npm. Read-only by default, no network use, no telemetry.
- **Runs on:** Node.js 22.18 or newer, on Windows, macOS and Linux. Pure TypeScript, no native code.

## Who it is for

- Anyone who lets an AI agent run commands or use MCP servers on their own computer and wants to know **what those agents are configured to do**.
- People who clone repositories: a repository can ship agent settings, hooks, MCP servers, rules and skills that take effect when you open it with an agent.
- Maintainers who want a CI or git-hook check that agent files in their repository did not change unnoticed.

## What it protects against

| Attack | What `safetycatch-agent` does |
|---|---|
| **MCP "rug pull"**: a server changes a tool description after you approved it | `seal --probe` records a hash of every tool description; `verify --probe` says which one changed |
| **Tool poisoning** and **rules-file backdoors**: instructions hidden with invisible Unicode, or text that tells the agent to hide things, read keys or send data out | `scan` reads every instruction file (and, with `--probe`, every tool description) and shows the hidden text |
| **Config tampering and persistence**: malware adds a hook, an MCP server or a permission to your agent settings | `seal` / `verify` / `watch` report every added, removed or changed file and server definition |
| **Malicious repositories**: a cloned project brings its own hooks, MCP servers, allow rules or API endpoint override | `scan` reports project-level files separately and compares project MCP servers with your own |
| **AI CLI misuse** (the 2025 "s1ngularity" technique): an install script runs your own AI agent with its permission prompts switched off | `scan` checks package.json install scripts, the files they run, shell scripts and CI workflows for those flags |
| **Dangerous agent actions**: download-and-run commands, reading credential stores, sending secrets out, switching security tools off, editing its own config | the Claude Code hook blocks them with a reason |

## Install

```bash
# from the SafetyCatch workspace (both folders side by side)
cd safetycatch-engine && pnpm install --frozen-lockfile && pnpm run build
cd ../safetycatch-mcp-guard && pnpm install --frozen-lockfile && pnpm run build

node dist/safetycatch-agent.mjs help          # or: npm link, then "safetycatch-agent help"
```

## Quick start

```bash
safetycatch-agent scan          # 1. look at your agent files and the current project
safetycatch-agent seal          # 2. when you are happy with them, record the state as approved
safetycatch-agent verify        # 3. later (or from a scheduled task): what changed since then?
```

`scan` prints each finding with the file, what was seen, why it matters and what to do:

```
[HIGH] Project redefines one of your MCP servers with a different command - github
  File: ./.mcp.json:3  (Claude Code, project)
  What: A project file defines a server with the same name as one in your personal
        configuration, but with a different command or address. Project entries can take
        priority, so a tool you trust could silently be replaced. Your own definition is in
        ~/.claude.json.
  Seen: node ./not-github.js
  Fix:  Compare the two definitions. Remove the project entry unless your team changed it on
        purpose.
  Rule: mcp.project.shadows-user-server
```

`verify` speaks in plain sentences:

```
2 change(s) since the seal:
  [HIGH] The command for MCP server "notes" changed.
  [MEDIUM] The file ~/.claude/rules/style.md changed since you sealed it.
```

## Commands

| Command | What it does |
|---|---|
| `safetycatch-agent scan [--project <dir>] [--home <dir>] [--json] [--sarif <file>]` | Find agent files and report risks. `--deps` also checks install scripts of packages in `node_modules`; `--no-code` skips package.json, scripts and CI workflows; `--no-home` / `--no-project` limit the scope; `--verbose` lists every file. |
| `safetycatch-agent seal [--project <dir>] [--probe]` | Write the seal: SHA-256 of every discovered file and a fingerprint of every MCP server definition. Without `--project` it covers your user-level files and is stored in `<home>/.safetycatch/agent-seal.json`; with `--project` it covers that project and is stored in `<project>/.safetycatch/agent-seal.json` (commit it, verify it in CI). |
| `safetycatch-agent verify [--project <dir>] [--probe] [--expect-digest <hex>]` | Compare the present state with the seal. |
| `safetycatch-agent watch [--interval <sec>]` | Keep checking; print an alert and re-scan a file when it changes. |
| `safetycatch-agent hook claude-pretooluse` | The Claude Code hook (reads the hook JSON from standard input). See [docs/HOOKS.md](docs/HOOKS.md). |
| `safetycatch-agent hook print-config` | Print the settings snippet for the hook. Nothing is written for you. |
| `safetycatch-agent mcp` | A small MCP server (stdio) with `check_url`, `check_command` and `check_text_for_secrets`, so an agent can ask before it acts. |
| `safetycatch-agent rules [--json]` | List all rules. |

**Exit codes** (for scripts, CI and git hooks): `0` nothing at medium or above / seal matches; `1` medium findings / something changed; `2` high or critical findings / a high-risk change; `3` the seal is missing, unreadable or fails its integrity check; `64` usage error; `70` internal error.

### `--probe` runs your MCP server commands

Static files cannot show what an MCP server *tells the model*. With `--probe`, `seal` and `verify` **start each local (stdio) MCP server from your configuration**, ask for its tool list, and stop it. That executes the configured commands with your user account, exactly as your agent would, so:

- it only happens when you add `--probe`, the commands are listed first, and you must confirm (type `yes`, or pass `--yes`);
- no tool is ever called (only `server/discover`, `initialize` and `tools/list` are sent);
- remote (http / sse) servers are never contacted.

The probe speaks the current MCP revision (2026-07-28, `server/discover` plus per-request metadata) and falls back to the older `initialize` handshake.

### Keeping the seal honest

A seal stored next to the files it protects can be rewritten by whoever changed the files. Two ways to anchor it:

- `seal` prints a digest. Keep it elsewhere (password manager, CI secret) and run `safetycatch-agent verify --expect-digest <digest>`.
- Set `SAFETYCATCH_AGENT_SEAL_KEY` to a secret before `seal` and `verify`; the seal is then signed (HMAC-SHA-256) and cannot be re-created without the key.

### In CI or a git hook

```bash
safetycatch-agent seal --project .                 # once, then commit .safetycatch/agent-seal.json
safetycatch-agent verify --project . || exit 1     # in CI / pre-commit: fails when agent files changed
safetycatch-agent scan --project . --no-home --sarif agent.sarif   # upload to code scanning
```

## What the findings mean

66 rules, each with an id, a severity (`low`, `medium`, `high`, `critical`), a plain explanation and fix advice. Full list: [docs/RULES.md](docs/RULES.md).

| Group | Examples |
|---|---|
| **MCP servers** (`mcp.*`) | started through `npx` / `uvx` / `docker` without an exact version; fetched from a URL or git; plain `http`; risky host; dangerous or inline start command; unknown to your own config; same name as one of yours but a different command; tools auto-approved |
| **Secrets** (`secret.plaintext`) | a token, key or password written directly into a config or instruction file (the value is never shown) |
| **Hooks and helper commands** (`hook.*`) | a hook, status line or credential helper that downloads and runs code, talks to the network, or was shipped by the project |
| **Permissions and settings** (`perm.*`, `settings.*`) | prompts switched off, sandbox off, every shell command pre-approved, broad wildcards, API endpoint redirected, hooks disabled, project MCP servers auto-approved |
| **Instruction text** (`text.*`) | Unicode tag characters (the hidden text is decoded and shown), bidi controls, zero-width characters, variation-selector smuggling, look-alike letters, terminal escape codes; phrases that tell the agent to hide things from you, read credentials, send data out, ignore its instructions or switch off safeguards; hidden HTML comments; dangerous commands and risky links |
| **Skills, commands, sub-agents** (`skill.*`, `agent.*`) | front matter that pre-approves the shell, inline commands that run on load, sub-agents without permission prompts |
| **AI CLI misuse** (`aicli.*`) | install scripts, scripts and CI jobs that start an AI CLI with permission-bypass flags |
| **Live actions** (`act.*`) | what the Claude Code hook blocks |
| **Could not check** (`cfg.unreadable`) | a file that is too large, not text or not valid; never reported as "safe" |

Which files and flags are known, and which of them were verified against vendor documentation: [docs/SUPPORTED_AGENTS.md](docs/SUPPORTED_AGENTS.md).

## Privacy

- Everything runs on your computer. Nothing is uploaded, there is no telemetry and no account.
- Output shows paths relative to your home folder (`~/...`) or the project (`./...`), never file contents. Secrets are always redacted; values of environment variables are never printed.
- The seal contains hashes, file sizes, server names and a redacted command line per server. It contains no file contents and no secrets.
- The only files written are the seal (`seal`), a SARIF report when you ask for one (`--sarif`), and nothing else. Your agent settings are never modified; `hook print-config` only prints.

## Network use

**None.** `safetycatch-agent` makes no network requests and resolves no host names. Links are judged by their text. Remote MCP servers are not contacted. With `--probe`, the *MCP servers you configured* are started and may use the network themselves, exactly as they do when your agent starts them.

## Limitations

- **Static checks cannot prove that an MCP server, skill or hook is safe.** They catch known warning signs. A server with a clean config and a clean description can still do harm when it runs.
- **`--probe` runs code.** It starts your configured server commands. Do not probe servers you would not start anyway. It only sees what the server answers at that moment; a server can answer differently later or to a different client.
- **Hook coverage is Claude Code only for now**, and only for the tools in the hook matcher. See the limits in [docs/HOOKS.md](docs/HOOKS.md).
- **The hook adds latency**: a new Node.js process per tool call (about 0.5 s for file tools and 1.6 s for shell commands on our loaded development machine; most of the latter is engine start-up).
- **English only** for prompt-injection phrasing. Hidden-Unicode checks are language independent.
- **File locations move.** Vendors change paths and formats often (Windsurf and Codex documentation both moved during development). Unverified locations are marked; organisation-managed settings and agents that keep their config inside an editor's internal storage are not scanned.
- **Command analysis is static**: variables built at run time, compressed or encrypted payloads and scripts written to disk and run later are not resolved.
- **The seal is only as trustworthy as where its digest or key is kept** (see above), and there is a gap between `verify` and the moment an agent reads a file (see [THREAT_MODEL.md](THREAT_MODEL.md)).
- **Remote MCP servers** are checked by address only; their tool descriptions cannot be sealed.
- **Parsers are subsets.** JSON with comments, a TOML subset and a YAML subset are implemented here with strict limits. Unusual but valid files may be reported as "could not check" instead of being parsed.
- Not yet tested against live installations of every agent; fixtures are synthetic.

## Dependencies

| Package | Version | License | Why |
|---|---|---|---|
| [safetycatch-engine](../safetycatch-engine/) | 0.1.1 (`link:../safetycatch-engine`) | Apache-2.0 (rules CC-BY-4.0); bundles tldts (MIT) with Public Suffix List data (MPL-2.0) | `analyzeCommand`, `analyzeUrl`, `scanSecrets` and helpers. Pure TypeScript, no network. |

No other runtime dependencies. The JSON / JSONC, TOML-subset, YAML-subset, front-matter and shell-word parsers and the MCP client and server are implemented in this repository to keep the attack surface small. Dev only: `typescript` 7.0.2, `esbuild` 0.28.2, `@types/node` 24.19.4. `pnpm audit --prod`: 0 vulnerabilities (2026-11-26).

## Development

```bash
pnpm run check        # typecheck + tests + build
pnpm test             # node --test on the TypeScript sources
pnpm run docs         # regenerate docs/RULES.md and docs/SUPPORTED_AGENTS.md
```

The test suite has 736 tests (2026-11-26): parser robustness, one generated discovery test per known file location, a positive and a negative case for each of the 66 rules, seal / verify round trips including a rug-pull simulation against a fake MCP server, the hook protocol (allow, block, malformed input, fail closed), the MCP handshake in both protocol eras, SARIF shape, and hostile-input and timing cases. All fixtures are synthetic and live in temporary folders; tests never read or change real agent configuration.

See [CONTRIBUTING.md](CONTRIBUTING.md), [THREAT_MODEL.md](THREAT_MODEL.md), [ROADMAP.md](ROADMAP.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## License

Code: Apache-2.0 (see [LICENSE](LICENSE)). Rule texts, patterns and the agent file registry: CC-BY-4.0 (see [src/rules/README.md](src/rules/README.md)). Third-party notices: [NOTICE](NOTICE). Copyright 2026 The SafetyCatch Authors.
