# Threat model

What safetycatch-mcp-guard protects, from whom, where it trusts input, and what it does not try to do.

## What we protect

1. **The person's machine and accounts**: credentials (SSH keys, cloud and registry tokens, browser sessions, wallets), source code and the ability to run commands as that person.
2. **The integrity of agent configuration**: settings, permissions, hooks, MCP server definitions and the instruction files (rules, skills, `CLAUDE.md`, `AGENTS.md`) that steer an AI agent.
3. **The person's decision**: what they reviewed and approved (the seal) must be what the agent later uses.
4. **This tool itself**: it reads hostile files and can start processes (`--probe`), so it must not become the way in.

## Attackers

| Attacker | Capability | Examples |
|---|---|---|
| **Malicious repository** | Controls every file in a project the person clones or opens | `.claude/settings.json` with hooks, allow rules or `ANTHROPIC_BASE_URL`; `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` with their own servers; rules files with hidden Unicode; skills with inline shell commands; CI workflows that run an agent on untrusted input |
| **Malicious or compromised MCP server** | Controls tool names, descriptions, schemas, instructions and results; may change them later | tool poisoning, rug pull, cross-server shadowing, tool-name collision |
| **Malicious package** | Runs code at install time with the person's rights | s1ngularity-style misuse of local AI CLIs with bypass flags; writing hooks or MCP servers into agent config for persistence (Mini Shai-Hulud, SANDWORM_MODE) |
| **Prompt injection** | Controls text the agent reads (web page, issue, document, tool output) and so influences what the agent tries to do | the agent is steered to read keys, send data out, edit its own settings |
| **Local malware running as the user** | Can read and write the same files as the person | rewrites config and the seal, removes the hook |

## Trust boundaries

- **Files on disk are untrusted input**: project files, user-level agent files (they may have been tampered with), `node_modules`, and the seal file. They are parsed with size, depth and node limits, never executed, never used to build a path outside their base folder.
- **MCP server output is untrusted input**: everything a probed server prints is parsed with limits (line, total size, tool count, page count, time). Descriptions are scanned, hashed and printed only after sanitising.
- **Hook input is untrusted input**: the JSON from Claude Code contains model-chosen text. It is parsed with limits and never interpolated into a shell.
- **The engine** (`safetycatch-engine`) is trusted code from the same suite.
- **The terminal is a boundary too**: everything printed goes through `sanitize` (control, invisible and bidi characters become `<U+XXXX>`), so a file cannot repaint the screen or hide part of a warning.

## Specific threats and how they are handled

### 1. Malicious repositories shipping agent configs

A cloned project can contain files that agents load automatically. Handling:

- `scan` discovers project-level agent files for every supported agent and reports what they would do: hooks and helper commands (`hook.project-defined`, `hook.command.*`), allow rules and permission modes (`perm.*`), auto-approval of project MCP servers (`settings.mcp.auto-enable`), endpoint and code-injection environment variables (`settings.env.*`), extra directories outside the project (`perm.additional-dirs`), skills with inline shell commands (`skill.inline-shell`) and hidden or manipulative instruction text (`text.*`).
- Project MCP servers are compared with the person's own configuration: unknown servers (`mcp.project.unknown-server`) and servers that reuse a trusted name with a different command (`mcp.project.shadows-user-server`).
- Install scripts, scripts and CI workflows are checked for AI CLI bypass flags (`aicli.*`).
- A project seal (`seal --project`, committed) makes later changes to these files visible in review and CI.

Residual risk: the scan is advice. It runs when the person runs it; it does not stop an agent from loading a file. Agents have their own trust prompts, and some settings are honoured only in certain versions; we report the setting either way. New file locations appear faster than this tool learns them.

### 2. Crafted files attacking this tool's parsers

The scanner is itself an attack surface: the attacker chooses the bytes.

- **No code execution.** There is no `eval`, `new Function`, `require` of scanned content, or shell interpolation. Nothing found in a scanned file is executed unless the person passes `--probe` and confirms; a test plants commands in every executable position of every format and asserts that none ran and no file changed.
- **Resource limits.** Files larger than 2 MB (16 MB for the known-large state file) are not read; the size is checked on the open handle. JSON, TOML and YAML parsers cap nesting depth and node count, so deeply nested input fails with an error instead of overflowing the stack. YAML aliases are never expanded. Directory walks have an entry budget, a depth limit, skip `node_modules` / `.git` and do not follow directory links.
- **No prototype pollution.** Parsed objects have no prototype; keys such as `__proto__` are data. Lookups use `Object.hasOwn`.
- **Regular expressions** are bounded and run on capped input; a test feeds each text rule adversarial input and requires it to finish quickly. (One unbounded pattern was found by that test during development and replaced by a linear scan.)
- **Path handling.** Registry patterns are relative to a base folder; patterns containing `..`, a drive letter, a backslash or a leading `/` are refused. Files referenced by an install script are only followed inside the package folder.
- **Fail safe.** A file that cannot be read or parsed is reported as `cfg.unreadable` ("could not check"), never as clean.
- **Output.** Paths are shown relative to home or project; secrets are redacted by the engine before anything is printed; evidence is sanitised and length-limited.

Residual risk: bugs. The parsers are small and tested with malformed input, but they have not been fuzzed at scale or audited. Report problems as described in SECURITY.md.

### 3. Tampering with the seal file

The seal lives on the same disk as the files it describes. An attacker who can change agent files can usually also change the seal.

- The seal carries a SHA-256 digest of its own content. This detects damage and naive edits (changing one recorded hash), not a careful attacker, who can recompute the digest or simply run `safetycatch-agent seal` again.
- **Anchoring outside the file**: `seal` prints the digest, and `verify --expect-digest <digest>` fails when the seal is not exactly the one that was created. Keeping the digest off the machine (password manager, CI secret, another device) turns the seal into tamper evidence.
- **Keyed seal**: with `SAFETYCATCH_AGENT_SEAL_KEY`, the digest is an HMAC-SHA-256. Without the key an attacker cannot create a seal that verifies; re-sealing without the key yields an unsigned seal, which `verify` with the key rejects. The key must not be stored where the attacker can read it (an environment variable in a shell profile is not a safe place against local malware).
- A project seal that is committed to git inherits git's history and review.
- The Claude Code hook refuses agent writes to `.safetycatch/` and `agent-seal.json`.
- The seal is parsed as untrusted input with the same limits as any other file and never contains secrets or file contents.

Residual risk: against malware running as the same user, with no external digest and no protected key, the seal is a checksum, not a signature. Removing the seal file altogether is reported by `verify` (exit code 3) but is still possible. Anchoring seals outside the machine automatically is on the roadmap.

### 4. Time-of-check / time-of-use gaps

- **scan / verify versus the agent.** A file can be changed after `verify` passes and before the agent reads it. `watch` narrows the window to its polling interval but does not close it, and it only alerts.
- **probe versus real use.** `--probe` sees the tool list a server returns to this client at this moment. A server can return different descriptions later, to a different client name, after a delay, or only on its n-th start. A changed description is only detected at the next `verify --probe`. Because the current MCP revision is stateless, a server may also change its list between any two calls.
- **Unpinned packages.** Even with an unchanged config, `npx -y pkg` can run different code tomorrow. This is reported (`mcp.runner.unpinned`) because the seal cannot cover it.
- **Hook.** The command text that the hook checks is the command Claude Code then runs, but files and scripts that the command refers to can change in between, and a harmless-looking command can run a script that was written earlier.
- **Reading files.** Sizes are checked on the open file handle rather than on the path, so a file swapped between a size check and the read cannot bypass the size cap.

These gaps are inherent to a tool that observes rather than mediates. Closing them needs enforcement inside the agent or an MCP proxy (see ROADMAP).

### 5. The `--probe` feature

Starting a configured MCP server is running untrusted code by design. Handling: opt-in flag, the commands are listed before anything runs, explicit confirmation (`yes` or `--yes`), one server at a time with a time limit, output limits, no tool calls, shutdown by closing standard input and then terminating the process. The server runs with the person's rights and environment, exactly as it would under the agent; the probe adds no sandbox.

### 6. The Claude Code hook

The hook reduces what a steered agent can do, it does not sandbox it. It fails closed for shell tools (exit code 2 on any error, because Claude Code treats other non-zero codes as non-blocking), never returns `allow`, and blocks edits to agent settings and to the seal. A local attacker, or an agent with another way to write files, can still remove the hook; `verify` and `watch` then report the changed settings file.

## Out of scope

- An attacker with administrator or root rights, or one who controls the Node.js runtime or this tool's own files.
- Organisation-managed settings and policies.
- Sandboxing agents or MCP servers, filtering their network traffic, or inspecting tool results at run time (this tool is not a proxy).
- Proving that a server, skill or package is safe. Clean results mean "no known warning signs".
- Vulnerabilities inside the agents themselves.
- Languages other than English for prompt-injection phrasing.
