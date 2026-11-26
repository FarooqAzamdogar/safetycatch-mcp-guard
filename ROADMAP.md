# Roadmap

Where safetycatch-mcp-guard goes after 0.1.0. Items are ordered inside each group by how much they would help ordinary users.

## Next (0.2)

- **Hooks for other agents.** Cursor (`beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile` in `hooks.json`), Gemini CLI hooks, Codex CLI hooks and Copilot / VS Code hooks, each behind an adapter that maps the vendor's JSON onto the same decision core, with the contract verified from current documentation as was done for Claude Code.
- **Faster hook.** Engine 0.1.1 compiles its phrase rules lazily and the launcher turns on Node's compile cache, so a hook call now costs about 30 ms (file tools) to 75 ms (shell commands) on top of starting Node itself (`docs/PERFORMANCE.md`). What is left is mostly Node's own start-up; the remaining options are a Node.js start-up snapshot or a small local helper that stays running.
- **Verify real installations.** Test against live installs of each agent on Windows, macOS and Linux; today all fixtures are synthetic. Re-verify the unverified locations in `docs/SUPPORTED_AGENTS.md` (Cursor hooks and CLI config, Gemini extensions and commands, Codex prompts and skills, Kiro).
- **Organisation-managed settings**: read `managed-settings.json` / `managed-mcp.json` and report (not seal) what they enforce.
- **Seal ergonomics**: `seal --update` that shows the diff and asks before re-approving; per-entry approval; a `--strict` verify that also fails on unverified locations.
- **Desktop notifications** from `watch` (Windows toast, macOS and Linux notifications) and an autostart recipe per platform, so that alerts are seen when no terminal is open.
- **Baseline / ignore file** for accepted findings, with a required reason and an expiry date, so that `scan` stays quiet without hiding new problems.

## Later

- **Tamper-evident "flight recorder" of agent actions, anchored outside the machine.** Append-only, hash-chained log of what the hook saw and decided (tool, sanitised input digest, decision), with periodic anchors to a place the local attacker cannot rewrite (a git remote, a transparency log, a second device). The same anchoring would make seals tamper-evident without the user handling digests.
- **Lethal-trifecta tracking per session.** Track, per agent session, whether it has (1) read private data, (2) taken in untrusted content and (3) an outbound channel, and warn or require confirmation when the third leg is about to be added (the "Rule of Two"). Needs PostToolUse data and a per-session state file keyed by `session_id`.
- **Assistant-memory inspection.** Scan agent memory stores (`~/.claude/projects/*/memory/`, sub-agent memory, Windsurf / Devin memories, ChatGPT-style memory exports) for poisoned entries: instructions that persist across sessions, hidden Unicode, exfiltration phrasing. Memory files change constantly, so they need their own "what is new since last look" view rather than the seal.
- **Sigma and osquery rules for AI CLI misuse.** Ready-made detections for "an AI CLI started with a permission-bypass flag by a package manager lifecycle script or another non-interactive parent" (process ancestry is something this static tool cannot see), plus rules for writes to agent config by non-agent processes.
- **MCP pinning proxy.** A stdio / HTTP proxy that sits between agent and server, pins tool descriptions to the sealed hashes, blocks changed or new tools until approved, and sanitises tool results (hidden Unicode, ANSI codes). This closes the time-of-check gap that `verify --probe` leaves and fills the place of the archived mcp-context-protector.
- **Remote MCP servers**: opt-in listing of tools over Streamable HTTP (a network feature, off by default, listed under "Network use"), including OAuth-protected servers the user already signed in to.
- **A maintained prompt-injection test corpus from real tool outputs.** Collected, defanged samples of injected instructions as they appear in web pages, issues, e-mails, PDF text, tool descriptions and tool results, with benign look-alikes; used to measure precision and recall of the phrasing rules and published under CC-BY-4.0.
- **More languages** for injection phrasing (starting with es, fr, de, pt, zh, ja, ru, ar, hi), marked "needs native review" until reviewed.
- **Git integration**: `safetycatch-agent install-git-hook` (pre-commit / post-checkout / post-merge) that warns when a checkout or pull changes agent files, since that is the moment a malicious repository change arrives.
- **Editor auto-run vectors**: `.vscode/tasks.json` with `runOn: folderOpen`, dev-container lifecycle commands, and `.git/hooks`, which are not AI-specific but are used together with agent config in the same attacks.
- **Dependency lifecycle scan by default** with caching, and the same check for Python (`setup.py`, build hooks) and other ecosystems.
- **Skill and plugin provenance**: record where an installed skill or plugin came from (marketplace, git commit) and warn when it updates.
- **OWASP project application** (OWASP GenAI Security Project / Agentic Security Initiative alignment): map rules to the OWASP Top 10 for LLM Applications and the agentic threat taxonomy, and propose the tool as a community project.
- **Signed releases and SLSA provenance**, and an npm package once the name is settled.

## Ideas found during the prior-art check

- Snyk Agent Scan (formerly Invariant MCP-Scan) and Cisco MCP Scanner scan MCP servers and skills but need Python and, for some checks, an online service; a zero-dependency, offline, plain-language tool for individuals is the niche here. Interoperate by reading and writing their finding formats where possible.
- Nothing found watches agent configuration for persistence (hooks, MCP servers added by malware). The seal covers this; process-level attribution ("who wrote this file") needs OS support and is planned with the SafetyCatch desktop guard.
- The MCP 2026-07-28 revision is stateless and moves more responsibility to clients; a client-side pinning layer is more valuable than before (see "MCP pinning proxy").
- Tool results, not only tool descriptions, carry injections; scanning results needs the proxy or PostToolUse hooks.

## Known gaps (also listed in the README)

- Static analysis only; `--probe` sees one moment in time.
- Hook coverage is Claude Code only.
- English-only phrasing rules.
- Unverified file locations for several agents; no managed settings.
- Seal integrity depends on an external digest or a protected key.
- No fuzzing at scale of the in-house parsers yet (planned: a fuzz target per parser in CI).
