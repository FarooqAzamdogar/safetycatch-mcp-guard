# The Claude Code hook

`safetycatch-agent hook claude-pretooluse` is a [Claude Code](https://code.claude.com/docs/en/hooks) **PreToolUse** hook. Claude Code starts it before a tool runs, hands it the tool call as JSON on standard input, and obeys its answer. The hook blocks high-risk actions with a plain-language reason and asks you to confirm medium-risk ones.

Hook coverage is **Claude Code only** for now (see [ROADMAP.md](../ROADMAP.md) for other agents).

## Install

1. Build the tool (`pnpm run build`) or install it so that `safetycatch-agent` is on your `PATH`.
2. Print the settings snippet:

   ```bash
   safetycatch-agent hook print-config            # or: node dist/safetycatch-agent.mjs hook print-config
   ```

3. Merge the printed `hooks` block into `~/.claude/settings.json` (all projects) or `.claude/settings.json` (one project) **yourself**. `safetycatch-agent` never writes to your settings.
4. Run `safetycatch-agent seal` afterwards so that `safetycatch-agent verify` notices if the hook is later removed.

The snippet looks like this (the command is the path of the script that printed it):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Read|Write|Edit|MultiEdit|NotebookEdit|WebFetch|WebSearch",
        "hooks": [{ "type": "command", "command": "node \"/path/to/dist/safetycatch-agent.mjs\" hook claude-pretooluse", "timeout": 15, "onFailure": "block" }]
      },
      {
        "matcher": "mcp__.*",
        "hooks": [{ "type": "command", "command": "node \"/path/to/dist/safetycatch-agent.mjs\" hook claude-pretooluse", "timeout": 15, "onFailure": "block" }]
      }
    ]
  }
}
```

`"onFailure": "block"` is documented for hooks that time out: by default a timed-out PreToolUse hook does **not** block the call, with this field it does. If your Claude Code version reports the field as unknown, use `safetycatch-agent hook print-config --compat`, which leaves it out. The hook itself needs no help for its own errors: it exits with code 2, which always blocks.

## What it checks

| Tool | Check | Result |
|---|---|---|
| `Bash`, `PowerShell` | `analyzeCommand` from safetycatch-engine (download-and-run, hidden or encoded scripts, security tampering, destructive commands), plus agent-specific rules: reading credential stores or browser profiles, sending secrets to the network, switching security tools off, editing agent settings / hooks / MCP lists, adding start-up entries, starting another AI CLI with its checks off | blocked when high or critical |
| `Read` | credential stores and browser profile files | blocked |
| `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | agent settings, hooks, MCP server lists, the SafetyCatch seal, shell profiles, `authorized_keys`, git hooks, launch agents; and hidden Unicode or prompt-injection phrasing written into instruction files (`CLAUDE.md`, `AGENTS.md`, rules, skills) | blocked |
| `WebFetch` | `analyzeUrl` on the address; secrets in the address or prompt | blocked when high, asked when medium |
| `WebSearch` | secrets in the query | blocked |
| `mcp__*` | secrets in the tool input; look-alike addresses in the input; shell commands under command-like argument names (`command`, `cmd`, `shell_command`, `commandline`, `script`, `args`) get the same checks as `Bash` | blocked (high), asked (medium) |
| anything else | nothing | allowed |

Rule ids, explanations and fix advice are in [RULES.md](RULES.md) (category "Live actions").

Decisions: **critical / high -> deny**, **medium -> ask**, **low or nothing -> no output**. The hook never returns `allow`: when it has nothing to say it stays silent, so your normal permission prompts stay in charge. It can only add friction, never remove it.

Options: `--on-high ask` (ask instead of block), `--on-medium allow`, `--fail-open` (or `SAFETYCATCH_AGENT_HOOK_FAIL_OPEN=1`).

## The contract we follow

Read from the official hooks reference, <https://code.claude.com/docs/en/hooks>, on 2026-11-26.

**Input (standard input, one JSON object).** Common fields: `session_id`, `transcript_path`, `cwd`, `permission_mode` (`default`, `plan`, `acceptEdits`, `auto`, `dontAsk`, `bypassPermissions`), `hook_event_name`. For PreToolUse also `tool_name`, `tool_input`, `tool_use_id`. Tool inputs we read: `Bash` and `PowerShell`: `command`; `Read`: `file_path`; `Write`: `file_path`, `content`; `Edit`: `file_path`, `old_string`, `new_string`; `WebFetch`: `url`, `prompt`; `WebSearch`: `query`. MCP tools are named `mcp__<server>__<tool>`.

**Exit codes.**

- `0`: success; JSON on standard output is applied.
- `2`: blocking error; for PreToolUse the tool call is blocked and standard error is shown to Claude.
- any other code: a *non-blocking* error; the tool call **proceeds**.

Because "any other code" lets the call through, every failure path of this hook for shell tools ends with exit code 2, never 1 or 70.

**Decision output.** For PreToolUse the decision goes into `hookSpecificOutput`:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "SafetyCatch blocked this action: ..."
  }
}
```

`permissionDecision` is `allow`, `deny`, `ask` or `defer`. With `deny` the reason is shown to Claude; with `ask` it is shown to you in the prompt. When several hooks disagree the order is `deny` > `defer` > `ask` > `allow`. The top-level `decision` / `reason` fields are deprecated for this event and are not used here.

**Registration.** `hooks` -> event name -> list of `{ matcher, hooks: [{ type: "command", command, timeout, ... }] }`. A matcher made only of letters, digits, `_`, `-`, spaces, `,` and `|` is an exact list (`Edit|Write`); anything else is an unanchored regular expression (`mcp__.*`). `timeout` is in seconds (default 600 for command hooks). A hook that times out does not block by default; `"onFailure": "block"` changes that. Hooks can live in `~/.claude/settings.json`, `.claude/settings.json`, `.claude/settings.local.json`, managed settings, plugin `hooks/hooks.json`, and skill or sub-agent front matter.

**Not confirmed from the documentation** (the page is long and was read in parts): how a JSON `deny` interacts with `bypassPermissions` mode. The permissions page does state that a hook exiting with code 2 stops the call before permission rules are evaluated.

## Failing closed

| Situation | Result |
|---|---|
| input is not valid JSON, is empty or is larger than 4 MB | exit 2, reason on standard error |
| a `Bash` / `PowerShell` call without a `command` string | exit 2 |
| an internal error while checking a shell command | exit 2 |
| a mistyped option on the hook command line | exit 2 |
| an internal error while checking a non-shell tool | allowed (exit 0) |
| any of the above with `--fail-open` | allowed (exit 0), message on standard error |

"Could not check" is never reported as "safe": the message says that the check failed and how to change the behaviour.

## Speed

The hook is a new Node.js process per tool call. To keep that cheap the engine is loaded only when it is needed: reading and editing ordinary files is answered from path rules alone. Measured on the (loaded) development machine on 2026-11-26, where an empty `node -e ""` took about 0.3 to 0.4 s: file tools about 0.5 s, shell commands about 1.6 s. Most of the shell figure is the import of safetycatch-engine, which compiles its Unicode-aware phrase rules when it loads; this is reported to the engine project (see ROADMAP).

## Limits

- **Static.** The command text is analysed, not executed: variables built at run time, encodings the engine does not decode, aliases and scripts written to disk and run later are not seen.
- **Only the tools in the matcher.** Sub-agents, plugins and MCP servers that act outside Claude Code's tools are not covered.
- **The hook can be removed.** Anything that can edit your settings can delete the hook. The hook blocks the agent from doing so through `Write`, `Edit` and common shell forms, and `safetycatch-agent verify` / `safetycatch-agent watch` report a changed settings file, but this is detection, not prevention.
- **Hooks do not run everywhere.** `disableAllHooks`, `--bare` and safe mode switch user hooks off; a project file that sets `disableAllHooks` is reported by `safetycatch-agent scan` (`settings.hooks-disabled`).
- **Time of check versus time of use.** The command that is checked is the command Claude Code runs, but files it refers to can change between the check and the run.
- **English patterns.** Prompt-injection phrasing in other languages is not recognised yet.

## Trying it by hand

Put a hook input into a file and pipe it in (do not pass commands as arguments):

```bash
printf '%s' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pnpm test"}}' > in.json
node dist/safetycatch-agent.mjs hook claude-pretooluse < in.json; echo "exit: $?"
```

No output and exit code 0 means "nothing to add". A blocked call prints the JSON shown above.
