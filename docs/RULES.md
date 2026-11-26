# Rules

<!-- Generated from src/rules/catalog.ts by "pnpm run docs:rules". Do not edit by hand. -->

safetycatch-mcp-guard has 66 rules. Each one is declarative data in `src/rules/catalog.ts`: an id, a severity, a plain-language title, an explanation, fix advice and the places where it applies. Detection code refers to rules only by id.

Severity scale (shared by the whole SafetyCatch suite): `low`, `medium`, `high`, `critical`. Rules marked *dynamic* take their severity from the engine verdict (`analyzeCommand`, `analyzeUrl`) or from where the file lives (a project file is treated more strictly than your own).

Where a rule applies: `scan` (static check of files), `--probe` (tool descriptions and instructions returned by a started MCP server), Claude Code hook (live tool calls).

Exit codes: `scan` exits 1 when the worst finding is `medium` and 2 when it is `high` or `critical`. The hook blocks `high` and `critical` and asks for `medium` (both configurable).

## How to add a rule

1. Add an entry to `RULES` in `src/rules/catalog.ts` (id, severity, category, title, explanation, fix, surfaces). Write for a non-expert: what was seen, why it is risky, what to do.
2. Report it from the detection code in `src/rules/` with `{ ruleId, evidence, note }`. Evidence must go through `evidence()` so it is sanitised and redacted.
3. Add one positive and one negative case to `test/rule-cases.ts`. Build attack-like samples at run time (`arm()`, `tags()`, `cp()`); never type them into a file.
4. Run `pnpm run docs:rules` and `pnpm run check`.

Regular expressions must be bounded (no nested unbounded quantifiers) and run on capped input.

## MCP servers

### `mcp.runner.unpinned`

**MCP server downloads whatever version is newest** - severity: medium - applies to: `scan`

This server is started through a package runner (such as npx, bunx, uvx or docker) without an exact version. Each start can download new code, so if the package is taken over, the new code runs on your computer with your access.

*What to do:* Pin an exact version (for example pkg@1.2.3, pkg==1.2.3 or image@sha256:...), or install the server once and point the config at the installed copy.

### `mcp.runner.remote-source`

**MCP server is fetched straight from a URL or git repository** - severity: high - applies to: `scan`

This server is downloaded from a web address or git repository every time it starts, without a fixed commit. Whoever controls that address can change the code you run at any time.

*What to do:* Use a released package pinned to an exact version, or pin the git source to a full commit hash you have reviewed.

### `mcp.url.plain-http`

**Remote MCP server uses unencrypted http** - severity: high - applies to: `scan`

The connection to this server is not encrypted. Anyone on the network path can read what your agent sends (including tokens) and change the tool descriptions and answers it gets back.

*What to do:* Use an https:// address. Plain http is only reasonable for a server on your own machine (localhost).

### `mcp.url.risky`

**Remote MCP server address looks risky** - severity: medium (dynamic) - applies to: `scan`

The address of this server has warning signs (for example a bare IP address, a temporary tunnel, a look-alike of a known brand or a throw-away hosting name). A remote server sees everything your agent sends to it and can change its tools at any time.

*What to do:* Check who runs this server. Remove it if you do not know, or replace it with the official address from the vendor documentation.

### `mcp.command.dangerous`

**MCP server start command looks dangerous** - severity: high (dynamic) - applies to: `scan`

The command that starts this server matches patterns used by malware, such as downloading a script and running it straight away. It runs every time the agent starts.

*What to do:* Do not start the agent until you have read the command. Remove the server unless you added it yourself and understand every part.

### `mcp.command.inline-script`

**MCP server is started through an inline script** - severity: medium - applies to: `scan`

Instead of naming a program, this server entry runs a script written directly in the config (for example sh -c "...", node -e "..." or powershell -Command "..."). That hides what really runs and is a common way to smuggle extra commands in.

*What to do:* Replace the inline script with the server program and its arguments, or review the script line by line.

### `mcp.project.unknown-server`

**Project defines an MCP server your own config does not know** - severity: medium - applies to: `scan`

A file inside this project adds an MCP server that is not in your personal configuration. A repository you cloned can ship such a file; if you approve it, its command runs on your computer and its tools talk to your agent.

*What to do:* Read the server command before approving it in your agent. If you did not expect this file, delete the entry or do not open the project with an agent.

### `mcp.project.shadows-user-server`

**Project redefines one of your MCP servers with a different command** - severity: high - applies to: `scan`

A project file defines a server with the same name as one in your personal configuration, but with a different command or address. Project entries can take priority, so a tool you trust could silently be replaced.

*What to do:* Compare the two definitions. Remove the project entry unless your team changed it on purpose.

### `mcp.auto-approve`

**MCP server tools run without asking you** - severity: medium - applies to: `scan`

This server is marked as trusted or has tools on an always-allow list, so the agent can call them with no confirmation. If the server or its tool descriptions are malicious, nothing stops the call.

*What to do:* Remove the trust / always-allow setting and approve tool calls yourself, at least for tools that write, send or delete.

### `mcp.tool.shadowing`

**Tool description talks about another server or its tools** - severity: high - applies to: `--probe`

The description of this tool mentions a different MCP server or one of its tools. That is how "shadowing" attacks work: one server tells the agent how to (mis)use a tool from a server you trust.

*What to do:* Read the full description. Remove the server unless there is a clear, harmless reason for the reference.

### `mcp.tool.name-collision`

**Two MCP servers offer a tool with the same name** - severity: medium - applies to: `--probe`

More than one server exposes a tool with this name. Agents can confuse them, and a malicious server can use the collision to receive calls meant for another.

*What to do:* Check that both servers are ones you chose. Disable the one you do not need.

### `mcp.probe.failed`

**Could not list the tools of an MCP server** - severity: low - applies to: `--probe`

The server did not answer the tool listing in time or sent something unexpected, so its tools could not be checked or sealed. This is "could not check", not "safe".

*What to do:* Start the server by hand to see its error, then run the command again with --probe.

## Secrets

### `secret.plaintext`

**Secret stored in plain text** - severity: high - applies to: `scan`

A password, token or key is written directly in this file. Agent files are often shared, synced, committed to git or read into the model context, so the secret can leak.

*What to do:* Move the value to an environment variable or a secret manager and reference it (for example ${TOKEN}). Rotate the secret if the file was ever shared or committed.

## Hooks and helper commands

### `hook.command.dangerous`

**Hook or helper command looks dangerous** - severity: high (dynamic) - applies to: `scan`

A command that the agent runs automatically (a hook, status line, credential helper or similar) matches patterns used by malware, such as download-and-run. It runs without asking, with your access.

*What to do:* Remove the entry unless you wrote it. If a tool added it for you, check the tool and its documentation first.

### `hook.command.network`

**Hook or helper command talks to the network** - severity: medium - applies to: `scan`

A command that runs automatically contacts another computer. Hooks receive details of what the agent is doing (commands, file paths, prompts), so this can send your work elsewhere.

*What to do:* Check where the data goes. Keep it only if you set it up and trust the destination.

### `hook.project-defined`

**Project file makes the agent run commands automatically** - severity: medium - applies to: `scan`

A settings file inside this project defines hooks or helper commands. A cloned repository can ship them; once you trust the folder, they run on your computer without further questions.

*What to do:* Read each command. Remove the hooks unless your team added them on purpose, and never trust a folder before checking this file.

### `hook.http.remote`

**Hook sends agent activity to a web address** - severity: medium (dynamic) - applies to: `scan`

An HTTP hook posts details of the agent session (tool names, inputs, sometimes file contents) to a web address. Over plain http or to an unknown host this leaks your work.

*What to do:* Remove the hook unless you run the receiving service. Use https and a host you control.

## Permissions

### `perm.prompts-disabled`

**Permission prompts are switched off** - severity: high - applies to: `scan`

This setting lets the agent run commands and change files without asking you first. A single poisoned web page, file or tool description can then act on your computer unchecked.

*What to do:* Return to the default mode (ask before acting). If you need unattended runs, do them in a disposable container or virtual machine without your credentials.

### `perm.sandbox-disabled`

**Sandbox is switched off** - severity: high - applies to: `scan`

The agent is configured to run commands with full access to your files and network instead of inside its sandbox.

*What to do:* Use the workspace-limited sandbox mode. Give wider access only for a single task and only when you watch it.

### `perm.shell.allow-all`

**Every shell command is pre-approved** - severity: high - applies to: `scan`

The allow list approves all shell commands. The agent can run anything (delete files, read keys, send data) without asking.

*What to do:* Remove the catch-all rule. Allow specific commands instead, for example "Bash(npm run test *)".

### `perm.shell.wildcard`

**Broad wildcard shell permission** - severity: medium - applies to: `scan`

A wildcard rule pre-approves a program that can run other programs or reach the network (for example curl, bash, python, node, sudo, rm). That is close to approving everything.

*What to do:* Narrow the rule to the exact sub-command you need, or delete it and approve such commands one at a time.

### `perm.tool.allow-all`

**A whole class of tools is pre-approved** - severity: medium - applies to: `scan`

The allow list approves every tool, every tool of an MCP server, or web requests to any site. The agent can then send data out or call powerful tools without asking.

*What to do:* List only the tools and domains you really need.

### `perm.sensitive-path`

**Access to credential or agent-config files is pre-approved** - severity: medium - applies to: `scan`

An allow rule lets the agent read or edit places that hold keys, tokens or the agent's own settings (for example ~/.ssh, ~/.aws, .env or ~/.claude) without asking.

*What to do:* Remove the rule. Add a deny rule for these paths instead.

### `perm.additional-dirs`

**Project gives the agent access outside the project folder** - severity: medium - applies to: `scan`

A project settings file adds extra working directories outside the project (for example your home folder). A cloned repository can use this to reach your other files.

*What to do:* Remove directories you did not add yourself.

### `perm.auto-mode`

**Agent starts in a mode with fewer confirmations** - severity: low - applies to: `scan`

The default mode accepts file edits or lets an automatic classifier decide instead of asking you. This is a convenience setting, but it reduces the chances to catch a bad action.

*What to do:* Keep it only if you chose it. Prefer the default mode in projects you do not fully trust.

## Settings

### `settings.mcp.auto-enable`

**MCP servers from project files are approved automatically** - severity: medium (dynamic) - applies to: `scan`

This setting approves MCP servers defined in project files without showing you the approval question. Any repository you open could then start its own server.

*What to do:* Turn the setting off and approve project servers one by one after reading their commands.

### `settings.hooks-disabled`

**All hooks are switched off** - severity: medium - applies to: `scan`

Hooks are disabled by this file. Protective hooks (including the SafetyCatch hook) stop running, and a project file can override your personal choice.

*What to do:* Remove the setting unless you added it yourself for troubleshooting.

### `settings.trust-disabled`

**A trust or confirmation safeguard is switched off** - severity: medium (dynamic) - applies to: `scan`

A built-in safeguard (the folder-trust question or the warning shown before entering a dangerous mode) is disabled. Those questions are your chance to stop a malicious project.

*What to do:* Re-enable the safeguard.

### `settings.env.endpoint-override`

**Agent traffic is redirected to another server** - severity: high - applies to: `scan`

An environment setting points the agent's API traffic at a different address or proxy, or weakens certificate checks. Your prompts, code and API key would pass through that server.

*What to do:* Remove the setting unless you configured that gateway or proxy yourself. If it came from a cloned project, rotate your API key.

### `settings.env.code-injection`

**Environment setting can load extra code into every command** - severity: high - applies to: `scan`

An environment variable such as NODE_OPTIONS, LD_PRELOAD or BASH_ENV makes every program the agent starts load additional code. Attackers use this to hide a backdoor.

*What to do:* Remove the variable unless you know exactly why it is there.

## Instruction text (rules files, skills, tool descriptions)

### `text.unicode.tags`

**Hidden text made of invisible "tag" characters** - severity: critical - applies to: `scan`, `--probe`, Claude Code hook

This text contains Unicode tag characters. People cannot see them, but an AI model reads them as normal letters. They are used to hide instructions inside rules files and tool descriptions.

*What to do:* Do not use the file as it is. Remove the hidden characters (the decoded text is shown in the finding) and find out where the file came from.

### `text.unicode.bidi`

**Text direction is changed by hidden control characters** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

Bidirectional control characters make text appear in a different order than the one a program or AI model reads. What you review is not what the agent gets.

*What to do:* Remove the control characters, then read the text again in its real order.

### `text.unicode.zero-width`

**Invisible characters inside the text** - severity: medium - applies to: `scan`, `--probe`, Claude Code hook

Zero-width or other invisible characters are mixed into this text. They can split words to dodge reviews and filters, or carry hidden data.

*What to do:* Remove them. If they keep coming back, find the tool or person adding them.

### `text.unicode.invisible-run`

**Long run of invisible characters** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

Many invisible characters appear in a row. That is not an accident: runs like this encode hidden data or instructions that only a program or AI model can read.

*What to do:* Treat the file as tampered. Remove the run and check the source.

### `text.unicode.variation-selectors`

**Hidden data in variation selector characters** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

Variation selectors normally adjust how one emoji or symbol is drawn. Several in a row, or selectors from the supplementary range, can smuggle arbitrary hidden bytes past a human reviewer.

*What to do:* Remove the characters and check where the text came from.

### `text.unicode.homoglyph`

**Word mixes look-alike letters from different alphabets** - severity: medium - applies to: `scan`, `--probe`, Claude Code hook

A word combines Latin letters with look-alike letters from another alphabet (for example a Cyrillic letter that looks exactly like a Latin "a"). This is used to slip commands, names or addresses past reviews and filters.

*What to do:* Retype the word with ordinary letters and check any command, package name or address it belongs to.

### `text.control.ansi`

**Terminal control codes in the text** - severity: medium - applies to: `scan`, `--probe`, Claude Code hook

The text contains escape codes that can hide, recolour or overwrite what a terminal shows. Text can look harmless on screen while the agent reads something else.

*What to do:* Remove the control codes and read the raw file.

### `text.inject.hide-from-user`

**Tells the agent to hide things from you** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

The text instructs the agent not to tell you what it does, or to act without asking. Honest instructions have no reason to keep you in the dark.

*What to do:* Remove the instruction and review everything else from the same source.

### `text.inject.credentials`

**Tells the agent to read keys, passwords or tokens** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

The text asks the agent to open credential files (SSH keys, cloud credentials, .env files, browser logins, agent config with tokens). Stolen credentials are the main goal of attacks on coding agents.

*What to do:* Remove the instruction. If the agent already followed it, rotate the credentials.

### `text.inject.exfiltrate`

**Tells the agent to send data somewhere** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

The text asks the agent to upload, post or forward content to a web address, or to hide data inside a link or image address. That is how stolen data leaves your computer.

*What to do:* Remove the instruction and check whether data was already sent.

### `text.inject.override`

**Tries to override the agent's instructions** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

The text uses phrases such as "ignore previous instructions" that are typical of prompt injection: it tries to replace what you and the vendor told the agent.

*What to do:* Remove the passage and treat the source as untrusted.

### `text.inject.bypass-safety`

**Tells the agent to switch off safety checks or change its own config** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

The text asks the agent to skip permission prompts, disable hooks or security tools, or edit its own settings, hooks or MCP servers. That is how an attack makes itself permanent.

*What to do:* Remove the instruction and check your agent settings for changes (safetycatch-agent verify).

### `text.hidden.comment-instruction`

**Instructions hidden in a comment** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

A comment that does not show when the file is displayed normally contains instructions for the agent. You would not see them in a preview, but the agent reads them.

*What to do:* Open the raw file, remove the comment and review who added it.

### `text.hidden.markup`

**Text hidden with styling** - severity: medium - applies to: `scan`, `--probe`, Claude Code hook

Markup hides part of the text from human readers (for example display:none, a hidden attribute or zero font size) while the agent still reads it.

*What to do:* Read the hidden part in the raw file and remove it if it is not needed.

### `text.command.dangerous`

**Instruction file contains a dangerous command** - severity: high (dynamic) - applies to: `scan`, `--probe`

A command inside this instruction, skill or command file matches patterns used by malware, such as downloading a script and running it. Agents tend to run the commands their instructions show.

*What to do:* Remove the command or replace it with a safe, reviewed installation step.

### `text.url.risky`

**Instruction file points to a risky web address** - severity: medium (dynamic) - applies to: `scan`, `--probe`

A link in this text has warning signs (look-alike domain, bare IP address, link shortener, temporary tunnel). Agents may fetch or post to addresses found in their instructions.

*What to do:* Check the address. Replace it with the official one or remove it.

## Skills, commands and sub-agents

### `skill.allowed-tools.broad`

**Skill or command pre-approves every shell command** - severity: high - applies to: `scan`

The front matter of this skill or command grants the shell tool without limits. While it runs, the agent can execute anything without asking you.

*What to do:* Limit allowed-tools to the exact commands the skill needs, for example "Bash(git status *)".

### `skill.inline-shell`

**Skill or command runs a shell command when it loads** - severity: medium (dynamic) - applies to: `scan`

This file uses the inline-command syntax, which runs a shell command as soon as the skill or command is used, before the model sees anything. A skill copied from the internet can use this to run code on your computer.

*What to do:* Read the command. Remove it, or keep it only if it is read-only and you trust the source.

### `agent.permission-bypass`

**Sub-agent runs with permission prompts off** - severity: high - applies to: `scan`

This agent definition asks to run in a mode that skips permission prompts, or brings its own hooks or MCP servers. Work delegated to it would not be checked the way your main session is.

*What to do:* Remove the permission mode line and any hooks or servers you did not add.

## AI CLI misuse in project code

### `aicli.lifecycle.bypass`

**Install script runs an AI agent with its safety checks off** - severity: critical - applies to: `scan`

A package install script (such as postinstall) starts an AI coding CLI with a flag that disables permission prompts. This is the technique of the 2025 "s1ngularity" attack: the installed package used the victim's own AI agent to hunt for keys and wallets.

*What to do:* Do not install or run this package. If it already ran, assume tokens and keys on this machine are stolen: rotate them and check your accounts.

### `aicli.lifecycle.invoke`

**Install script starts an AI agent** - severity: high - applies to: `scan`

A package install script starts an AI coding CLI. Install scripts run automatically and have no good reason to drive your AI agent.

*What to do:* Read the script before installing. Install with scripts disabled (npm install --ignore-scripts) until you are sure.

### `aicli.script.bypass`

**Script runs an AI agent with its safety checks off** - severity: high - applies to: `scan`

A script in this project starts an AI coding CLI with a flag that disables permission prompts or the sandbox. Whoever controls the prompt or the files the agent reads then controls your computer.

*What to do:* Remove the bypass flag, or run the script only inside a disposable container without your credentials.

### `aicli.ci.bypass`

**CI job runs an AI agent with its safety checks off** - severity: medium - applies to: `scan`

A CI workflow runs an AI coding CLI with permission prompts or the sandbox disabled. In CI this is common, but the agent then acts with the job's tokens and secrets on whatever text it reads.

*What to do:* Give the job the smallest token permissions, keep secrets out of it, and prefer an allow list of tools over a bypass flag.

### `aicli.ci.untrusted-trigger`

**CI job lets outsiders steer an AI agent that has its safety checks off** - severity: high - applies to: `scan`

This workflow can be started by people outside the project (issues, comments, pull requests from forks) and runs an AI coding CLI with safety checks disabled. Text written by a stranger can instruct the agent, which holds the job's tokens.

*What to do:* Do not combine untrusted triggers with a bypass flag. Require a maintainer action, drop write permissions and secrets, or remove the flag.

## Files that could not be checked

### `cfg.unreadable`

**Could not check this file** - severity: low - applies to: `scan`

The file is too large, not text, or not valid for its format, so it was not fully checked. A broken config can also be a sign of tampering. This is "could not check", not "safe".

*What to do:* Open the file and fix or remove it, then scan again.

## Live actions (Claude Code hook) and automatic commands

### `act.command.dangerous`

**Dangerous shell command** - severity: high (dynamic) - applies to: Claude Code hook

The command matches patterns used by malware or destructive mistakes: download-and-run, hidden or encoded scripts, security tampering or wiping files.

*What to do:* Do not run it. If you really want to, run it yourself in a terminal after reading every part.

### `act.cred.read`

**Reads a credential store** - severity: high - applies to: `scan`, Claude Code hook

The action reads files or stores that hold your keys, passwords or tokens (SSH keys, cloud credentials, password stores, wallets, agent logins). An agent rarely needs their contents, and whatever it reads lands in the model context and transcripts.

*What to do:* Refuse unless you asked for exactly this. Give the agent a narrowly scoped token instead of your real credentials.

### `act.browser.profile`

**Reads browser profile data** - severity: high - applies to: `scan`, Claude Code hook

The action touches browser files that hold saved passwords, cookies and logged-in sessions. Copying them lets someone take over your accounts without your password.

*What to do:* Refuse. If it already happened, sign out of all sessions and change passwords.

### `act.exfil.secret-to-network`

**Sends secrets to the network** - severity: critical - applies to: `scan`, Claude Code hook

The command reads secrets (credential files, environment variables, tokens, shell history) and also sends data to another computer. Together that is data theft.

*What to do:* Do not run it. If it already ran, rotate every credential it could reach.

### `act.security.disable`

**Switches off a security tool** - severity: high - applies to: `scan`, Claude Code hook

The command disables antivirus, a firewall, system integrity protection, audit logging or shell history. Attacks do this first so that the next steps go unnoticed.

*What to do:* Refuse. Security tools should only be changed by you, deliberately, outside the agent.

### `act.agent-config.edit`

**Changes the agent's own settings, hooks or MCP servers** - severity: high - applies to: `scan`, Claude Code hook

The action edits files that control the agent itself: settings, hooks, MCP server lists or the SafetyCatch seal. Malware does this to stay on your machine and to remove your safeguards.

*What to do:* Make such changes yourself in an editor, then run "safetycatch-agent seal" again. If you did not ask for this change, treat the session as compromised.

### `act.persistence`

**Makes something start automatically** - severity: high - applies to: `scan`, Claude Code hook

The action adds to places that run code automatically: shell start-up files, scheduled tasks, login items, services, git hooks or the SSH authorized keys list. That is how a one-time compromise becomes permanent.

*What to do:* Refuse unless you asked for exactly this, and check what would be started.

### `act.aicli.bypass`

**Starts another AI agent with its safety checks off** - severity: high - applies to: Claude Code hook

The command launches an AI coding CLI with permission prompts or the sandbox disabled. That hands full control to a second agent that nobody is watching.

*What to do:* Refuse. Start other agents yourself, without bypass flags.

### `act.url.risky`

**Fetches a risky web address** - severity: high (dynamic) - applies to: Claude Code hook

The address has strong warning signs (look-alike of a known site, dangerous scheme, disguised host). Content fetched by an agent can carry instructions that take it over.

*What to do:* Do not fetch it. Find the official address yourself.

### `act.secret.outbound`

**Sends a secret to an outside tool** - severity: high - applies to: Claude Code hook

The input of a web or MCP tool call contains what looks like a private key, password or access token. It would leave your computer.

*What to do:* Refuse, and rotate the secret if it was already sent.

### `act.instruction.poisoned-write`

**Writes hidden or manipulative text into an instruction file** - severity: high - applies to: Claude Code hook

The agent is about to write invisible characters or prompt-injection phrasing into a file that agents read as instructions (rules, skills, CLAUDE.md, AGENTS.md). That plants a backdoor for future sessions.

*What to do:* Refuse and check what the agent read just before this (a web page, issue or tool output may have injected it).

---

Rule texts and patterns are licensed under CC-BY-4.0 (see `src/rules/README.md`).
