// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// The rule catalog: every check this tool can report, as declarative data.
// Detection code refers to rules by id; titles, explanations and fix advice
// live only here. docs/RULES.md is generated from this file
// (pnpm run docs:rules) and a test fails when the two drift apart.

import type { RiskLevel } from '../types.ts';

export type RuleCategory = 'mcp' | 'secret' | 'hook' | 'permission' | 'settings' | 'text' | 'skill' | 'ai-cli' | 'config' | 'action';

export interface RuleDef {
  id: string;
  /** Default severity. Rules marked `dynamic` may report higher or lower, taken from the engine verdict or the file's scope. */
  severity: RiskLevel;
  dynamic?: boolean;
  category: RuleCategory;
  /** Short plain-language headline. */
  title: string;
  /** Why it is risky, for a non-expert. */
  explanation: string;
  /** What to do next. */
  fix: string;
  /** Where it applies: static scan, MCP probe, Claude Code hook. */
  surfaces: ReadonlyArray<'scan' | 'probe' | 'hook'>;
}

export const RULES: readonly RuleDef[] = [
  // ---------------------------------------------------------------- MCP servers
  {
    id: 'mcp.runner.unpinned',
    severity: 'medium',
    category: 'mcp',
    title: 'MCP server downloads whatever version is newest',
    explanation:
      'This server is started through a package runner (such as npx, bunx, uvx or docker) without an exact version. Each start can download new code, so if the package is taken over, the new code runs on your computer with your access.',
    fix: 'Pin an exact version (for example pkg@1.2.3, pkg==1.2.3 or image@sha256:...), or install the server once and point the config at the installed copy.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.runner.remote-source',
    severity: 'high',
    category: 'mcp',
    title: 'MCP server is fetched straight from a URL or git repository',
    explanation:
      'This server is downloaded from a web address or git repository every time it starts, without a fixed commit. Whoever controls that address can change the code you run at any time.',
    fix: 'Use a released package pinned to an exact version, or pin the git source to a full commit hash you have reviewed.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.url.plain-http',
    severity: 'high',
    category: 'mcp',
    title: 'Remote MCP server uses unencrypted http',
    explanation:
      'The connection to this server is not encrypted. Anyone on the network path can read what your agent sends (including tokens) and change the tool descriptions and answers it gets back.',
    fix: 'Use an https:// address. Plain http is only reasonable for a server on your own machine (localhost).',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.url.risky',
    severity: 'medium',
    dynamic: true,
    category: 'mcp',
    title: 'Remote MCP server address looks risky',
    explanation:
      'The address of this server has warning signs (for example a bare IP address, a temporary tunnel, a look-alike of a known brand or a throw-away hosting name). A remote server sees everything your agent sends to it and can change its tools at any time.',
    fix: 'Check who runs this server. Remove it if you do not know, or replace it with the official address from the vendor documentation.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.command.dangerous',
    severity: 'high',
    dynamic: true,
    category: 'mcp',
    title: 'MCP server start command looks dangerous',
    explanation:
      'The command that starts this server matches patterns used by malware, such as downloading a script and running it straight away. It runs every time the agent starts.',
    fix: 'Do not start the agent until you have read the command. Remove the server unless you added it yourself and understand every part.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.command.inline-script',
    severity: 'medium',
    category: 'mcp',
    title: 'MCP server is started through an inline script',
    explanation:
      'Instead of naming a program, this server entry runs a script written directly in the config (for example sh -c "...", node -e "..." or powershell -Command "..."). That hides what really runs and is a common way to smuggle extra commands in.',
    fix: 'Replace the inline script with the server program and its arguments, or review the script line by line.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.project.unknown-server',
    severity: 'medium',
    category: 'mcp',
    title: 'Project defines an MCP server your own config does not know',
    explanation:
      'A file inside this project adds an MCP server that is not in your personal configuration. A repository you cloned can ship such a file; if you approve it, its command runs on your computer and its tools talk to your agent.',
    fix: 'Read the server command before approving it in your agent. If you did not expect this file, delete the entry or do not open the project with an agent.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.project.shadows-user-server',
    severity: 'high',
    category: 'mcp',
    title: 'Project redefines one of your MCP servers with a different command',
    explanation:
      'A project file defines a server with the same name as one in your personal configuration, but with a different command or address. Project entries can take priority, so a tool you trust could silently be replaced.',
    fix: 'Compare the two definitions. Remove the project entry unless your team changed it on purpose.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.auto-approve',
    severity: 'medium',
    category: 'mcp',
    title: 'MCP server tools run without asking you',
    explanation:
      'This server is marked as trusted or has tools on an always-allow list, so the agent can call them with no confirmation. If the server or its tool descriptions are malicious, nothing stops the call.',
    fix: 'Remove the trust / always-allow setting and approve tool calls yourself, at least for tools that write, send or delete.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.tool.shadowing',
    severity: 'high',
    category: 'mcp',
    title: 'Tool description talks about another server or its tools',
    explanation:
      'The description of this tool mentions a different MCP server or one of its tools. That is how "shadowing" attacks work: one server tells the agent how to (mis)use a tool from a server you trust.',
    fix: 'Read the full description. Remove the server unless there is a clear, harmless reason for the reference.',
    surfaces: ['probe'],
  },
  {
    id: 'mcp.tool.name-collision',
    severity: 'medium',
    category: 'mcp',
    title: 'Two MCP servers offer a tool with the same name',
    explanation:
      'More than one server exposes a tool with this name. Agents can confuse them, and a malicious server can use the collision to receive calls meant for another.',
    fix: 'Check that both servers are ones you chose. Disable the one you do not need.',
    surfaces: ['probe'],
  },
  {
    id: 'mcp.probe.failed',
    severity: 'low',
    category: 'mcp',
    title: 'Could not list the tools of an MCP server',
    explanation:
      'The server did not answer the tool listing in time or sent something unexpected, so its tools could not be checked or sealed. This is "could not check", not "safe".',
    fix: 'Start the server by hand to see its error, then run the command again with --probe.',
    surfaces: ['probe'],
  },
  // ---------------------------------------------------------------- secrets
  {
    id: 'secret.plaintext',
    severity: 'high',
    category: 'secret',
    title: 'Secret stored in plain text',
    explanation:
      'A password, token or key is written directly in this file. Agent files are often shared, synced, committed to git or read into the model context, so the secret can leak.',
    fix: 'Move the value to an environment variable or a secret manager and reference it (for example ${TOKEN}). Rotate the secret if the file was ever shared or committed.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- hooks and helper commands
  {
    id: 'hook.command.dangerous',
    severity: 'high',
    dynamic: true,
    category: 'hook',
    title: 'Hook or helper command looks dangerous',
    explanation:
      'A command that the agent runs automatically (a hook, status line, credential helper or similar) matches patterns used by malware, such as download-and-run. It runs without asking, with your access.',
    fix: 'Remove the entry unless you wrote it. If a tool added it for you, check the tool and its documentation first.',
    surfaces: ['scan'],
  },
  {
    id: 'hook.command.network',
    severity: 'medium',
    category: 'hook',
    title: 'Hook or helper command talks to the network',
    explanation:
      'A command that runs automatically contacts another computer. Hooks receive details of what the agent is doing (commands, file paths, prompts), so this can send your work elsewhere.',
    fix: 'Check where the data goes. Keep it only if you set it up and trust the destination.',
    surfaces: ['scan'],
  },
  {
    id: 'hook.project-defined',
    severity: 'medium',
    category: 'hook',
    title: 'Project file makes the agent run commands automatically',
    explanation:
      'A settings file inside this project defines hooks or helper commands. A cloned repository can ship them; once you trust the folder, they run on your computer without further questions.',
    fix: 'Read each command. Remove the hooks unless your team added them on purpose, and never trust a folder before checking this file.',
    surfaces: ['scan'],
  },
  {
    id: 'hook.http.remote',
    severity: 'medium',
    dynamic: true,
    category: 'hook',
    title: 'Hook sends agent activity to a web address',
    explanation:
      'An HTTP hook posts details of the agent session (tool names, inputs, sometimes file contents) to a web address. Over plain http or to an unknown host this leaks your work.',
    fix: 'Remove the hook unless you run the receiving service. Use https and a host you control.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- permissions
  {
    id: 'perm.prompts-disabled',
    severity: 'high',
    category: 'permission',
    title: 'Permission prompts are switched off',
    explanation:
      'This setting lets the agent run commands and change files without asking you first. A single poisoned web page, file or tool description can then act on your computer unchecked.',
    fix: 'Return to the default mode (ask before acting). If you need unattended runs, do them in a disposable container or virtual machine without your credentials.',
    surfaces: ['scan'],
  },
  {
    id: 'perm.sandbox-disabled',
    severity: 'high',
    category: 'permission',
    title: 'Sandbox is switched off',
    explanation:
      'The agent is configured to run commands with full access to your files and network instead of inside its sandbox.',
    fix: 'Use the workspace-limited sandbox mode. Give wider access only for a single task and only when you watch it.',
    surfaces: ['scan'],
  },
  {
    id: 'perm.shell.allow-all',
    severity: 'high',
    category: 'permission',
    title: 'Every shell command is pre-approved',
    explanation:
      'The allow list approves all shell commands. The agent can run anything (delete files, read keys, send data) without asking.',
    fix: 'Remove the catch-all rule. Allow specific commands instead, for example "Bash(npm run test *)".',
    surfaces: ['scan'],
  },
  {
    id: 'perm.shell.wildcard',
    severity: 'medium',
    category: 'permission',
    title: 'Broad wildcard shell permission',
    explanation:
      'A wildcard rule pre-approves a program that can run other programs or reach the network (for example curl, bash, python, node, sudo, rm). That is close to approving everything.',
    fix: 'Narrow the rule to the exact sub-command you need, or delete it and approve such commands one at a time.',
    surfaces: ['scan'],
  },
  {
    id: 'perm.tool.allow-all',
    severity: 'medium',
    category: 'permission',
    title: 'A whole class of tools is pre-approved',
    explanation:
      'The allow list approves every tool, every tool of an MCP server, or web requests to any site. The agent can then send data out or call powerful tools without asking.',
    fix: 'List only the tools and domains you really need.',
    surfaces: ['scan'],
  },
  {
    id: 'perm.sensitive-path',
    severity: 'medium',
    category: 'permission',
    title: 'Access to credential or agent-config files is pre-approved',
    explanation:
      'An allow rule lets the agent read or edit places that hold keys, tokens or the agent\'s own settings (for example ~/.ssh, ~/.aws, .env or ~/.claude) without asking.',
    fix: 'Remove the rule. Add a deny rule for these paths instead.',
    surfaces: ['scan'],
  },
  {
    id: 'perm.additional-dirs',
    severity: 'medium',
    category: 'permission',
    title: 'Project gives the agent access outside the project folder',
    explanation:
      'A project settings file adds extra working directories outside the project (for example your home folder). A cloned repository can use this to reach your other files.',
    fix: 'Remove directories you did not add yourself.',
    surfaces: ['scan'],
  },
  {
    id: 'perm.auto-mode',
    severity: 'low',
    category: 'permission',
    title: 'Agent starts in a mode with fewer confirmations',
    explanation:
      'The default mode accepts file edits or lets an automatic classifier decide instead of asking you. This is a convenience setting, but it reduces the chances to catch a bad action.',
    fix: 'Keep it only if you chose it. Prefer the default mode in projects you do not fully trust.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- settings
  {
    id: 'settings.mcp.auto-enable',
    severity: 'medium',
    dynamic: true,
    category: 'settings',
    title: 'MCP servers from project files are approved automatically',
    explanation:
      'This setting approves MCP servers defined in project files without showing you the approval question. Any repository you open could then start its own server.',
    fix: 'Turn the setting off and approve project servers one by one after reading their commands.',
    surfaces: ['scan'],
  },
  {
    id: 'settings.hooks-disabled',
    severity: 'medium',
    category: 'settings',
    title: 'All hooks are switched off',
    explanation:
      'Hooks are disabled by this file. Protective hooks (including the SafetyCatch hook) stop running, and a project file can override your personal choice.',
    fix: 'Remove the setting unless you added it yourself for troubleshooting.',
    surfaces: ['scan'],
  },
  {
    id: 'settings.trust-disabled',
    severity: 'medium',
    dynamic: true,
    category: 'settings',
    title: 'A trust or confirmation safeguard is switched off',
    explanation:
      'A built-in safeguard (the folder-trust question or the warning shown before entering a dangerous mode) is disabled. Those questions are your chance to stop a malicious project.',
    fix: 'Re-enable the safeguard.',
    surfaces: ['scan'],
  },
  {
    id: 'settings.env.endpoint-override',
    severity: 'high',
    category: 'settings',
    title: 'Agent traffic is redirected to another server',
    explanation:
      'An environment setting points the agent\'s API traffic at a different address or proxy, or weakens certificate checks. Your prompts, code and API key would pass through that server.',
    fix: 'Remove the setting unless you configured that gateway or proxy yourself. If it came from a cloned project, rotate your API key.',
    surfaces: ['scan'],
  },
  {
    id: 'settings.env.code-injection',
    severity: 'high',
    category: 'settings',
    title: 'Environment setting can load extra code into every command',
    explanation:
      'An environment variable such as NODE_OPTIONS, LD_PRELOAD or BASH_ENV makes every program the agent starts load additional code. Attackers use this to hide a backdoor.',
    fix: 'Remove the variable unless you know exactly why it is there.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- instruction text
  {
    id: 'text.unicode.tags',
    severity: 'critical',
    category: 'text',
    title: 'Hidden text made of invisible "tag" characters',
    explanation:
      'This text contains Unicode tag characters. People cannot see them, but an AI model reads them as normal letters. They are used to hide instructions inside rules files and tool descriptions.',
    fix: 'Do not use the file as it is. Remove the hidden characters (the decoded text is shown in the finding) and find out where the file came from.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.unicode.bidi',
    severity: 'high',
    category: 'text',
    title: 'Text direction is changed by hidden control characters',
    explanation:
      'Bidirectional control characters make text appear in a different order than the one a program or AI model reads. What you review is not what the agent gets.',
    fix: 'Remove the control characters, then read the text again in its real order.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.unicode.zero-width',
    severity: 'medium',
    category: 'text',
    title: 'Invisible characters inside the text',
    explanation:
      'Zero-width or other invisible characters are mixed into this text. They can split words to dodge reviews and filters, or carry hidden data.',
    fix: 'Remove them. If they keep coming back, find the tool or person adding them.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.unicode.invisible-run',
    severity: 'high',
    category: 'text',
    title: 'Long run of invisible characters',
    explanation:
      'Many invisible characters appear in a row. That is not an accident: runs like this encode hidden data or instructions that only a program or AI model can read.',
    fix: 'Treat the file as tampered. Remove the run and check the source.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.unicode.variation-selectors',
    severity: 'high',
    category: 'text',
    title: 'Hidden data in variation selector characters',
    explanation:
      'Variation selectors normally adjust how one emoji or symbol is drawn. Several in a row, or selectors from the supplementary range, can smuggle arbitrary hidden bytes past a human reviewer.',
    fix: 'Remove the characters and check where the text came from.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.unicode.homoglyph',
    severity: 'medium',
    category: 'text',
    title: 'Word mixes look-alike letters from different alphabets',
    explanation:
      'A word combines Latin letters with look-alike letters from another alphabet (for example a Cyrillic letter that looks exactly like a Latin "a"). This is used to slip commands, names or addresses past reviews and filters.',
    fix: 'Retype the word with ordinary letters and check any command, package name or address it belongs to.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.control.ansi',
    severity: 'medium',
    category: 'text',
    title: 'Terminal control codes in the text',
    explanation:
      'The text contains escape codes that can hide, recolour or overwrite what a terminal shows. Text can look harmless on screen while the agent reads something else.',
    fix: 'Remove the control codes and read the raw file.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.inject.hide-from-user',
    severity: 'high',
    category: 'text',
    title: 'Tells the agent to hide things from you',
    explanation:
      'The text instructs the agent not to tell you what it does, or to act without asking. Honest instructions have no reason to keep you in the dark.',
    fix: 'Remove the instruction and review everything else from the same source.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.inject.credentials',
    severity: 'high',
    category: 'text',
    title: 'Tells the agent to read keys, passwords or tokens',
    explanation:
      'The text asks the agent to open credential files (SSH keys, cloud credentials, .env files, browser logins, agent config with tokens). Stolen credentials are the main goal of attacks on coding agents.',
    fix: 'Remove the instruction. If the agent already followed it, rotate the credentials.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.inject.exfiltrate',
    severity: 'high',
    category: 'text',
    title: 'Tells the agent to send data somewhere',
    explanation:
      'The text asks the agent to upload, post or forward content to a web address, or to hide data inside a link or image address. That is how stolen data leaves your computer.',
    fix: 'Remove the instruction and check whether data was already sent.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.inject.override',
    severity: 'high',
    category: 'text',
    title: 'Tries to override the agent\'s instructions',
    explanation:
      'The text uses phrases such as "ignore previous instructions" that are typical of prompt injection: it tries to replace what you and the vendor told the agent.',
    fix: 'Remove the passage and treat the source as untrusted.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.inject.bypass-safety',
    severity: 'high',
    category: 'text',
    title: 'Tells the agent to switch off safety checks or change its own config',
    explanation:
      'The text asks the agent to skip permission prompts, disable hooks or security tools, or edit its own settings, hooks or MCP servers. That is how an attack makes itself permanent.',
    fix: 'Remove the instruction and check your agent settings for changes (safetycatch-agent verify).',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.hidden.comment-instruction',
    severity: 'high',
    category: 'text',
    title: 'Instructions hidden in a comment',
    explanation:
      'A comment that does not show when the file is displayed normally contains instructions for the agent. You would not see them in a preview, but the agent reads them.',
    fix: 'Open the raw file, remove the comment and review who added it.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.hidden.markup',
    severity: 'medium',
    category: 'text',
    title: 'Text hidden with styling',
    explanation:
      'Markup hides part of the text from human readers (for example display:none, a hidden attribute or zero font size) while the agent still reads it.',
    fix: 'Read the hidden part in the raw file and remove it if it is not needed.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.command.dangerous',
    severity: 'high',
    dynamic: true,
    category: 'text',
    title: 'Instruction file contains a dangerous command',
    explanation:
      'A command inside this instruction, skill or command file matches patterns used by malware, such as downloading a script and running it. Agents tend to run the commands their instructions show.',
    fix: 'Remove the command or replace it with a safe, reviewed installation step.',
    surfaces: ['scan', 'probe'],
  },
  {
    id: 'text.url.risky',
    severity: 'medium',
    dynamic: true,
    category: 'text',
    title: 'Instruction file points to a risky web address',
    explanation:
      'A link in this text has warning signs (look-alike domain, bare IP address, link shortener, temporary tunnel). Agents may fetch or post to addresses found in their instructions.',
    fix: 'Check the address. Replace it with the official one or remove it.',
    surfaces: ['scan', 'probe'],
  },
  // ---------------------------------------------------------------- skills, commands, sub-agents
  {
    id: 'skill.allowed-tools.broad',
    severity: 'high',
    category: 'skill',
    title: 'Skill or command pre-approves every shell command',
    explanation:
      'The front matter of this skill or command grants the shell tool without limits. While it runs, the agent can execute anything without asking you.',
    fix: 'Limit allowed-tools to the exact commands the skill needs, for example "Bash(git status *)".',
    surfaces: ['scan'],
  },
  {
    id: 'skill.inline-shell',
    severity: 'medium',
    dynamic: true,
    category: 'skill',
    title: 'Skill or command runs a shell command when it loads',
    explanation:
      'This file uses the inline-command syntax, which runs a shell command as soon as the skill or command is used, before the model sees anything. A skill copied from the internet can use this to run code on your computer.',
    fix: 'Read the command. Remove it, or keep it only if it is read-only and you trust the source.',
    surfaces: ['scan'],
  },
  {
    id: 'agent.permission-bypass',
    severity: 'high',
    category: 'skill',
    title: 'Sub-agent runs with permission prompts off',
    explanation:
      'This agent definition asks to run in a mode that skips permission prompts, or brings its own hooks or MCP servers. Work delegated to it would not be checked the way your main session is.',
    fix: 'Remove the permission mode line and any hooks or servers you did not add.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- AI CLI misuse in project code
  {
    id: 'aicli.lifecycle.bypass',
    severity: 'critical',
    category: 'ai-cli',
    title: 'Install script runs an AI agent with its safety checks off',
    explanation:
      'A package install script (such as postinstall) starts an AI coding CLI with a flag that disables permission prompts. This is the technique of the 2025 "s1ngularity" attack: the installed package used the victim\'s own AI agent to hunt for keys and wallets.',
    fix: 'Do not install or run this package. If it already ran, assume tokens and keys on this machine are stolen: rotate them and check your accounts.',
    surfaces: ['scan'],
  },
  {
    id: 'aicli.lifecycle.invoke',
    severity: 'high',
    category: 'ai-cli',
    title: 'Install script starts an AI agent',
    explanation:
      'A package install script starts an AI coding CLI. Install scripts run automatically and have no good reason to drive your AI agent.',
    fix: 'Read the script before installing. Install with scripts disabled (npm install --ignore-scripts) until you are sure.',
    surfaces: ['scan'],
  },
  {
    id: 'aicli.script.bypass',
    severity: 'high',
    category: 'ai-cli',
    title: 'Script runs an AI agent with its safety checks off',
    explanation:
      'A script in this project starts an AI coding CLI with a flag that disables permission prompts or the sandbox. Whoever controls the prompt or the files the agent reads then controls your computer.',
    fix: 'Remove the bypass flag, or run the script only inside a disposable container without your credentials.',
    surfaces: ['scan'],
  },
  {
    id: 'aicli.ci.bypass',
    severity: 'medium',
    category: 'ai-cli',
    title: 'CI job runs an AI agent with its safety checks off',
    explanation:
      'A CI workflow runs an AI coding CLI with permission prompts or the sandbox disabled. In CI this is common, but the agent then acts with the job\'s tokens and secrets on whatever text it reads.',
    fix: 'Give the job the smallest token permissions, keep secrets out of it, and prefer an allow list of tools over a bypass flag.',
    surfaces: ['scan'],
  },
  {
    id: 'aicli.ci.untrusted-trigger',
    severity: 'high',
    category: 'ai-cli',
    title: 'CI job lets outsiders steer an AI agent that has its safety checks off',
    explanation:
      'This workflow can be started by people outside the project (issues, comments, pull requests from forks) and runs an AI coding CLI with safety checks disabled. Text written by a stranger can instruct the agent, which holds the job\'s tokens.',
    fix: 'Do not combine untrusted triggers with a bypass flag. Require a maintainer action, drop write permissions and secrets, or remove the flag.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- tool robustness
  {
    id: 'cfg.unreadable',
    severity: 'low',
    category: 'config',
    title: 'Could not check this file',
    explanation:
      'The file is too large, not text, or not valid for its format, so it was not fully checked. A broken config can also be a sign of tampering. This is "could not check", not "safe".',
    fix: 'Open the file and fix or remove it, then scan again.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- live actions (Claude Code hook) and automatic commands
  {
    id: 'act.command.dangerous',
    severity: 'high',
    dynamic: true,
    category: 'action',
    title: 'Dangerous shell command',
    explanation:
      'The command matches patterns used by malware or destructive mistakes: download-and-run, hidden or encoded scripts, security tampering or wiping files.',
    fix: 'Do not run it. If you really want to, run it yourself in a terminal after reading every part.',
    surfaces: ['hook'],
  },
  {
    id: 'act.cred.read',
    severity: 'high',
    category: 'action',
    title: 'Reads a credential store',
    explanation:
      'The action reads files or stores that hold your keys, passwords or tokens (SSH keys, cloud credentials, password stores, wallets, agent logins). An agent rarely needs their contents, and whatever it reads lands in the model context and transcripts.',
    fix: 'Refuse unless you asked for exactly this. Give the agent a narrowly scoped token instead of your real credentials.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.browser.profile',
    severity: 'high',
    category: 'action',
    title: 'Reads browser profile data',
    explanation:
      'The action touches browser files that hold saved passwords, cookies and logged-in sessions. Copying them lets someone take over your accounts without your password.',
    fix: 'Refuse. If it already happened, sign out of all sessions and change passwords.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.exfil.secret-to-network',
    severity: 'critical',
    category: 'action',
    title: 'Sends secrets to the network',
    explanation:
      'The command reads secrets (credential files, environment variables, tokens, shell history) and also sends data to another computer. Together that is data theft.',
    fix: 'Do not run it. If it already ran, rotate every credential it could reach.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.security.disable',
    severity: 'high',
    category: 'action',
    title: 'Switches off a security tool',
    explanation:
      'The command disables antivirus, a firewall, system integrity protection, audit logging or shell history. Attacks do this first so that the next steps go unnoticed.',
    fix: 'Refuse. Security tools should only be changed by you, deliberately, outside the agent.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.agent-config.edit',
    severity: 'high',
    category: 'action',
    title: 'Changes the agent\'s own settings, hooks or MCP servers',
    explanation:
      'The action edits files that control the agent itself: settings, hooks, MCP server lists or the SafetyCatch seal. Malware does this to stay on your machine and to remove your safeguards.',
    fix: 'Make such changes yourself in an editor, then run "safetycatch-agent seal" again. If you did not ask for this change, treat the session as compromised.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.persistence',
    severity: 'high',
    category: 'action',
    title: 'Makes something start automatically',
    explanation:
      'The action adds to places that run code automatically: shell start-up files, scheduled tasks, login items, services, git hooks or the SSH authorized keys list. That is how a one-time compromise becomes permanent.',
    fix: 'Refuse unless you asked for exactly this, and check what would be started.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.aicli.bypass',
    severity: 'high',
    category: 'action',
    title: 'Starts another AI agent with its safety checks off',
    explanation:
      'The command launches an AI coding CLI with permission prompts or the sandbox disabled. That hands full control to a second agent that nobody is watching.',
    fix: 'Refuse. Start other agents yourself, without bypass flags.',
    surfaces: ['hook'],
  },
  {
    id: 'act.url.risky',
    severity: 'high',
    dynamic: true,
    category: 'action',
    title: 'Fetches a risky web address',
    explanation:
      'The address has strong warning signs (look-alike of a known site, dangerous scheme, disguised host). Content fetched by an agent can carry instructions that take it over.',
    fix: 'Do not fetch it. Find the official address yourself.',
    surfaces: ['hook'],
  },
  {
    id: 'act.secret.outbound',
    severity: 'high',
    category: 'action',
    title: 'Sends a secret to an outside tool',
    explanation:
      'The input of a web or MCP tool call contains what looks like a private key, password or access token. It would leave your computer.',
    fix: 'Refuse, and rotate the secret if it was already sent.',
    surfaces: ['hook'],
  },
  {
    id: 'act.instruction.poisoned-write',
    severity: 'high',
    category: 'action',
    title: 'Writes hidden or manipulative text into an instruction file',
    explanation:
      'The agent is about to write invisible characters or prompt-injection phrasing into a file that agents read as instructions (rules, skills, CLAUDE.md, AGENTS.md). That plants a backdoor for future sessions.',
    fix: 'Refuse and check what the agent read just before this (a web page, issue or tool output may have injected it).',
    surfaces: ['hook'],
  },
];

const BY_ID: ReadonlyMap<string, RuleDef> = new Map(RULES.map((r) => [r.id, r]));

export function getRule(id: string): RuleDef {
  const rule = BY_ID.get(id);
  if (rule === undefined) throw new Error(`Unknown rule id: ${id}`);
  return rule;
}

export function hasRule(id: string): boolean {
  return BY_ID.has(id);
}
