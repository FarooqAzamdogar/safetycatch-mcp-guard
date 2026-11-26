// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Message catalog: every user-facing string that is not a rule text.
// Rule titles, explanations and fixes live in src/rules/catalog.ts; the short
// notes that detection code appends to an explanation ("It touches ...") live
// next to their patterns in src/rules/.
// English is the source language.

import { CLI_NAME, PRODUCT_NAME, VERSION } from './product.ts';

export const MSG = {
  // ---------------------------------------------------------------- general
  help: `${PRODUCT_NAME} ${VERSION} - guard for AI coding agents and MCP tools

Usage: ${CLI_NAME} <command> [options]

Commands
  scan                    Find agent configuration and instruction files and report risks.
  seal                    Record the current state (file hashes, MCP server definitions) as approved.
  verify                  Compare the current state with the seal and say what changed.
  watch                   Keep watching the files and alert when one changes.
  hook claude-pretooluse  Claude Code PreToolUse hook: reads the hook JSON from standard input.
  hook print-config       Print the settings snippet that enables the hook (nothing is written).
  mcp                     Run a small MCP server (stdio) with check_url, check_command, check_text_for_secrets.
  rules                   List all rules.

Where to look
  --home <dir>            Home folder to scan (default: your home folder, or SAFETYCATCH_AGENT_HOME).
  --project <dir>         Project folder to scan (default: the current folder).
  --no-home               Skip user-level files.
  --no-project            Skip project files.

scan options
  --json                  Print the result as JSON.
  --sarif <file>          Also write a SARIF 2.1.0 report to <file> ("-" for standard output).
  --deps                  Also check install scripts of packages in node_modules.
  --no-code               Skip package.json, scripts and CI workflows.
  --verbose               List every file that was found.

seal / verify options
  --seal-file <path>      Seal location (default: <home>/.safetycatch/agent-seal.json, or
                          <project>/.safetycatch/agent-seal.json when --project is given).
  --probe                 START each local (stdio) MCP server and record its tool list.
                          This RUNS the server commands from your config files. No tool is ever called.
  --yes                   Do not ask before --probe runs the commands.
  --probe-timeout <sec>   Time limit per server (default 10).
  --expect-digest <hex>   verify: fail unless the seal has exactly this digest (keep the digest somewhere safe).
  --json                  Print the result as JSON.

watch options
  --interval <sec>        Seconds between checks (default 2).

hook options
  --fail-open             Allow the action when the check itself fails (default: block shell commands).
  --on-high <deny|ask>    What to do for high-risk actions (default deny).
  --on-medium <ask|allow> What to do for medium-risk actions (default ask).
  --compat                print-config: leave out newer optional hook fields.

Exit codes
  0  nothing at medium or above / seal matches / action allowed
  1  medium findings / something changed since the seal
  2  high or critical findings / a high-risk change
  3  the seal is missing, unreadable or fails its integrity check
  64 usage error      70 internal error

Environment
  SAFETYCATCH_AGENT_HOME           Home folder to use instead of the real one.
  SAFETYCATCH_AGENT_SEAL_KEY       Secret used to sign the seal (HMAC). Without it the seal is only checksummed.
  SAFETYCATCH_AGENT_HOOK_FAIL_OPEN Set to 1 for the same effect as --fail-open.
`,
  unknownCommand: (name: string): string => `Unknown command "${name}". Run "${CLI_NAME} help".`,
  unknownOption: (name: string): string => `Unknown option "${name}". Run "${CLI_NAME} help".`,
  missingValue: (name: string): string => `Option ${name} needs a value.`,
  badValue: (name: string, allowed: string): string => `Option ${name} must be one of: ${allowed}.`,
  internalError: 'Something went wrong inside the tool. This is "could not check", not "safe".',
  cannotWrite: (path: string): string => `Could not write the report to ${path}.`,
  jsonAndSarifStdout: 'Use either --json or --sarif - (both write to standard output).',
  nothingToSeal: 'Nothing to seal: no folder selected.',
  mcpNeedsStreams: 'The mcp command needs standard input and output streams.',

  // ---------------------------------------------------------------- scan notes and "could not check" reasons
  noteDepsChecked: (n: number): string => `Checked install scripts of ${n} installed package(s) in node_modules.`,
  noteNoComparison: 'User-level files were not scanned, so project MCP servers could not be compared with your own configuration.',
  noteNoHome: 'User-level agent files were skipped (--no-home).',
  noteNoProject: 'No project folder was scanned.',
  noteStaticLimit: 'Static checks cannot prove that an MCP server, skill or hook is safe. They only catch known warning signs.',
  fileTooLarge: (bytes: number): string => `file is too large to check (${bytes} bytes)`,
  fileNotText: 'file is not text',
  fileUnreadable: 'file could not be read',
  fileInvalid: (format: string, why: string): string => `not valid ${format}: ${why}`,

  // ---------------------------------------------------------------- scan report
  scanTitle: 'SafetyCatch agent scan',
  scanned: (files: number, servers: number): string => `Checked ${files} file(s) and ${servers} MCP server definition(s).`,
  nothingFound: 'No warning signs found. That does not prove everything is safe.',
  noFiles: 'No agent files were found in the scanned folders.',
  labelFile: 'File',
  labelWhat: 'What',
  labelSeen: 'Seen',
  labelFix: 'Fix',
  labelRule: 'Rule',
  summary: 'Summary',
  notes: 'Notes',
  filesHeader: 'Files found',
  unverifiedLocation: 'location not verified against vendor docs',

  // ---------------------------------------------------------------- seal
  sealWritten: (path: string, files: number, servers: number): string => `Seal written to ${path}: ${files} file(s), ${servers} MCP server definition(s).`,
  sealDigest: (digest: string): string => `Seal digest: ${digest}`,
  sealDigestHint: `Keep this digest somewhere outside this computer (password manager, CI secret). "${CLI_NAME} verify --expect-digest <digest>" then also detects a replaced seal file.`,
  sealUnsigned: 'The seal is checksummed but not signed: someone who can change your files can also rewrite the seal. Set SAFETYCATCH_AGENT_SEAL_KEY or use --expect-digest for tamper evidence.',
  sealSigned: 'The seal is signed with your SAFETYCATCH_AGENT_SEAL_KEY.',
  sealFindingsHint: (n: number): string => `The sealed state has ${n} open finding(s) at medium or above. Sealing records the state, it does not make it safe. Run "${CLI_NAME} scan" to see them.`,
  probeWarning: `--probe will START the MCP server commands below with your user account, exactly as your agent would.
Only continue if you already trust these commands. No tool will be called; only the tool list is requested.`,
  probeNone: 'No local (stdio) MCP servers to start.',
  probeConfirm: 'Type "yes" to run these commands: ',
  probeNeedYes: 'Refusing to run server commands without confirmation. Add --yes to confirm, or leave out --probe.',
  probeSkippedRemote: (n: number): string => `${n} remote server(s) were not contacted (this tool makes no network connections); their tool descriptions cannot be sealed.`,
  probeResult: (name: string, tools: number): string => `  ${name}: ${tools} tool(s) recorded`,
  probeFailed: (name: string, why: string): string => `  ${name}: could not list tools (${why})`,

  // ---------------------------------------------------------------- verify
  verifyTitle: 'SafetyCatch agent verify',
  verifyOk: 'Nothing changed since the seal.',
  verifyChanged: (n: number): string => `${n} change(s) since the seal:`,
  verifyNextStep: `If you made these changes yourself, run "${CLI_NAME} seal" again to approve the new state. If not, undo them and find out what changed your files.`,
  sealMissing: (path: string): string => `No seal found at ${path}. Run "${CLI_NAME} seal" first.`,
  sealUnreadable: (path: string, why: string): string => `The seal at ${path} cannot be used: ${why}`,
  sealTampered: 'The seal file does not match its own checksum. It was edited or damaged after it was written. Do not trust it; seal again after checking your files.',
  sealKeyMissing: 'This seal was signed with a key, but SAFETYCATCH_AGENT_SEAL_KEY is not set, so its signature cannot be checked.',
  sealKeyWrong: 'The seal signature does not match SAFETYCATCH_AGENT_SEAL_KEY. Either the key is different or the seal was changed.',
  sealDigestMismatch: 'The seal digest is not the one you expected (--expect-digest). The seal file was replaced or re-created.',
  sealOtherProject: 'Note: this seal was made in a different folder. If these changes are unexpected, check that you are verifying the right project.',
  sealProbeHint: 'The seal contains MCP tool lists. Run verify with --probe to compare them (this starts the server commands).',

  changeFileAdded: (file: string): string => `A new agent file appeared: ${file}.`,
  changeFileRemoved: (file: string): string => `A sealed agent file is gone: ${file}.`,
  changeFileChanged: (file: string): string => `The file ${file} changed since you sealed it.`,
  changeServerAdded: (name: string, file: string): string => `A new MCP server "${name}" was added in ${file}.`,
  changeServerRemoved: (name: string, file: string): string => `MCP server "${name}" was removed from ${file}.`,
  changeServerPart: {
    command: (name: string): string => `The command for MCP server "${name}" changed.`,
    args: (name: string): string => `The arguments for MCP server "${name}" changed.`,
    env: (name: string): string => `The environment variables for MCP server "${name}" changed.`,
    url: (name: string): string => `The address of MCP server "${name}" changed.`,
    headers: (name: string): string => `The request headers for MCP server "${name}" changed.`,
    options: (name: string): string => `The trust or enable options for MCP server "${name}" changed.`,
  },
  changeToolAdded: (tool: string, server: string): string => `MCP server "${server}" now offers a tool "${tool}" that was not there when you sealed it.`,
  changeToolRemoved: (tool: string, server: string): string => `The tool "${tool}" of MCP server "${server}" is gone.`,
  changeToolDescription: (tool: string, server: string): string => `The description of tool "${tool}" on MCP server "${server}" changed since you approved it - possible rug pull.`,
  changeToolSchema: (tool: string, server: string): string => `The input schema of tool "${tool}" on MCP server "${server}" changed since you approved it.`,
  changeInstructions: (server: string): string => `The instructions that MCP server "${server}" gives to the agent changed since you approved them - possible rug pull.`,
  changeProbeFailed: (server: string): string => `Could not list the tools of MCP server "${server}" this time, so they could not be compared.`,

  // ---------------------------------------------------------------- watch
  watchStart: (files: number, seconds: number): string => `Watching ${files} agent file(s), checking every ${seconds} second(s). Press Ctrl+C to stop.`,
  watchAdded: (file: string): string => `ALERT: new agent file ${file}`,
  watchChanged: (file: string): string => `ALERT: agent file changed ${file}`,
  watchRemoved: (file: string): string => `ALERT: agent file removed ${file}`,
  watchServersChanged: (file: string): string => `ALERT: MCP servers changed in ${file}`,
  watchFindings: (n: number): string => `  ${n} finding(s) in the new version:`,
  watchClean: '  No warning signs in the new version.',
  watchSealDiffers: `  This differs from your seal. Run "${CLI_NAME} verify" for details.`,

  // ---------------------------------------------------------------- hook
  hookBlocked: 'SafetyCatch blocked this action',
  hookAsk: 'SafetyCatch wants you to look at this action first',
  hookFailClosed: 'SafetyCatch could not check this action because of an internal error, so it was blocked to be safe. To allow actions when the check fails, start the hook with --fail-open.',
  hookBadInput: 'SafetyCatch could not read the hook input (it was not valid JSON), so the action was blocked to be safe.',
  hookOverride: 'If you are sure, run it yourself in a terminal, outside the agent.',
  hookConfigIntro: `Add this to the "hooks" section of ~/.claude/settings.json (user) or .claude/settings.json (project).
${PRODUCT_NAME} does not edit your settings. Merge by hand if you already have PreToolUse hooks.`,
} as const;
