# Security policy

## Reporting a vulnerability

Please report security problems **privately** through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for security problems.

This tool reads files that an attacker may have written and can start processes when asked to (`--probe`). Useful reports include:

- a file that makes `scan`, `seal`, `verify`, `watch` or the hook crash, hang, use excessive CPU or memory, or follow a path outside the scanned folders;
- any way to make the tool **execute** something from a scanned file without `--probe` and its confirmation;
- any way to make the tool **write** outside the seal file and a requested report;
- a secret, hidden character or terminal control code that reaches the output un-redacted or un-sanitised;
- a hook input that turns a block into an allow, or that makes the hook exit with a non-blocking error code for a shell command;
- a seal that verifies although the sealed files or the seal itself were changed (beyond the limits described in THREAT_MODEL.md);
- a detection bypass for a technique the README says is covered. Please defang samples: use `example.com`, `.test` or `.invalid` hosts, split attack strings so they do not trigger antivirus, and build invisible characters from code points.

We aim to acknowledge reports within 5 working days and to agree a disclosure date with you. Detection gaps that are not security bugs in the tool itself can be filed as normal issues (still defanged).

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |
| < 0.1 | no |

Only the latest 0.x release receives fixes until 1.0.

## Hardening notes for users

- Keep the seal digest or `SAFETYCATCH_AGENT_SEAL_KEY` somewhere a local attacker cannot read (see README "Keeping the seal honest").
- Use `--probe` only for MCP servers you would start anyway; it runs their commands.
- The hook is defence in depth. Keep your agent's own permission prompts on.
