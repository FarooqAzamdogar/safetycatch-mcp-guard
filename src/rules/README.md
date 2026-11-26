# Rules and data

The files in this folder, the AI CLI flag table in `aicli.ts` and the agent file registry in `../agents/registry.ts` hold the detection knowledge of safetycatch-mcp-guard:

| File | Content |
|---|---|
| `catalog.ts` | every rule: id, severity, plain-language title, explanation, fix advice, where it applies |
| `text.ts` | hidden-Unicode checks and prompt-injection phrase patterns |
| `actions.ts` | patterns for credential stores, browser profiles, secrets leaving the machine, security tools, agent configuration and start-up locations |
| `aicli.ts` | AI coding CLIs, their program names, permission-bypass flags and non-interactive flags, each marked verified or unverified |
| `mcp.ts`, `settings.ts`, `code.ts` | detection code for MCP server definitions, agent settings and project code |
| `../agents/registry.ts` | where agents keep their files, each location marked verified or unverified with its source |

## License

The **rule texts, patterns, flag table and registry data** are licensed under the Creative Commons Attribution 4.0 International license (**CC-BY-4.0**, <https://creativecommons.org/licenses/by/4.0/>). You may reuse them in other tools, including commercial ones, with attribution to "The SafetyCatch Authors".

The **code** that applies them is licensed under Apache-2.0 like the rest of the repository.

## Writing rules

See `docs/RULES.md` ("How to add a rule") and `CONTRIBUTING.md`. In short: plain language, one positive and one negative test case per rule, bounded regular expressions on capped input, and no realistic attack strings or invisible characters typed into any file.
