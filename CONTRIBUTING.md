# Contributing

Thank you for helping. This project follows the SafetyCatch engineering conventions (`../docs/CONVENTIONS.md`); the points that matter most here are repeated below.

## Setup

Requirements: Node.js 22.18 or newer. No native build tools are needed.

```bash
# both repositories side by side
cd safetycatch-engine && pnpm install --frozen-lockfile && pnpm run build
cd ../safetycatch-mcp-guard && pnpm install --frozen-lockfile
pnpm run check            # typecheck + tests + build; must pass before a pull request
```

| Script | What it does |
|---|---|
| `pnpm run typecheck` | `tsc --noEmit` (strict, `erasableSyntaxOnly`) |
| `pnpm test` | `node --test "test/**/*.test.ts"` directly on TypeScript |
| `pnpm run build` | bundles `dist/safetycatch-agent.mjs` (a small launcher that turns on Node's compile cache, plus the CLI chunk and a lazily loaded engine chunk) with esbuild |
| `pnpm run check` | all three |
| `pnpm run knip` | lists unused files, exports and dependencies with [Knip](https://knip.dev) (fetched by `pnpm dlx`, not a dependency; CI runs it on Linux) |
| `pnpm run docs` | regenerates `docs/RULES.md` and `docs/SUPPORTED_AGENTS.md` |
| `pnpm run check:ascii` | lists non-ASCII characters in `src`, `test` and `scripts` |
| `npm start -- scan` | runs the CLI from source |

## Layout

```
src/agents/      registry of file locations (data) and discovery
src/parsers/     JSON/JSONC, TOML subset, YAML subset, front matter, shell words
src/rules/       rule catalog (data) and detection code
src/scan.ts      discover -> parse -> rules -> findings
src/seal.ts      seal file, integrity, comparison
src/probe.ts     opt-in MCP client (lists tools, never calls one)
src/hook/        Claude Code PreToolUse hook
src/mcp/         the "safetycatch-agent mcp" server
src/report.ts    text, JSON and SARIF output
src/launcher.ts  entry of the built command: turns on the compile cache, then loads src/bin.ts
src/cli.ts       command line; src/messages.ts holds every user-facing string
test/            tests; helpers.ts builds fixtures in temporary folders
```

## Adding a rule

1. Add the rule to `RULES` in `src/rules/catalog.ts`: id, severity, category, a plain-language title, an explanation a non-expert can follow, fix advice, and where it applies.
2. Report it from detection code with `{ ruleId, evidence, note }`. Evidence must go through `evidence()` (sanitised and redacted).
3. Add **one positive and one negative case** to `test/rule-cases.ts`. A test fails when a rule has no cases.
4. `pnpm run docs && pnpm run check`.

## Adding or re-verifying a file location or a CLI flag

1. Read the vendor's current documentation.
2. Add or update the entry in `src/agents/registry.ts` (or `src/rules/aicli.ts`) with `verified`, the `source` URL and a `note`. Do not mark something verified from memory.
3. `pnpm run docs`. A generic test creates a sample file for every registry entry and checks that it is discovered.

## Adding a language for injection phrasing

Add patterns to `PHRASE_RULES` in `src/rules/text.ts` with bounded gaps only (`{0,60}`, never `.*`), add positive and negative sentences to `test/text.test.ts`, and mark the language "machine translation, needs native review" in the README until a native speaker has reviewed it.

## Rules for code in this repository

- **Treat every input as hostile**: files, hook input, MCP server output, the seal. Use the parsers in `src/parsers/` (size, depth and node limits; objects without prototype). Never `eval`, `new Function`, or build a shell command from input.
- **Read-only by default.** Nothing may execute unless the user passed `--probe` and confirmed. Nothing may be written except the seal and a requested report. Never modify agent configuration.
- **No network.**
- **Fail safe.** "Could not check" is reported as such, never as "safe". The hook exits with code 2 on its own errors for shell tools.
- **Regular expressions** must be bounded and run on capped input; add hostile-input timing cases to `test/text.test.ts` for new text patterns.
- **Output**: plain language, no jargon in titles, paths relative to home or project, secrets redacted, everything through `sanitize`.
- **Strings** for users live in `src/messages.ts` or the rule catalog.

## Test data safety

- Never commit realistic attack strings: antivirus software may quarantine the file, and some refuse to start a process whose command line contains one. Write samples with `@@` inside sensitive words and pass them through `arm()` at run time.
- Never type invisible or look-alike characters into a file. Build them with `cp(0x200b)`, `tags('text')` and friends from `test/helpers.ts`. In source, write code points as numbers or as `\u{...}` escapes.
- Samples reach the code under test in memory or through standard input, never as command-line arguments.
- Use defanged hosts only: `example.com`, `*.example`, `*.test`, `*.invalid`, and documentation IP ranges (`203.0.113.0/24`).
- Tests must never touch real agent configuration. Use `fixture()`; it creates a temporary home and project.

## Review

- One logical change per pull request, with tests.
- New runtime dependencies need a justification in the README "Dependencies" section (pure JS or WASM, permissive license, maintained). Prefer none.
- Changes to the hook contract, the seal format or the probe must update `docs/HOOKS.md`, `THREAT_MODEL.md` or the README as needed.
- By contributing you agree that your contribution is licensed under Apache-2.0 (code) and CC-BY-4.0 (rule texts, patterns, registry data).
