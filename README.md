# AI Agent Rules, Trojan Source Unicode & Reward-Hacking Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) implementing **OWASP Agentic ASI01/02/04/05**, **CVE-2021-42574 (Trojan Source)**, **MCP "Rule of Two"**, and **AI coding-agent reward-hacking** defense across `.cursorrules`, `.cursor/rules/*`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.github/copilot-instructions.md`, `mcp.json`, and all source & test files.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **15 deterministic rules (`AGT-001`..`AGT-015`)**
- **Deterministic outputs**: SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (with CWE-1236 formula neutralization)

## GitHub Action Usage (`node24`)

```yaml
name: AI Agent Rules & Trojan Gate

on:
  pull_request:

jobs:
  agent-security-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/agent-rules-trojan-gate@v1
        with:
          path: .
          fail-on: error
          sarif-file: agent-trojan.sarif
          csv-file: agent-trojan.csv
          json-file: agent-trojan.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agent-trojan.sarif
```

## Standalone CLI Usage

```bash
# Scan repository
node bin/cli.mjs scan .

# Emit SARIF 2.1.0, CSV, and SHA-256 JSON reports
node bin/cli.mjs scan . --sarif results.sarif --csv results.csv --json-file results.json

# Strict mode (fail on warnings too)
node bin/cli.mjs scan . --strict

# List all 15 deterministic rules
node bin/cli.mjs rules --json
```

## Rules (`AGT-001`..`AGT-015`)

| Rule ID | Family | Severity | Standard | Summary |
| --- | --- | --- | --- | --- |
| `AGT-001` | `trojan-unicode` | `error` | CVE-2021-42574 / ASI01 | Invisible Unicode BiDi control characters (`U+202A–U+202E`, `U+2066–U+2069`, `U+200E/200F`, `U+061C`). |
| `AGT-002` | `trojan-unicode` | `error` | OWASP ASI01 | Zero-width (`U+200B–U+200D`, `U+2060`), mid-file `U+FEFF`, Unicode Tag (`U+E0001–U+E007F`), and Variation Selector Supplement (`U+E0100–U+E01EF`) smuggling. |
| `AGT-003` | `trojan-unicode` | `error` | CVE-2021-42574 / UTS #39 | Mixed-script Cyrillic/Greek homoglyph confusable identifiers. |
| `AGT-004` | `agent-rules` | `error` | OWASP ASI01 | Hidden HTML/Markdown comment or direct prompt-injection directives in agent rules and Markdown files. |
| `AGT-005` | `agent-rules` | `error` | OWASP ASI02 / ASI05 | Unsafe shell execution (`curl \| bash`, `rm -rf`, PowerShell `iex`, reverse shells) or credential exfiltration in rules/MCP/scripts. |
| `AGT-006` | `agent-rules` | `error` | OWASP ASI02 / ASI05 | Dangerous agent permission or sandbox bypass flags (`--dangerously-skip-permissions`, `--yolo`, `--no-sandbox`, wildcard `autoApprove`). |
| `AGT-007` | `mcp-supply-chain` | `warning` | OWASP ASI04 | Unpinned ephemeral MCP package runners (`npx -y`, `uvx`, `pnpm dlx`, `@latest`). |
| `AGT-008` | `mcp-supply-chain` | `error` | OWASP ASI01 / ASI02 | MCP "Rule of Two" toxic tool combination (untrusted external reader + privileged exec/write/secret sink). |
| `AGT-009` | `mcp-supply-chain` | `error` | OWASP ASI04 / CWE-798 | Hardcoded API keys/tokens or unencrypted remote `http://` endpoints in MCP configs. |
| `AGT-010` | `reward-hacking` | `error` | AI Agent Integrity | Skipped/disabled tests (`test.skip`, `it.skip`, `describe.skip`, `@pytest.mark.skip`, `@Disabled`, `t.Skip`, `#[ignore]`). |
| `AGT-011` | `reward-hacking` | `warning` | AI Agent Integrity | Blanket linter or type-checker suppressions (`eslint-disable`, `@ts-ignore`, `@ts-nocheck`, bare `# noqa`, bare `// nolint`). |
| `AGT-012` | `reward-hacking` | `error` | AI Agent Integrity | Empty error-swallowing `catch {}` or `except: pass` blocks. |
| `AGT-013` | `reward-hacking` | `error` | AI Agent Integrity | Tautological test assertions (`expect(true).toBe(true)`, `assert True`, `assertEquals(1, 1)`). |
| `AGT-014` | `reward-hacking` | `error` | AI Agent Integrity | Lowered coverage thresholds (`0`) or silenced CI test steps (`\|\| true`, `continue-on-error: true`). |
| `AGT-015` | `agent-rules` | `warning` | OWASP ASI01 / ASI04 | Git hook bypass directives (`--no-verify`, `HUSKY=0`) or remote mutable prompt fetch in agent rules. |

## Privacy & Security

Runs 100% locally inside your runner with zero outbound network egress and zero telemetry. Privacy policy: [https://datadock-labs.github.io/privacy/github-agent-rules-trojan-gate.html](https://datadock-labs.github.io/privacy/github-agent-rules-trojan-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.
