# Changelog

All notable changes to `@datadock-labs/agent-rules-trojan-gate` will be documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Zero-dependency pure-JS static analysis engine (`src/core/`) implementing all 15 deterministic rules (`AGT-001`..`AGT-015`) covering CVE-2021-42574 Trojan Source Unicode, invisible smuggling characters, Cyrillic/Greek homoglyphs, hidden prompt injections, unsafe agent rules, MCP "Rule of Two" toxic combinations, and AI coding-agent reward hacking.
- Policy configuration loader (`.datadock-policy.json`) and deterministic SHA-256 report envelope.
- SARIF 2.1.0, RFC 4180 CRLF CSV (with CWE-1236 formula neutralization), SHA-256 JSON, and GitHub Step Summary Markdown reporters.
- GitHub Marketplace Action (`node24`, `bin/action-entry.mjs`) and standalone CLI (`bin/cli.mjs`).
- Cross-platform `node:test` test suite covering all 15 rules, negative/false-positive checks, CLI E2E, Action E2E, and hygiene invariants.
