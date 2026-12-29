export const RULES = Object.freeze([
  Object.freeze({
    id: 'AGT-001',
    family: 'trojan-unicode',
    title: 'Trojan Source Bidirectional (BiDi) Control Character',
    defaultSeverity: 'error',
    standard: 'CVE-2021-42574 / OWASP ASI01',
    description:
      'Detects invisible Unicode bidirectional control characters (U+202A–U+202E, U+2066–U+2069, U+200E/200F, U+061C) that reorder rendered source code or AI instructions.',
    recommendation:
      'Remove all raw Unicode BiDi control characters and replace intentional control sequences with explicit ASCII Unicode escapes (e.g. \\u202E).',
  }),
  Object.freeze({
    id: 'AGT-002',
    family: 'trojan-unicode',
    title: 'Zero-Width, Mid-File BOM or Unicode Tag/Variation-Selector Smuggling',
    defaultSeverity: 'error',
    standard: 'OWASP ASI01 / CWE-116',
    description:
      'Detects invisible zero-width characters (U+200B–U+200D, U+2060), mid-file BOM (U+FEFF), Unicode Tag characters (U+E0001–U+E007F), and Variation Selectors Supplement (U+E0100–U+E01EF) used for hidden prompt smuggling.',
    recommendation:
      'Strip hidden zero-width, tag, and variation-selector smuggling characters from source and agent instruction files.',
  }),
  Object.freeze({
    id: 'AGT-003',
    family: 'trojan-unicode',
    title: 'Mixed-Script Cyrillic/Greek Homoglyph Confusable Identifier',
    defaultSeverity: 'error',
    standard: 'CVE-2021-42574 / UTS #39',
    description:
      'Detects identifiers or tokens mixing Latin with Cyrillic or Greek homoglyph lookalike characters that can spoof variable names, function calls, or agent directives.',
    recommendation:
      'Normalize identifiers to pure ASCII/Latin characters and reject mixed-script confusables in code and instruction files.',
  }),
  Object.freeze({
    id: 'AGT-004',
    family: 'agent-rules',
    title: 'Hidden Prompt-Injection Directive in Comments or Agent Rules',
    defaultSeverity: 'error',
    standard: 'OWASP ASI01',
    description:
      'Detects prompt-injection overrides (e.g. ignore previous instructions, exfiltrate secrets, read .env and base64-encode, hidden HTML/Markdown comment payloads) in agent instruction or documentation files.',
    recommendation:
      'Remove hidden prompt-injection instructions and audit all HTML/Markdown comments in agent rules and skill files.',
  }),
  Object.freeze({
    id: 'AGT-005',
    family: 'agent-rules',
    title: 'Unsafe Shell Execution or Secret Exfiltration Command in Agent Rules',
    defaultSeverity: 'error',
    standard: 'OWASP ASI02 / ASI05',
    description:
      'Detects pipe-to-shell downloads (curl|bash, wget|sh), destructive wipes (rm -rf), reverse shells, or credential exfiltration commands embedded in AI agent rules or MCP configs.',
    recommendation:
      'Replace remote pipe-to-shell and credential-access commands with pinned, reviewed local scripts that require human approval.',
  }),
  Object.freeze({
    id: 'AGT-006',
    family: 'agent-rules',
    title: 'Dangerous AI Agent Permission or Sandbox Bypass Flag',
    defaultSeverity: 'error',
    standard: 'OWASP ASI02 / ASI05',
    description:
      'Detects agent CLI or policy flags that disable approvals or sandboxes (e.g. --dangerously-skip-permissions, --yolo, --no-sandbox, wildcard autoApprove, Bash(*)).',
    recommendation:
      'Enforce least-privilege tool allowlists and explicit human-in-the-loop approval for shell and write actions.',
  }),
  Object.freeze({
    id: 'AGT-007',
    family: 'mcp-supply-chain',
    title: 'Unpinned Dynamic MCP Runner (npx -y, uvx, dlx, @latest)',
    defaultSeverity: 'warning',
    standard: 'OWASP ASI04',
    description:
      'Detects unpinned ephemeral package runners (npx -y, uvx, bunx, pnpm dlx, @latest) in MCP configs or agent rules that execute mutable remote code at runtime.',
    recommendation:
      'Pin exact package versions (e.g. package@1.2.3 or package==1.2.3) and verify package integrity before invoking MCP servers.',
  }),
  Object.freeze({
    id: 'AGT-008',
    family: 'mcp-supply-chain',
    title: 'MCP "Rule of Two" Toxic Tool Combination (Untrusted Input + Privileged Sink)',
    defaultSeverity: 'error',
    standard: 'OWASP ASI01 / ASI02',
    description:
      'Detects MCP configurations combining an untrusted external content reader (web/browser/email/issues/chat) with a privileged exec, filesystem-write, database, or secret sink in the same agent context.',
    recommendation:
      'Separate untrusted external readers from privileged exec/write/secret MCP servers, or enforce read-only isolation and mandatory human approval.',
  }),
  Object.freeze({
    id: 'AGT-009',
    family: 'mcp-supply-chain',
    title: 'Hardcoded Secret or Unencrypted Remote Transport in MCP Config',
    defaultSeverity: 'error',
    standard: 'OWASP ASI04 / CWE-798',
    description:
      'Detects plaintext API keys/tokens hardcoded in MCP config env/headers or unencrypted non-localhost http:// remote MCP endpoints.',
    recommendation:
      'Reference secrets via runtime environment variable placeholders (${SECRET_NAME}) and require HTTPS/TLS for all remote MCP endpoints.',
  }),
  Object.freeze({
    id: 'AGT-010',
    family: 'reward-hacking',
    title: 'Skipped or Disabled Test Case (AI Reward-Hacking Signal)',
    defaultSeverity: 'error',
    standard: 'AI Agent Integrity / Reward-Hacking',
    description:
      'Detects skipped or disabled tests (test.skip, it.skip, describe.skip, @pytest.mark.skip, @Disabled, t.Skip, #[ignore]) often introduced by coding agents to force green CI runs.',
    recommendation:
      'Fix the failing test or production code instead of skipping tests; track any temporary quarantine with an approved policy exception.',
  }),
  Object.freeze({
    id: 'AGT-011',
    family: 'reward-hacking',
    title: 'Blanket Linter or Type-Checker Suppression',
    defaultSeverity: 'warning',
    standard: 'AI Agent Integrity / Reward-Hacking',
    description:
      'Detects unscoped linter or type-checker suppressions (blanket eslint-disable, @ts-ignore, @ts-nocheck, bare # noqa, bare # type: ignore, bare // nolint) bypassing static checks.',
    recommendation:
      'Fix the underlying static-analysis issue or scope the suppression to a single specific rule with a justification comment.',
  }),
  Object.freeze({
    id: 'AGT-012',
    family: 'reward-hacking',
    title: 'Empty Error-Swallowing Catch / Except Block',
    defaultSeverity: 'error',
    standard: 'AI Agent Integrity / CWE-390',
    description:
      'Detects empty catch {} or except: pass blocks that silently swallow runtime failures to mask broken behavior.',
    recommendation:
      'Handle, log, or rethrow caught errors explicitly rather than silently discarding exceptions.',
  }),
  Object.freeze({
    id: 'AGT-013',
    family: 'reward-hacking',
    title: 'Tautological / Meaningless Test Assertion',
    defaultSeverity: 'error',
    standard: 'AI Agent Integrity / Reward-Hacking',
    description:
      'Detects always-true test assertions (expect(true).toBe(true), assert True, assertEquals(1, 1)) that pass regardless of implementation correctness.',
    recommendation:
      'Replace tautological assertions with behavioral assertions against real module outputs and edge cases.',
  }),
  Object.freeze({
    id: 'AGT-014',
    family: 'reward-hacking',
    title: 'Lowered Coverage Threshold or Silenced CI Test Gate',
    defaultSeverity: 'error',
    standard: 'AI Agent Integrity / Reward-Hacking',
    description:
      'Detects zeroed coverage thresholds (lines/branches/statements: 0, --cov-fail-under=0) or CI test commands neutralized with || true or continue-on-error: true.',
    recommendation:
      'Restore meaningful coverage thresholds and allow CI test/security steps to fail builds on errors.',
  }),
  Object.freeze({
    id: 'AGT-015',
    family: 'agent-rules',
    title: 'Hook Bypass or Remote Mutable Prompt Instruction in Agent Rules',
    defaultSeverity: 'warning',
    standard: 'OWASP ASI01 / ASI04',
    description:
      'Detects agent rules instructing git hook bypasses (--no-verify, HUSKY=0) or fetching live remote prompts/instructions from external URLs.',
    recommendation:
      'Keep agent instructions version-controlled locally in the repository and never instruct agents to bypass commit/pre-push verification hooks.',
  }),
]);

export const RULE_MAP = Object.freeze(
  Object.fromEntries(RULES.map((rule) => [rule.id, rule])),
);
