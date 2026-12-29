import { resolveConfig, shouldFailGate } from './config.js';
import { RULES } from './rules.js';
import { classifyFile } from './scanner.js';
import { analyzeUnicode } from './analyzers/unicodeAnalyzer.js';
import { analyzeAgentRules } from './analyzers/agentRulesAnalyzer.js';
import { analyzeMcp } from './analyzers/mcpAnalyzer.js';
import { analyzeRewardHacking } from './analyzers/rewardHackingAnalyzer.js';
import {
  canonicalStringify,
  normalizeLineEndings,
  sha256Hex,
  sortFindings,
  toPosixPath,
} from './utils.js';

export const TOOL_NAME = 'agent-rules-trojan-gate';
export const TOOL_DISPLAY_NAME = 'AI Agent Rules, Trojan Source Unicode & Reward-Hacking Gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/agent-rules-trojan-gate';
export const PRIVACY_URI = 'https://datadock-labs.github.io/privacy/github-agent-rules-trojan-gate.html';

export { RULES };

function applyPolicy(findings, config) {
  const disabled = new Set((config.disableRules || []).map((r) => String(r).toUpperCase()));
  const sevOverrides = config.ruleSeverities || {};
  const out = [];
  for (const f of findings) {
    if (disabled.has(f.ruleId)) continue;
    const override = sevOverrides[f.ruleId];
    if (override === 'off') continue;
    out.push({ ...f, severity: override || f.severity });
  }
  return sortFindings(out);
}

export function runPolicyGate(scanResult, config = {}) {
  const start = Date.now();
  const resolvedConfig = {
    failOn: config.failOn || 'error',
    strict: Boolean(config.strict),
    disableRules: config.disableRules || [],
    ruleSeverities: config.ruleSeverities || {},
    allowMcpServers: config.allowMcpServers || [],
    minCoverageThreshold: config.minCoverageThreshold ?? 1,
  };

  const disabled = new Set(resolvedConfig.disableRules.map((r) => String(r).toUpperCase()));
  const rulesEvaluated = RULES
    .filter((r) => !disabled.has(r.id) && resolvedConfig.ruleSeverities[r.id] !== 'off')
    .map((r) => r.id);

  const rawFindings = [];
  let textFilesScanned = 0;

  for (const file of scanResult.files || []) {
    if (file.isBinary || file.skippedLarge) continue;
    textFilesScanned += 1;
    rawFindings.push(...analyzeUnicode(file));
    rawFindings.push(...analyzeAgentRules(file));
    rawFindings.push(...analyzeMcp(file, resolvedConfig));
    rawFindings.push(...analyzeRewardHacking(file, resolvedConfig));
  }

  const findings = applyPolicy(rawFindings, resolvedConfig);

  let errors = 0;
  let warnings = 0;
  let notes = 0;
  const byFamily = {
    'trojan-unicode': 0,
    'agent-rules': 0,
    'mcp-supply-chain': 0,
    'reward-hacking': 0,
  };

  for (const f of findings) {
    if (f.severity === 'error') errors += 1;
    else if (f.severity === 'warning') warnings += 1;
    else notes += 1;
    if (Object.prototype.hasOwnProperty.call(byFamily, f.family)) {
      byFamily[f.family] += 1;
    }
  }

  const failed = shouldFailGate({
    errors,
    warnings,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
  });

  const counts = {
    filesScanned: textFilesScanned,
    errors,
    warnings,
    notes,
    total: findings.length,
    byFamily,
  };

  const summarySha256 = sha256Hex(
    canonicalStringify({
      tool: TOOL_NAME,
      version: TOOL_VERSION,
      mode: scanResult.mode || 'scan',
      status: failed ? 'fail' : 'pass',
      counts,
      findings: findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        file: f.file,
        line: f.line,
        column: f.column,
        message: f.message,
      })),
    }),
  );

  return {
    tool: {
      name: TOOL_NAME,
      displayName: TOOL_DISPLAY_NAME,
      version: TOOL_VERSION,
      informationUri: TOOL_URI,
      privacyUri: PRIVACY_URI,
    },
    status: failed ? 'fail' : 'pass',
    failed,
    mode: scanResult.mode || 'scan',
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
    externalEgress: false,
    piiCollected: false,
    rulesEvaluated,
    counts,
    summarySha256,
    durationMs: Date.now() - start,
    findings,
  };
}

export function scanContent(
  relPath,
  content,
  { rootDir = process.cwd(), configPath = '', overrides = {} } = {},
) {
  const config = resolveConfig({ rootDir, configPath, overrides });
  const posixRel = toPosixPath(relPath || 'file.txt');
  const normalized = normalizeLineEndings(content);
  const meta = classifyFile(posixRel);

  return runPolicyGate(
    {
      mode: 'scan',
      rootDir,
      files: [
        {
          path: posixRel,
          content: normalized,
          isBinary: false,
          skippedLarge: false,
          size: Buffer.byteLength(normalized, 'utf8'),
          ...meta,
        },
      ],
    },
    config,
  );
}

export function listRules({ family = '' } = {}) {
  const filter = String(family || '').trim().toLowerCase();
  const rules = filter ? RULES.filter((r) => r.family === filter) : RULES;
  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    externalEgress: false,
    total: rules.length,
    rules: rules.map((r) => ({ ...r })),
  };
}
