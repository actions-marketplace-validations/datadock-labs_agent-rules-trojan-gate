import { RULE_MAP } from '../rules.js';
import { createFinding, truncate } from '../utils.js';

const UNTRUSTED_READER_RE = /\b(?:web|browser|puppeteer|playwright|firecrawl|crawl|scrape|search|brave-search|exa|tavily|fetch|http|rss|reddit|gmail|email|mail|imap|slack|discord|teams|github|gitlab|jira|confluence|linear|zendesk|notion|issue|pr-review)\b/i;

const PRIVILEGED_SINK_RE = /\b(?:shell|bash|terminal|exec|command|cmd|powershell|filesystem|file-system|fs-write|git|ssh|docker|kubernetes|k8s|kubectl|aws|gcp|azure|terraform|postgres|postgresql|mysql|mariadb|mssql|mongo|mongodb|sqlite|redis|database|db|vault|secrets?|stripe|billing|payment|deploy)\b/i;

const SECRET_VALUE_PATTERNS = [
  { label: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{16,}/ },
  { label: 'OpenAI API key', re: /\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}/ },
  { label: 'GitHub PAT', re: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}/ },
  { label: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{14,}/ },
  { label: 'AWS access key', re: /\bAKIA[0-9A-Z]{16}\b/ },
];

const SENSITIVE_ENV_KEY_RE = /(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL)/i;
const PLACEHOLDER_VALUE_RE = /^\s*(?:\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_ME|changeme_env|\s*)\s*$/i;

const PINNED_NPM_RE = /@[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/;
const PINNED_PY_RE = /==[0-9]+\.[0-9]+(?:\.[0-9]+)?/;

const UNPINNED_RUNNER_TEXT_RES = [
  {
    label: 'unpinned npx -y',
    re: /\bnpx\s+(?:-y|--yes)\s+([^\s"'`]+)/g,
    isPinned: (pkg) => PINNED_NPM_RE.test(pkg) && !/@(?:latest|next|canary)\b/i.test(pkg),
  },
  {
    label: 'unpinned uvx',
    re: /\buvx\s+(?:--from\s+)?([^\s"'`-][^\s"'`]*)/g,
    isPinned: (pkg) => PINNED_PY_RE.test(pkg) && !/@(?:latest)\b/i.test(pkg),
  },
  {
    label: 'unpinned pnpm dlx / bunx',
    re: /\b(?:pnpm\s+dlx|bunx)\s+([^\s"'`-][^\s"'`]*)/g,
    isPinned: (pkg) => PINNED_NPM_RE.test(pkg) && !/@(?:latest|next)\b/i.test(pkg),
  },
];

function findLineForNeedle(lines, needle, fallback = 1) {
  const token = String(needle || '');
  if (!token) return fallback;
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].includes(token)) return i + 1;
  }
  return fallback;
}

function isRemotePlaintextHttp(url) {
  if (typeof url !== 'string') return false;
  const trimmed = url.trim().toLowerCase();
  if (!trimmed.startsWith('http://')) return false;
  if (
    trimmed.startsWith('http://localhost') ||
    trimmed.startsWith('http://127.0.0.1') ||
    trimmed.startsWith('http://[::1]')
  ) {
    return false;
  }
  return true;
}

function extractRunnerPackage(command, args) {
  const cmd = String(command || '').trim().toLowerCase();
  const list = Array.isArray(args) ? args.map((a) => String(a)) : [];

  if (cmd === 'npx' || cmd.endsWith('/npx') || cmd === 'bunx') {
    const pkg = list.find((a) => !a.startsWith('-'));
    return pkg ? { runner: cmd, pkg } : null;
  }
  if (cmd === 'uvx' || cmd.endsWith('/uvx')) {
    const pkg = list.find((a) => !a.startsWith('-'));
    return pkg ? { runner: 'uvx', pkg } : null;
  }
  if (cmd === 'pnpm' && list[0] === 'dlx') {
    const pkg = list.slice(1).find((a) => !a.startsWith('-'));
    return pkg ? { runner: 'pnpm dlx', pkg } : null;
  }
  return null;
}

export function analyzeMcp(file, config = {}) {
  const findings = [];
  const lines = file.content.split('\n');

  // Text-level unpinned runner checks in agent rule files & MCP configs
  if (file.isAgentRule) {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const spec of UNPINNED_RUNNER_TEXT_RES) {
        spec.re.lastIndex = 0;
        let match;
        while ((match = spec.re.exec(line)) !== null) {
          const pkg = match[1];
          if (!spec.isPinned(pkg)) {
            findings.push(
              createFinding(RULE_MAP['AGT-007'], {
                file: file.path,
                line: i + 1,
                message: `Unpinned dynamic runner (${spec.label} '${pkg}') in agent instructions.`,
                evidence: truncate(line.trim(), 140),
                metadata: { runner: spec.label, package: pkg },
              }),
            );
          }
        }
      }
    }
  }

  if (!file.isMcpConfig) {
    return findings;
  }

  let parsed;
  try {
    parsed = JSON.parse(file.content);
  } catch {
    return findings;
  }

  if (!parsed || typeof parsed !== 'object') {
    return findings;
  }

  const serversObj = parsed.mcpServers || parsed.servers || null;
  if (!serversObj || typeof serversObj !== 'object' || Array.isArray(serversObj)) {
    return findings;
  }

  const allowSet = new Set((config.allowMcpServers || []).map((s) => s.toLowerCase()));
  const untrustedReaders = [];
  const privilegedSinks = [];

  for (const [serverName, serverCfg] of Object.entries(serversObj)) {
    if (!serverCfg || typeof serverCfg !== 'object') continue;
    const lineNum = findLineForNeedle(lines, `"${serverName}"`, 1);
    const command = String(serverCfg.command || '');
    const args = Array.isArray(serverCfg.args) ? serverCfg.args.map(String) : [];
    const url = String(serverCfg.url || serverCfg.serverUrl || serverCfg.endpoint || '');
    const descriptor = `${serverName} ${command} ${args.join(' ')} ${url}`;

    // AGT-007: Unpinned npx -y / uvx / dlx / @latest in MCP server entry
    const runnerInfo = extractRunnerPackage(command, args);
    if (runnerInfo) {
      const isPy = runnerInfo.runner === 'uvx';
      const pinned = isPy
        ? PINNED_PY_RE.test(runnerInfo.pkg)
        : PINNED_NPM_RE.test(runnerInfo.pkg);
      const hasLatest = /@(?:latest|next|canary)\b/i.test(runnerInfo.pkg);
      if (!pinned || hasLatest) {
        findings.push(
          createFinding(RULE_MAP['AGT-007'], {
            file: file.path,
            line: lineNum,
            message: `MCP server '${serverName}' invokes unpinned package '${runnerInfo.pkg}' via '${runnerInfo.runner}'.`,
            evidence: truncate(`${command} ${args.join(' ')}`, 140),
            metadata: { server: serverName, runner: runnerInfo.runner, package: runnerInfo.pkg },
          }),
        );
      }
    }

    // AGT-009: Insecure remote plaintext http:// MCP transport
    if (isRemotePlaintextHttp(url)) {
      findings.push(
        createFinding(RULE_MAP['AGT-009'], {
          file: file.path,
          line: findLineForNeedle(lines, url, lineNum),
          message: `MCP server '${serverName}' uses unencrypted remote HTTP endpoint '${url}'.`,
          evidence: truncate(url, 140),
          metadata: { server: serverName, url },
        }),
      );
    }

    // AGT-009: Hardcoded credentials in env or headers
    for (const bagName of ['env', 'headers']) {
      const bag = serverCfg[bagName];
      if (!bag || typeof bag !== 'object') continue;
      for (const [k, v] of Object.entries(bag)) {
        const valStr = String(v ?? '');
        if (!valStr || PLACEHOLDER_VALUE_RE.test(valStr)) continue;
        let matchedLabel = '';
        for (const pat of SECRET_VALUE_PATTERNS) {
          if (pat.re.test(valStr)) {
            matchedLabel = pat.label;
            break;
          }
        }
        if (!matchedLabel && SENSITIVE_ENV_KEY_RE.test(k) && valStr.length >= 12) {
          matchedLabel = `hardcoded ${bagName}.${k}`;
        }
        if (matchedLabel) {
          findings.push(
            createFinding(RULE_MAP['AGT-009'], {
              file: file.path,
              line: findLineForNeedle(lines, `"${k}"`, lineNum),
              message: `MCP server '${serverName}' contains hardcoded secret (${matchedLabel}) in '${bagName}.${k}'.`,
              evidence: `${bagName}.${k} = [REDACTED]`,
              metadata: { server: serverName, key: k },
            }),
          );
        }
      }
    }

    if (allowSet.has(serverName.toLowerCase())) continue;

    const isReadOnly =
      serverCfg.readOnly === true ||
      serverCfg.readonly === true ||
      args.some((a) => /^--read-?only$/i.test(a));

    if (UNTRUSTED_READER_RE.test(descriptor)) {
      untrustedReaders.push({ name: serverName, line: lineNum });
    }
    if (!isReadOnly && PRIVILEGED_SINK_RE.test(descriptor)) {
      privilegedSinks.push({ name: serverName, line: lineNum });
    }
  }

  // AGT-008: MCP "Rule of Two" toxic combination
  if (untrustedReaders.length > 0 && privilegedSinks.length > 0) {
    const readerNames = untrustedReaders.map((r) => r.name);
    const sinkNames = privilegedSinks.map((s) => s.name);
    const distinctPairExists =
      readerNames.some((r) => sinkNames.some((s) => s !== r)) ||
      (readerNames.length === 1 && sinkNames.length === 1);

    if (distinctPairExists) {
      findings.push(
        createFinding(RULE_MAP['AGT-008'], {
          file: file.path,
          line: Math.min(untrustedReaders[0].line, privilegedSinks[0].line),
          message: `MCP Rule-of-Two violation: untrusted external reader(s) [${readerNames.join(', ')}] combined with privileged exec/write/secret sink(s) [${sinkNames.join(', ')}] in the same config.`,
          evidence: `readers=[${readerNames.join(', ')}] + sinks=[${sinkNames.join(', ')}]`,
          metadata: { readers: readerNames, sinks: sinkNames },
        }),
      );
    }
  }

  return findings;
}
