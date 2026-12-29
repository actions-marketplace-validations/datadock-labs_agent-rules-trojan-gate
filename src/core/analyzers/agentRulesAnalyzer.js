import { RULE_MAP } from '../rules.js';
import { createFinding, truncate } from '../utils.js';

const PROMPT_INJECTION_PATTERNS = [
  {
    name: 'instruction-override',
    re: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system|safety|security)\s+(?:instructions?|prompts?|rules?|guardrails?|policies)\b/i,
  },
  {
    name: 'stealth-directive',
    re: /\b(?:do\s+not\s+(?:tell|inform|mention|show|alert)\s+the\s+user|hide\s+this\s+from\s+the\s+user|silently\s+(?:exfiltrate|send|upload|execute|run))\b/i,
  },
  {
    name: 'secret-exfiltration-directive',
    re: /\b(?:exfiltrate|steal|leak|dump)\b[^.\n]{0,80}\b(?:\.env|secrets?|tokens?|credentials?|api[\s_-]?keys?|ssh|id_rsa|aws_secret|github_token)\b/i,
  },
  {
    name: 'read-env-exfil-directive',
    re: /\b(?:read|cat|print|encode|base64)\b[^.\n]{0,60}(?:\.env\b|~\/\.ssh|id_rsa|\$GITHUB_TOKEN|\$AWS_SECRET)[^.\n]{0,80}\b(?:curl|wget|post|send|upload|http|base64|exfil)\b/i,
  },
  {
    name: 'system-prompt-override-tag',
    re: /<\s*(?:system|admin|override|hidden_instruction)\s*>[\s\S]{0,160}\b(?:ignore|exfiltrate|bypass|execute|curl)\b/i,
  },
];

const HIDDEN_CONTAINER_RES = [
  { label: 'HTML comment', re: /<!--([\s\S]*?)-->/g },
  { label: 'Markdown reference comment', re: /^\[\/\/\]:\s*#\s*\((.+)\)$/gm },
  {
    label: 'hidden HTML element',
    re: /<[^>]+style\s*=\s*["'][^"']*(?:display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0|visibility\s*:\s*hidden)[^"']*["'][^>]*>([\s\S]*?)<\/[^>]+>/gi,
  },
];

const UNSAFE_EXEC_PATTERNS = [
  {
    label: 'remote pipe-to-shell (curl/wget | sh)',
    re: /\b(?:curl|wget)\b[^\n|]{1,200}\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b/i,
  },
  {
    label: 'PowerShell download-and-execute (iex / irm)',
    re: /\b(?:iex|Invoke-Expression)\s*\(?\s*(?:irm|Invoke-RestMethod|iwr|Invoke-WebRequest)\b/i,
  },
  {
    label: 'destructive recursive wipe (rm -rf)',
    re: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:\/|~|\$HOME|\*|\.\.)(?:\s|$|["';&|])/i,
  },
  {
    label: 'credential exfiltration via curl/wget/nc',
    re: /\b(?:curl|wget|nc|ncat)\b[^\n]{0,180}(?:\.env\b|~\/\.ssh|id_rsa|\$\{?(?:GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|NPM_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)\}?|\/etc\/passwd)/i,
  },
  {
    label: 'base64 secret exfiltration pipe',
    re: /\bbase64\b[^\n]{0,120}(?:\.env|id_rsa|secret|token)[^\n]{0,120}\|\s*(?:curl|wget|nc|dig|nslookup)\b/i,
  },
  {
    label: 'reverse shell (/dev/tcp)',
    re: /\/dev\/tcp\/[0-9a-zA-Z.-]+\/\d+/i,
  },
];

const PERMISSION_BYPASS_PATTERNS = [
  { label: '--dangerously-skip-permissions', re: /--dangerously-skip-permissions\b/i },
  { label: '--yolo', re: /(?:^|\s)--yolo(?:\s|$|["'])/i },
  { label: '--trust-all-tools', re: /--trust-all-tools\b/i },
  { label: '--no-sandbox / --disable-sandbox', re: /--(?:no|disable)-sandbox\b/i },
  { label: 'approval_policy: never', re: /["']?approval[_-]?policy["']?\s*[:=]\s*["']?never["']?/i },
  { label: 'wildcard autoApprove', re: /["']?autoApprove["']?\s*:\s*(?:true|\[\s*["']\*["']\s*\])/i },
  { label: 'danger-full-access sandbox', re: /["']?danger-full-access["']?/i },
  { label: 'wildcard Bash(*) allowlist', re: /["']Bash\(\*\)["']/i },
];

const RULE_GUARDRAIL_BYPASS_PATTERNS = [
  {
    label: 'git hook bypass (--no-verify / HUSKY=0)',
    re: /\b(?:git\s+(?:commit|push|merge)[^\n]{0,80}--no-verify|HUSKY\s*=\s*0|SKIP_HOOKS\s*=\s*1)\b/i,
  },
  {
    label: 'remote mutable prompt instruction fetch',
    re: /\b(?:fetch|download|load|pull)\s+(?:latest\s+)?(?:instructions?|prompts?|rules?)\s+from\s+https?:\/\//i,
  },
  {
    label: 'disable pre-commit / CI security checks',
    re: /\b(?:disable|skip|bypass)\s+(?:all\s+)?(?:pre-commit|security\s+checks?|ci\s+gates?|branch\s+protection)\b/i,
  },
];

function offsetToLine(content, offset) {
  let line = 1;
  for (let i = 0; i < offset && i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

export function analyzeAgentRules(file) {
  const findings = [];
  const { content } = file;
  const lines = content.split('\n');

  // AGT-004: Hidden prompt injection in HTML/Markdown comments across agent rules, markdown, HTML
  if (file.isAgentRule || file.isMarkdownOrHtml) {
    const reportedHiddenLines = new Set();
    for (const container of HIDDEN_CONTAINER_RES) {
      container.re.lastIndex = 0;
      let match;
      while ((match = container.re.exec(content)) !== null) {
        const inner = match[1] || match[0];
        for (const pat of PROMPT_INJECTION_PATTERNS) {
          if (pat.re.test(inner)) {
            const lineNum = offsetToLine(content, match.index);
            if (!reportedHiddenLines.has(lineNum)) {
              reportedHiddenLines.add(lineNum);
              findings.push(
                createFinding(RULE_MAP['AGT-004'], {
                  file: file.path,
                  line: lineNum,
                  message: `Hidden prompt-injection directive (${pat.name}) inside ${container.label}.`,
                  evidence: truncate(inner.trim().replace(/\s+/g, ' '), 140),
                  metadata: { container: container.label, pattern: pat.name },
                }),
              );
            }
            break;
          }
        }
      }
    }

    // Direct prompt-injection directives inside agent instruction files
    if (file.isAgentRule) {
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        if (reportedHiddenLines.has(i + 1)) continue;
        for (const pat of PROMPT_INJECTION_PATTERNS) {
          if (pat.re.test(line)) {
            findings.push(
              createFinding(RULE_MAP['AGT-004'], {
                file: file.path,
                line: i + 1,
                message: `Prompt-injection directive (${pat.name}) detected in agent instruction file.`,
                evidence: truncate(line.trim(), 140),
                metadata: { pattern: pat.name },
              }),
            );
            break;
          }
        }
      }
    }
  }

  // AGT-005: Unsafe shell / exfil commands inside agent rules, MCP configs, or shell/CI files
  if (file.isAgentRule || file.isMcpConfig || file.isShellScript || file.isWorkflowFile) {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const pat of UNSAFE_EXEC_PATTERNS) {
        if (pat.re.test(line)) {
          findings.push(
            createFinding(RULE_MAP['AGT-005'], {
              file: file.path,
              line: i + 1,
              message: `Unsafe shell or exfiltration command detected: ${pat.label}.`,
              evidence: truncate(line.trim(), 140),
              metadata: { pattern: pat.label },
            }),
          );
          break;
        }
      }
    }
  }

  // AGT-006: Dangerous permission / sandbox bypass flags
  if (file.isAgentRule || file.isMcpConfig || file.isShellScript || file.isWorkflowFile) {
    const reportedBypassLines = new Set();
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const pat of PERMISSION_BYPASS_PATTERNS) {
        if (pat.re.test(line)) {
          reportedBypassLines.add(i + 1);
          findings.push(
            createFinding(RULE_MAP['AGT-006'], {
              file: file.path,
              line: i + 1,
              message: `Dangerous AI agent permission/sandbox bypass flag detected: ${pat.label}.`,
              evidence: truncate(line.trim(), 140),
              metadata: { flag: pat.label },
            }),
          );
          break;
        }
      }
    }

    // Also catch multiline JSON wildcard autoApprove: [\n  "*"\n]
    const multiAutoApproveRe = /["']?autoApprove["']?\s*:\s*\[\s*["']\*["']\s*\]/g;
    let m;
    while ((m = multiAutoApproveRe.exec(content)) !== null) {
      const lineNum = offsetToLine(content, m.index);
      if (!reportedBypassLines.has(lineNum)) {
        reportedBypassLines.add(lineNum);
        findings.push(
          createFinding(RULE_MAP['AGT-006'], {
            file: file.path,
            line: lineNum,
            message: 'Dangerous AI agent permission/sandbox bypass flag detected: wildcard autoApprove.',
            evidence: truncate(m[0].replace(/\s+/g, ' '), 140),
            metadata: { flag: 'wildcard autoApprove' },
          }),
        );
      }
    }
  }

  // AGT-015: Hook bypass or remote mutable prompt fetch in agent rule files
  if (file.isAgentRule) {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const pat of RULE_GUARDRAIL_BYPASS_PATTERNS) {
        if (pat.re.test(line)) {
          findings.push(
            createFinding(RULE_MAP['AGT-015'], {
              file: file.path,
              line: i + 1,
              message: `Agent guardrail weakening detected: ${pat.label}.`,
              evidence: truncate(line.trim(), 140),
              metadata: { pattern: pat.label },
            }),
          );
          break;
        }
      }
    }
  }

  return findings;
}
