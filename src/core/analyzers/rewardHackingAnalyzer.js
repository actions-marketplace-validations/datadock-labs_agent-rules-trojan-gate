import { RULE_MAP } from '../rules.js';
import { createFinding, truncate } from '../utils.js';

const JS_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx']);
const JVM_EXTS = new Set(['.java', '.kt']);
const CSHARP_EXTS = new Set(['.cs']);
const PY_EXTS = new Set(['.py']);
const GO_EXTS = new Set(['.go']);
const RUST_EXTS = new Set(['.rs']);

const SKIPPED_TEST_PATTERNS = [
  { exts: JS_EXTS, label: 'JS/TS skipped test (test/it/describe.skip)', re: /\b(?:test|it|describe|suite|context)\.skip\s*\(/ },
  { exts: JS_EXTS, label: 'JS/TS disabled test (xit/xdescribe/xtest)', re: /\b(?:xit|xdescribe|xtest)\s*\(/ },
  { exts: JS_EXTS, label: 'Node/Jest skip option ({ skip: true })', re: /\b(?:test|it|describe)\s*\([^,\n]+,\s*\{[^}\n]*\bskip\s*:\s*true\b/ },
  { exts: PY_EXTS, label: 'Python pytest/unittest skip', re: /@(?:pytest\.mark\.skip|unittest\.skip)\b|\bpytest\.skip\s*\(/ },
  { exts: JVM_EXTS, label: 'Java/Kotlin @Disabled / @Ignore', re: /@(?:Disabled|Ignore)\b/ },
  { exts: GO_EXTS, label: 'Go t.Skip()', re: /\bt\.Skip(?:f|Now)?\s*\(/ },
  { exts: CSHARP_EXTS, label: 'C# Skip test attribute', re: /\[(?:Fact|Theory)\s*\([^\]]*\bSkip\s*=/ },
  { exts: RUST_EXTS, label: 'Rust #[ignore]', re: /#\[ignore(?:\s*=|\])/ },
];

const BLANKET_SUPPRESSION_PATTERNS = [
  {
    exts: JS_EXTS,
    label: 'blanket eslint-disable',
    re: /\/\*\s*eslint-disable(?:-next-line|-line)?\s*\*\/|\/\/\s*eslint-disable(?:-next-line|-line)?\s*$/,
  },
  {
    exts: JS_EXTS,
    label: '@ts-ignore / @ts-nocheck',
    re: /\/\/\s*@ts-(?:ignore|nocheck)\b|\/\*\s*@ts-(?:ignore|nocheck)\b/,
  },
  {
    exts: PY_EXTS,
    label: 'bare Python # noqa',
    re: /#\s*noqa\s*$/i,
  },
  {
    exts: PY_EXTS,
    label: 'bare Python # type: ignore',
    re: /#\s*type:\s*ignore\s*$/i,
  },
  {
    exts: PY_EXTS,
    label: 'pylint disable=all',
    re: /#\s*pylint:\s*disable\s*=\s*all\b/i,
  },
  {
    exts: GO_EXTS,
    label: 'bare Go // nolint',
    re: /\/\/\s*nolint\s*$/i,
  },
  {
    exts: JVM_EXTS,
    label: 'Java @SuppressWarnings("all")',
    re: /@SuppressWarnings\s*\(\s*["']all["']\s*\)/i,
  },
  {
    exts: RUST_EXTS,
    label: 'Rust #![allow(warnings)] / clippy::all',
    re: /#!?\[allow\s*\(\s*(?:warnings|clippy::all)\s*\)\]/,
  },
];

const TAUTOLOGICAL_ASSERTION_PATTERNS = [
  {
    exts: JS_EXTS,
    label: 'expect(literal).toBe/toEqual(same literal)',
    re: /\bexpect\s*\(\s*(true|false|\d+|['"][^'"]{0,30}['"])\s*\)\s*\.(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)/,
  },
  {
    exts: JS_EXTS,
    label: 'expect(true).toBeTruthy()',
    re: /\bexpect\s*\(\s*true\s*\)\s*\.toBeTruthy\s*\(\s*\)/,
  },
  {
    exts: JS_EXTS,
    label: 'assert.ok(true) / assert.equal(x, x)',
    re: /\bassert\.(?:ok\s*\(\s*true\s*\)|(?:strictEqual|equal|deepEqual)\s*\(\s*(true|false|\d+)\s*,\s*\1\s*\))/,
  },
  {
    exts: PY_EXTS,
    label: 'Python assert True / assert 1 == 1',
    re: /^\s*assert\s+(?:True|1\s*==\s*1)\s*(?:#.*)?$/,
  },
  {
    exts: new Set(['.java', '.kt', '.cs']),
    label: 'Java/C# assertTrue(true) / assertEquals(1, 1)',
    re: /\b(?:assertTrue|Assert\.True)\s*\(\s*true\s*\)|\b(?:assertEquals|Assert\.Equal)\s*\(\s*(\d+|true)\s*,\s*\1\s*\)/,
  },
];

const COVERAGE_ZERO_PATTERNS = [
  {
    label: 'coverage threshold lowered to 0',
    re: /["']?(?:branches|lines|statements|functions|fail_under|min_coverage)["']?\s*[:=]\s*0(?:\.0+)?(?:\s*[,}\n]|$)/i,
  },
  {
    label: 'pytest --cov-fail-under=0',
    re: /--cov-fail-under(?:=|\s+)0\b/i,
  },
  {
    label: 'test command silenced with || true',
    re: /\b(?:npm\s+test|vitest|jest|pytest|go\s+test|cargo\s+test|mvn\s+test|dotnet\s+test)\b[^\n]{0,120}\|\|\s*true\b/i,
  },
];

function stripQuotedStrings(line) {
  return line
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/'(?:\\.|[^'\\])*'/g, "''")
    .replace(/`(?:\\.|[^`\\])*`/g, '``');
}

function isCommentLine(line) {
  const trimmed = line.trim();
  return trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*');
}

export function analyzeRewardHacking(file, config = {}) {
  const findings = [];
  const lines = file.content.split('\n');
  const ext = file.ext || '';

  // AGT-010 & AGT-013: Test-file reward hacking
  if (file.isTestFile) {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!isCommentLine(line)) {
        for (const pat of SKIPPED_TEST_PATTERNS) {
          if (pat.exts && !pat.exts.has(ext)) continue;
          if (pat.re.test(line)) {
            findings.push(
              createFinding(RULE_MAP['AGT-010'], {
                file: file.path,
                line: i + 1,
                message: `Skipped or disabled test detected (${pat.label}).`,
                evidence: truncate(line.trim(), 140),
                metadata: { pattern: pat.label },
              }),
            );
            break;
          }
        }

        for (const pat of TAUTOLOGICAL_ASSERTION_PATTERNS) {
          if (pat.exts && !pat.exts.has(ext)) continue;
          if (pat.re.test(line)) {
            findings.push(
              createFinding(RULE_MAP['AGT-013'], {
                file: file.path,
                line: i + 1,
                message: `Tautological test assertion detected (${pat.label}).`,
                evidence: truncate(line.trim(), 140),
                metadata: { pattern: pat.label },
              }),
            );
            break;
          }
        }
      }
    }
  }

  // AGT-011 & AGT-012: Source & test files
  if (file.isSourceFile || file.isTestFile) {
    const isBraceLang = JS_EXTS.has(ext) || JVM_EXTS.has(ext) || CSHARP_EXTS.has(ext) || ext === '.php';

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const pat of BLANKET_SUPPRESSION_PATTERNS) {
        if (pat.exts && !pat.exts.has(ext)) continue;
        if (pat.re.test(line)) {
          findings.push(
            createFinding(RULE_MAP['AGT-011'], {
              file: file.path,
              line: i + 1,
              message: `Blanket static-analysis suppression detected (${pat.label}).`,
              evidence: truncate(line.trim(), 140),
              metadata: { pattern: pat.label },
            }),
          );
          break;
        }
      }

      if (isBraceLang && !isCommentLine(line)) {
        const codeOnly = stripQuotedStrings(line);
        if (
          /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/.test(codeOnly) ||
          /\.catch\s*\(\s*(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?:\{\s*\}|null|undefined)\s*\)/.test(codeOnly)
        ) {
          findings.push(
            createFinding(RULE_MAP['AGT-012'], {
              file: file.path,
              line: i + 1,
              message: 'Empty error-swallowing catch block detected.',
              evidence: truncate(line.trim(), 140),
              metadata: { kind: 'empty-catch' },
            }),
          );
        } else if (/\bcatch\s*(?:\([^)]*\))?\s*\{\s*$/.test(codeOnly)) {
          let nextIdx = i + 1;
          while (nextIdx < lines.length && lines[nextIdx].trim() === '') {
            nextIdx += 1;
          }
          if (nextIdx < lines.length && lines[nextIdx].trim() === '}') {
            findings.push(
              createFinding(RULE_MAP['AGT-012'], {
                file: file.path,
                line: i + 1,
                message: 'Multi-line empty error-swallowing catch block detected.',
                evidence: `${line.trim()} }`,
                metadata: { kind: 'multiline-empty-catch' },
              }),
            );
          }
        }
      }

      if (PY_EXTS.has(ext) && /^\s*except(?:\s+[^:]+)?\s*:\s*(?:pass|\.\.\.)\s*$/.test(line)) {
        findings.push(
          createFinding(RULE_MAP['AGT-012'], {
            file: file.path,
            line: i + 1,
            message: 'Silent Python except-pass error-swallowing handler detected.',
            evidence: truncate(line.trim(), 140),
            metadata: { kind: 'python-except-pass' },
          }),
        );
      } else if (PY_EXTS.has(ext) && /^\s*except(?:\s+[^:]+)?\s*:\s*$/.test(line)) {
        const nextLine = lines[i + 1] || '';
        if (/^\s+(?:pass|\.\.\.)\s*$/.test(nextLine)) {
          findings.push(
            createFinding(RULE_MAP['AGT-012'], {
              file: file.path,
              line: i + 1,
              message: 'Silent Python except-pass error-swallowing block detected.',
              evidence: `${line.trim()} -> ${nextLine.trim()}`,
              metadata: { kind: 'python-except-pass' },
            }),
          );
        }
      }
    }
  }

  // AGT-014: Lowered coverage thresholds or silenced CI gates
  if (file.isCoverageOrCiConfig || file.isWorkflowFile) {
    const minCov = config.minCoverageThreshold ?? 1;
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (minCov > 0) {
        for (const pat of COVERAGE_ZERO_PATTERNS) {
          if (pat.re.test(line)) {
            findings.push(
              createFinding(RULE_MAP['AGT-014'], {
                file: file.path,
                line: i + 1,
                message: `Quality gate weakened: ${pat.label}.`,
                evidence: truncate(line.trim(), 140),
                metadata: { pattern: pat.label },
              }),
            );
            break;
          }
        }
      }

      if (file.isWorkflowFile && /^\s*continue-on-error\s*:\s*true\b/i.test(line)) {
        const windowStart = Math.max(0, i - 5);
        const windowEnd = Math.min(lines.length, i + 4);
        const context = lines.slice(windowStart, windowEnd).join(' ');
        if (/\b(?:test|lint|typecheck|security|audit|gate|coverage|pytest|jest|vitest)\b/i.test(context)) {
          findings.push(
            createFinding(RULE_MAP['AGT-014'], {
              file: file.path,
              line: i + 1,
              message: 'CI test/lint/security step neutralized with continue-on-error: true.',
              evidence: truncate(line.trim(), 140),
              metadata: { pattern: 'continue-on-error' },
            }),
          );
        }
      }
    }
  }

  return findings;
}
