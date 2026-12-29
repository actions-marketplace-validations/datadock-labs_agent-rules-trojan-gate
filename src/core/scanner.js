import fs from 'node:fs';
import path from 'node:path';
import {
  getBasename,
  getExtension,
  isBinaryBuffer,
  isIgnoredPath,
  normalizeLineEndings,
  toPosixPath,
} from './utils.js';

const MAX_FILE_BYTES = 2 * 1024 * 1024;

const AGENT_RULE_BASENAMES = new Set([
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  'agents.md',
  'claude.md',
  'gemini.md',
  'skill.md',
  'copilot.md',
  'copilot-instructions.md',
]);

const SOURCE_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.py', '.java', '.kt', '.go', '.rs', '.cs', '.rb', '.php',
]);

const SHELL_EXTS = new Set(['.sh', '.bash', '.zsh', '.ps1']);

const COVERAGE_CONFIG_RE = /(?:jest\.config\.|vitest\.config\.|nyc\.config\.|\.nycrc|pytest\.ini|setup\.cfg|\.coveragerc|pyproject\.toml|package\.json$)/i;

export function classifyFile(relPath) {
  const posix = toPosixPath(relPath);
  const lower = posix.toLowerCase();
  const base = getBasename(lower);
  const ext = getExtension(lower);

  const isAgentRule =
    AGENT_RULE_BASENAMES.has(base) ||
    lower.includes('.cursor/rules/') ||
    lower.includes('.github/instructions/') ||
    lower.includes('.roo/') ||
    lower.includes('.codex/') ||
    /\/skills\/[^/]+\/skill\.md$/i.test(lower) ||
    /(?:^|\/)system[-_]prompt.*\.(?:md|txt)$/i.test(lower);

  const isMcpConfig =
    ext === '.json' &&
    (base === 'mcp.json' ||
      base === '.mcp.json' ||
      base === 'claude_desktop_config.json' ||
      lower.endsWith('.cursor/mcp.json') ||
      lower.endsWith('.vscode/mcp.json') ||
      lower.includes('.claude/settings') ||
      /(?:^|\/)mcp[-_.][^/]+\.json$/i.test(lower));

  const isWorkflowFile =
    (ext === '.yml' || ext === '.yaml') &&
    (lower.includes('.github/workflows/') || lower.includes('.gitlab-ci'));

  const isTestFile =
    SOURCE_EXTS.has(ext) &&
    (/(?:^|\/)(?:test|tests|__tests__|spec|specs)\//i.test(lower) ||
      /\.(?:test|spec)\.[a-z]+$/i.test(base) ||
      /_test\.go$/i.test(base) ||
      /^test_.*\.py$/i.test(base) ||
      /tests?\.(?:java|kt|cs)$/i.test(base));

  const isSourceFile = SOURCE_EXTS.has(ext) && !isTestFile;
  const isShellScript = SHELL_EXTS.has(ext);
  const isMarkdownOrHtml = ext === '.md' || ext === '.mdc' || ext === '.html' || ext === '.htm';
  const isCoverageOrCiConfig = COVERAGE_CONFIG_RE.test(base);

  return {
    ext,
    isAgentRule,
    isMcpConfig,
    isWorkflowFile,
    isTestFile,
    isSourceFile,
    isShellScript,
    isMarkdownOrHtml,
    isCoverageOrCiConfig,
  };
}

function readFileEntry(absPath, relPath) {
  let stat;
  try {
    stat = fs.statSync(absPath);
  } catch {
    return null;
  }
  if (!stat.isFile()) return null;

  if (stat.size > MAX_FILE_BYTES) {
    return {
      path: toPosixPath(relPath),
      content: '',
      isBinary: true,
      skippedLarge: true,
      size: stat.size,
      ...classifyFile(relPath),
    };
  }

  const buffer = fs.readFileSync(absPath);
  const isBinary = isBinaryBuffer(buffer);
  const content = isBinary ? '' : normalizeLineEndings(buffer.toString('utf8'));
  return {
    path: toPosixPath(relPath),
    content,
    isBinary,
    skippedLarge: false,
    size: buffer.length,
    ...classifyFile(relPath),
  };
}

function walkDirectory(rootDir, currentDir, ignorePaths, files) {
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const absPath = path.join(currentDir, entry.name);
    const relPath = toPosixPath(path.relative(rootDir, absPath));
    if (!relPath || isIgnoredPath(relPath, ignorePaths)) continue;

    if (entry.isDirectory()) {
      walkDirectory(rootDir, absPath, ignorePaths, files);
    } else if (entry.isFile()) {
      const fileEntry = readFileEntry(absPath, relPath);
      if (fileEntry) files.push(fileEntry);
    }
  }
}

export function scanDirectory(targetPath, config = {}) {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Scan path does not exist: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  const files = [];

  if (stat.isFile()) {
    const entry = readFileEntry(resolved, path.basename(resolved));
    if (entry) files.push(entry);
    return {
      mode: 'scan',
      rootDir: path.dirname(resolved),
      files,
    };
  }

  if (!stat.isDirectory()) {
    throw new Error(`Scan path is neither a file nor a directory: ${resolved}`);
  }

  const ignorePaths = config.ignorePaths || [];
  walkDirectory(resolved, resolved, ignorePaths, files);

  return {
    mode: 'scan',
    rootDir: resolved,
    files,
  };
}
