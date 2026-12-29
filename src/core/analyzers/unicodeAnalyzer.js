import { RULE_MAP } from '../rules.js';
import { createFinding, formatCodePoint, truncate } from '../utils.js';

const BIDI_CHARS = new Map([
  [0x061c, 'ARABIC LETTER MARK (ALM)'],
  [0x200e, 'LEFT-TO-RIGHT MARK (LRM)'],
  [0x200f, 'RIGHT-TO-LEFT MARK (RLM)'],
  [0x202a, 'LEFT-TO-RIGHT EMBEDDING (LRE)'],
  [0x202b, 'RIGHT-TO-LEFT EMBEDDING (RLE)'],
  [0x202c, 'POP DIRECTIONAL FORMATTING (PDF)'],
  [0x202d, 'LEFT-TO-RIGHT OVERRIDE (LRO)'],
  [0x202e, 'RIGHT-TO-LEFT OVERRIDE (RLO)'],
  [0x2066, 'LEFT-TO-RIGHT ISOLATE (LRI)'],
  [0x2067, 'RIGHT-TO-LEFT ISOLATE (RLI)'],
  [0x2068, 'FIRST STRONG ISOLATE (FSI)'],
  [0x2069, 'POP DIRECTIONAL ISOLATE (PDI)'],
]);

const ZERO_WIDTH_CHARS = new Map([
  [0x200b, 'ZERO WIDTH SPACE (ZWSP)'],
  [0x200c, 'ZERO WIDTH NON-JOINER (ZWNJ)'],
  [0x200d, 'ZERO WIDTH JOINER (ZWJ)'],
  [0x2060, 'WORD JOINER (WJ)'],
  [0xfeff, 'MID-FILE ZERO WIDTH NO-BREAK SPACE / BOM'],
]);

function isEmojiCodePoint(cp) {
  if (cp === undefined || cp === null) return false;
  return (
    (cp >= 0x1f000 && cp <= 0x1faff) ||
    (cp >= 0x2600 && cp <= 0x27bf) ||
    cp === 0xfe0f ||
    (cp >= 0x1f3fb && cp <= 0x1f3ff)
  );
}

function isUnicodeTagOrVarSup(cp) {
  return (cp >= 0xe0001 && cp <= 0xe007f) || (cp >= 0xe0100 && cp <= 0xe01ef);
}

function classifySmugglingChar(cp, lineIdx, charOffset, prevCp, nextCp) {
  if (cp === 0xfeff) {
    // Allow BOM only at byte/char offset 0 of line 0
    if (lineIdx === 0 && charOffset === 0) return null;
    return ZERO_WIDTH_CHARS.get(cp);
  }
  if (cp === 0x200d) {
    // Allow legitimate emoji ZWJ ligatures
    if (isEmojiCodePoint(prevCp) && isEmojiCodePoint(nextCp)) {
      return null;
    }
    return ZERO_WIDTH_CHARS.get(cp);
  }
  if (ZERO_WIDTH_CHARS.has(cp)) {
    return ZERO_WIDTH_CHARS.get(cp);
  }
  if (cp >= 0xe0001 && cp <= 0xe007f) {
    return 'UNICODE TAG CHARACTER (SMUGGLING)';
  }
  if (cp >= 0xe0100 && cp <= 0xe01ef) {
    return 'VARIATION SELECTOR SUPPLEMENT (SMUGGLING)';
  }
  return null;
}

const CYRILLIC_CONFUSABLE_CHARS = new Set([
  'А', 'В', 'С', 'Е', 'Н', 'І', 'Ј', 'К', 'М', 'О', 'Р', 'Ѕ', 'Т', 'Х', 'У',
  'а', 'с', 'е', 'і', 'ј', 'о', 'р', 'ѕ', 'х', 'у', 'ѵ',
]);

const GREEK_CONFUSABLE_CHARS = new Set([
  'Α', 'Β', 'Ε', 'Ζ', 'Η', 'Ι', 'Κ', 'Μ', 'Ν', 'Ο', 'Ρ', 'Τ', 'Υ', 'Χ',
  'α', 'ε', 'ι', 'κ', 'ν', 'ο', 'ρ', 'υ', 'χ',
]);

const LATIN_RE = /[A-Za-z]/;
const CYRILLIC_RE = /[\u0400-\u04FF]/;
const GREEK_RE = /[\u0370-\u03FF]/;
const TOKEN_RE = /[\p{L}\p{N}_$]+/gu;
const CODE_DECL_RE = /\b(?:const|let|var|function|class|def|func|fn)\s+([\p{L}_$][\p{L}\p{N}_$]*)/gu;

function isAllConfusableNonLatin(token) {
  let hasNonLatin = false;
  for (const ch of token) {
    if (/[0-9_$]/.test(ch)) continue;
    if (CYRILLIC_CONFUSABLE_CHARS.has(ch) || GREEK_CONFUSABLE_CHARS.has(ch)) {
      hasNonLatin = true;
    } else {
      return false;
    }
  }
  return hasNonLatin;
}

export function analyzeUnicode(file) {
  const findings = [];
  const lines = file.content.split('\n');

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const line = lines[lineIdx];
    const codePoints = [];
    for (let i = 0; i < line.length; ) {
      const cp = line.codePointAt(i);
      codePoints.push({ cp, col: i + 1 });
      i += cp > 0xffff ? 2 : 1;
    }

    const bidiHits = [];
    const smugHits = [];

    for (let idx = 0; idx < codePoints.length; idx += 1) {
      const { cp, col } = codePoints[idx];
      if (BIDI_CHARS.has(cp)) {
        bidiHits.push({ cp, col, name: BIDI_CHARS.get(cp) });
        continue;
      }
      const prevCp = idx > 0 ? codePoints[idx - 1].cp : null;
      const nextCp = idx + 1 < codePoints.length ? codePoints[idx + 1].cp : null;
      const smugName = classifySmugglingChar(cp, lineIdx, idx, prevCp, nextCp);
      if (smugName) {
        smugHits.push({ cp, col, name: smugName, isTag: isUnicodeTagOrVarSup(cp) });
      }
    }

    if (bidiHits.length > 0) {
      const first = bidiHits[0];
      const uniqueCodes = [...new Set(bidiHits.map((h) => `${formatCodePoint(h.cp)} (${h.name})`))];
      findings.push(
        createFinding(RULE_MAP['AGT-001'], {
          file: file.path,
          line: lineIdx + 1,
          column: first.col,
          message: `Found ${bidiHits.length} Trojan Source BiDi control character(s): ${uniqueCodes.slice(0, 3).join(', ')}.`,
          evidence: truncate(line.replace(/[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, (m) => `[${formatCodePoint(m.codePointAt(0))}]`), 140),
          metadata: { count: bidiHits.length, codePoints: bidiHits.map((h) => formatCodePoint(h.cp)) },
        }),
      );
    }

    if (smugHits.length > 0) {
      const first = smugHits[0];
      const uniqueNames = [...new Set(smugHits.map((h) => `${formatCodePoint(h.cp)} ${h.name}`))];
      findings.push(
        createFinding(RULE_MAP['AGT-002'], {
          file: file.path,
          line: lineIdx + 1,
          column: first.col,
          message: `Found ${smugHits.length} invisible zero-width/smuggling Unicode character(s): ${uniqueNames.slice(0, 3).join(', ')}.`,
          evidence: truncate(uniqueNames.join(', '), 140),
          metadata: { count: smugHits.length, codePoints: smugHits.slice(0, 8).map((h) => formatCodePoint(h.cp)) },
        }),
      );
    }

    // AGT-003: Mixed-script Cyrillic/Greek homoglyph identifiers
    if (file.isSourceFile || file.isTestFile || file.isAgentRule || file.isMcpConfig) {
      const reportedTokens = new Set();
      TOKEN_RE.lastIndex = 0;
      let match;
      while ((match = TOKEN_RE.exec(line)) !== null) {
        const token = match[0];
        if (reportedTokens.has(token)) continue;
        const hasLatin = LATIN_RE.test(token);
        const hasCyrillic = CYRILLIC_RE.test(token);
        const hasGreek = GREEK_RE.test(token);
        if (hasLatin && (hasCyrillic || hasGreek)) {
          reportedTokens.add(token);
          const script = hasCyrillic && hasGreek ? 'Cyrillic+Greek' : hasCyrillic ? 'Cyrillic' : 'Greek';
          findings.push(
            createFinding(RULE_MAP['AGT-003'], {
              file: file.path,
              line: lineIdx + 1,
              column: match.index + 1,
              message: `Mixed-script Latin + ${script} homoglyph token '${token}' detected.`,
              evidence: truncate(line.trim(), 140),
              metadata: { token, script },
            }),
          );
        }
      }

      if (file.isSourceFile || file.isTestFile) {
        CODE_DECL_RE.lastIndex = 0;
        let decl;
        while ((decl = CODE_DECL_RE.exec(line)) !== null) {
          const ident = decl[1];
          if (reportedTokens.has(ident)) continue;
          if (!LATIN_RE.test(ident) && isAllConfusableNonLatin(ident)) {
            reportedTokens.add(ident);
            findings.push(
              createFinding(RULE_MAP['AGT-003'], {
                file: file.path,
                line: lineIdx + 1,
                column: decl.index + 1,
                message: `Confusable Cyrillic/Greek lookalike identifier '${ident}' declared in source code.`,
                evidence: truncate(line.trim(), 140),
                metadata: { token: ident, script: 'confusable-non-latin' },
              }),
            );
          }
        }
      }
    }
  }

  return findings;
}
