export interface TextRange {
  readonly start: number;
  readonly end: number;
}

export const PRIVATE_KEY_MARKER = "[hidden by GuardMe: private-key]";

export const PRIVATE_KEY_EDGE = /-----(BEGIN|END) (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/gu;
// base64 of `-----BEGIN `, as `tls.key` of a Kubernetes secret and `client-key-data` of a kubeconfig start.
const ENCODED_START = "LS0tLS1CRUdJTi";
const ENCODED_EDGE_LENGTH = 80;
// PEM writes lines of 64 characters, OpenSSH 70 and PGP 64 or 76. Only the last line is shorter.
const MIN_BODY_LINE = 40;
const MIN_LAST_LINE = 8;
const MIN_CUT_LINE = 16;
const MIN_BODY_SHARE = 0.25;
const MAX_KEY_LENGTH = 64 * 1024;
// Try escaped line breaks only at the start of a backslash run.
const LINE_BREAK = /\r?\n|(?<!\\)\\+(?:r\\+)?n/gu;
const KEY_HEADER = /\b(?:Proc-Type|DEK-Info|Version|Comment): /u;
const LINE_PREFIX = /^[\s\d"'`+|:→-]*$/u;
const BODY_RUN = /[A-Za-z0-9+/]{40,}/gu;

interface Edge extends TextRange {
  readonly begins: boolean;
}

export function hidePrivateKeys(text: string): { readonly text: string; readonly isHidden: boolean } {
  const ranges = privateKeyRanges(text);
  if (ranges.length === 0) return { text, isHidden: false };
  let shown = "";
  let cursor = 0;
  for (const { start, end } of ranges) {
    if (start >= cursor) shown += text.slice(cursor, start) + PRIVATE_KEY_MARKER;
    cursor = Math.max(cursor, end);
  }
  return { text: shown + text.slice(cursor), isHidden: true };
}

export function privateKeyRanges(text: string): readonly TextRange[] {
  return [...pemRanges(text), ...encodedRanges(text)].sort((a, b) => a.start - b.start || b.end - a.end);
}

function pemRanges(text: string): readonly TextRange[] {
  if (!text.includes("PRIVATE KEY")) return [];
  const edges: Edge[] = [...text.matchAll(PRIVATE_KEY_EDGE)].map((edge) => ({ begins: edge[1] === "BEGIN", start: edge.index, end: edge.index + edge[0].length }));
  const ranges: TextRange[] = [];
  for (const [index, edge] of edges.entries()) {
    const next = edges[index + 1];
    if (edge.begins) {
      const isWhole = next !== undefined && !next.begins && next.start - edge.end <= MAX_KEY_LENGTH && isKeyBody(text.slice(edge.end, next.start));
      const end = isWhole ? next.end : bodyEndBelow(text, edge.end, next?.start ?? text.length);
      if (end !== undefined) ranges.push({ start: edge.start, end });
    } else if (!edges[index - 1]?.begins) {
      const start = bodyStartAbove(text, edges[index - 1]?.end ?? 0, edge.start);
      if (start !== undefined) ranges.push({ start, end: edge.end });
    }
  }
  return ranges;
}

function isKeyBody(between: string): boolean {
  // PHP writes `/` as `\/` in JSON.
  const body = [...between.replaceAll(String.raw`\/`, "/").matchAll(BODY_RUN)].reduce((length, [run]) => length + run.length, 0);
  return body > 0 && body >= between.length * MIN_BODY_SHARE;
}

function bodyEndBelow(text: string, from: number, to: number): number | undefined {
  const lines = linesOf(text, from, Math.min(to, from + MAX_KEY_LENGTH));
  let end: number | undefined;
  for (const [index, line] of lines.entries()) {
    const run = lastRun(text, line);
    const length = run.end - run.start;
    if (length >= MIN_BODY_LINE) {
      end = run.end;
      continue;
    }
    if (end !== undefined) return isLastBodyRun(text, line, run) ? run.end : end;
    if (length >= MIN_CUT_LINE && line.end === text.length && looksEncoded(text, run)) return run.end;
    if (index > 0 && !isHeader(text, line)) return undefined;
  }
  return end;
}

function bodyStartAbove(text: string, from: number, to: number): number | undefined {
  const lines = linesOf(text, Math.max(from, to - MAX_KEY_LENGTH), to);
  const own = lines.pop();
  if (!own || !isPrefix(text, own.start, own.end)) return undefined;
  let start: number | undefined;
  for (const line of lines.reverse()) {
    const run = lastRun(text, line);
    const isLast = start === undefined && isLastBodyRun(text, line, run);
    if (run.end - run.start < MIN_BODY_LINE && !isLast) break;
    start = run.start;
  }
  return start;
}

function isLastBodyRun(text: string, line: TextRange, run: TextRange): boolean {
  return run.end - run.start >= MIN_LAST_LINE && looksEncoded(text, run) && isPrefix(text, line.start, run.start);
}

function encodedRanges(text: string): readonly TextRange[] {
  const ranges: TextRange[] = [];
  let next = 0;
  while (next < text.length) {
    const start = text.indexOf(ENCODED_START, next);
    if (start < 0) break;
    next = start + ENCODED_START.length;
    const edge = Buffer.from(text.slice(start, start + ENCODED_EDGE_LENGTH), "base64").toString("latin1");
    if (!/^-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY/u.test(edge)) continue;
    let end = start;
    while (isBodyCharacter(text.codePointAt(end)) || text[end] === "=") end += 1;
    if (isLineEnd(text, end)) end = Math.max(end, bodyEndBelow(text, start, text.length) ?? end);
    ranges.push({ start, end });
    next = end + ENCODED_START.length;
  }
  return ranges;
}

function linesOf(text: string, from: number, to: number): TextRange[] {
  const lines: TextRange[] = [];
  let start = from;
  for (const found of text.slice(from, to).matchAll(LINE_BREAK)) {
    lines.push({ start, end: from + found.index });
    start = from + found.index + found[0].length;
  }
  lines.push({ start, end: to });
  return lines;
}

// `cat -n`, `grep -n`, a diff and a quoted text put characters before and behind the body of a line.
function lastRun(text: string, line: TextRange): TextRange {
  let end = line.end;
  while (end > line.start && /["'`,;)\\\s]/u.test(text[end - 1] ?? "")) end -= 1;
  let start = end;
  while (start > line.start && text[start - 1] === "=") start -= 1;
  while (start > line.start && isBodyCharacter(text.codePointAt(start - 1))) start -= 1;
  return { start, end };
}

function isBodyCharacter(code: number | undefined): boolean {
  if (code === undefined) return false;
  return (code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) || code === 0x2b || code === 0x2f;
}

function isLineEnd(text: string, at: number): boolean {
  return at >= text.length || /^(?:\r?\n|\\+[rn])/u.test(text.slice(at, at + 8));
}

function isPrefix(text: string, start: number, end: number): boolean {
  const before = text.slice(start, end);
  return LINE_PREFIX.test(before) || /[:-]\d+[:-]$|^[\w./~@-]+:$/u.test(before.trimEnd());
}

function isHeader(text: string, { start, end }: TextRange): boolean {
  return isPrefix(text, start, end) || KEY_HEADER.test(text.slice(start, end));
}

function looksEncoded(text: string, { start, end }: TextRange): boolean {
  const run = text.slice(start, end);
  return run.endsWith("=") || (/\d/u.test(run) && /[A-Za-z]/u.test(run)) || (/[a-z]/u.test(run) && /[A-Z]/u.test(run.slice(1)));
}
