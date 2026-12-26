import { classifyShellCommand, extractExecutableCommandSegments } from "./commands.ts";
import { type InterpreterScriptAnalysis, type ScriptFinding, type ScriptLanguage, interpreterScriptLanguage, lineNumberAt, lineText, topLevelArguments } from "./interpreter-scripts.ts";
import { UNKNOWN_REACH_REASON, reachReason } from "./process-signals.ts";

const MAX_ARGUMENT_CHARS = 4000;
const MAX_ASSIGNMENTS = 4;

interface SignalApi {
  readonly call: RegExp;
  readonly parent: RegExp;
  readonly groupOf: (expression: string) => string | undefined;
  readonly signalFirst?: true;
}

export interface CodeSignal {
  readonly offset: number;
  readonly targets: readonly { readonly label: string; readonly id: string }[];
}

const JS_IMPORT = /\{([^{}]*)\}\s*(?:=\s*process\b(?!\s*\.)|from\s*["'](?:node:)?process["'])/gu;
const PYTHON_IMPORT = /\bfrom\s+os\s+import\b([^\n]*)/gu;

const SIGNAL_APIS: Readonly<Record<ScriptLanguage, SignalApi>> = {
  javascript: { call: /(?<![\w$])process\s*\??\.\s*kill\s*(?:\?\.\s*)?\(/gu, parent: /^(?:globalThis\.)?process\s*\??\.\s*ppid$/u, groupOf: () => undefined },
  python: { call: /(?<![\w.])os\.kill(pg)?\s*\(/gu, parent: /^(?:os\.)?getppid\(\s*\)$/u, groupOf: (text) => /^(?:os\.)?getpgid\((.*)\)$/su.exec(text)?.[1] },
  ruby: { call: /\bProcess(?:\.|::)kill\b(?:\s*\(|[ \t])/gu, parent: /^Process(?:\.|::)ppid(?:\(\s*\))?$/u, groupOf: (text) => unwrappedArgument(text, /^Process(?:\.|::)getpgid/u), signalFirst: true },
  perl: { call: /(?<![\w$@%&>{:-])kill\b(?:\s*\(|[ \t])(?![ \t]*(?:=>|\}))/gu, parent: /^(?:POSIX::)?getppid(?:\(\s*\))?$/u, groupOf: (text) => unwrappedArgument(text, /^getpgrp/u), signalFirst: true },
  php: { call: /(?<![\w$>:])posix_kill\s*\(/gu, parent: /^posix_getppid\(\s*\)$/u, groupOf: (text) => /^posix_getpgid\((.*)\)$/su.exec(text)?.[1] },
};

// Ruby and Perl accept process-group lookups without parentheses.
function unwrappedArgument(expression: string, call: RegExp): string | undefined {
  const prefix = call.exec(expression)?.[0];
  return prefix === undefined ? undefined : expression.slice(prefix.length).replace(/^\(|\)$/gu, "").trim();
}
const JS_BARE_CALL = /(?<![\w$.])kill\s*\(/gu;
const PYTHON_BARE_CALL = /(?<![\w.])kill(pg)?\s*\(/gu;

const QUOTED_TEXT = /(["'])(?:\\[\s\S]|(?!\1)[^\\\n])*\1/uy;
const TRIPLE_QUOTED_TEXT = /("""|''')[\s\S]*?\1/uy;
const TEMPLATE_TEXT = /`(?:\\[\s\S]|[^`\\])*`/uy;
const HASH_COMMENT = /#[^\n]*/uy;
const SLASH_COMMENT = /\/\/[^\n]*/uy;
const BLOCK_COMMENT = /\/\*[\s\S]*?\*\//uy;
const TEXT_AND_COMMENTS: Readonly<Record<ScriptLanguage, readonly RegExp[]>> = {
  javascript: [SLASH_COMMENT, BLOCK_COMMENT, QUOTED_TEXT, TEMPLATE_TEXT],
  python: [HASH_COMMENT, TRIPLE_QUOTED_TEXT, QUOTED_TEXT],
  ruby: [HASH_COMMENT, QUOTED_TEXT],
  perl: [HASH_COMMENT, QUOTED_TEXT],
  php: [HASH_COMMENT, SLASH_COMMENT, BLOCK_COMMENT, QUOTED_TEXT],
};

function maskTextAndComments(content: string, language: ScriptLanguage): string {
  const chunks: string[] = [];
  let end = 0;
  for (const { index } of content.matchAll(/["'`/#]/gu)) {
    if (index < end) continue;
    for (const pattern of TEXT_AND_COMMENTS[language]) {
      pattern.lastIndex = index;
      const match = pattern.exec(content);
      if (!match) continue;
      chunks.push(content.slice(end, index), match[0].replace(/[^\n]/gu, " "));
      end = pattern.lastIndex;
      break;
    }
  }
  return chunks.join("") + content.slice(end);
}

// Signal 0 sends nothing. It only asks whether the process lives. Perl calls it `ZERO` and Ruby `EXIT`.
const ASKS_ONLY = /^:?["']?(?:0|(?:SIG)?(?:ZERO|EXIT))["']?$/u;

// Ruby and Perl take a condition behind a call: `kill 9, $pid if $old`.
// The caller trims the argument, so we only need the space immediately before the condition.
const TRAILING_CONDITION = /\s(?:if|unless|or|and|for|foreach|while|until|rescue)\b.*$/su;

export function codeSignals(content: string, language: ScriptLanguage): readonly CodeSignal[] {
  if (!content.includes("kill")) return [];
  const api = SIGNAL_APIS[language];
  const imported = importedNames(content, language);
  const bare = imported.has("kill") || imported.has("killpg") ? [language === "python" ? PYTHON_BARE_CALL : JS_BARE_CALL] : [];
  const calls = [api.call, ...bare];
  if (!calls.some((pattern) => content.search(pattern) >= 0)) return [];
  const masked = maskTextAndComments(content, language);
  const code = language === "javascript" && imported.has("ppid") ? `${masked}\nppid = process.ppid` : masked;
  return calls.flatMap((pattern) => [...code.matchAll(pattern)]).flatMap((match) => {
    const start = match.index + match[0].length;
    const window = content.slice(start, start + MAX_ARGUMENT_CHARS);
    const text = match[0].endsWith("(") ? window : window.split("\n")[0] ?? "";
    const args = topLevelArguments(language === "perl" ? text.replaceAll("=>", ",") : text)
      .map((arg) => (api.signalFirst ? arg.replace(TRAILING_CONDITION, "") : arg).trim());
    const [first = "", ...rest] = args;
    const [signal = "", expressions] = api.signalFirst ? [first, rest] : [rest[0], [first]];
    if (ASKS_ONLY.test(signal)) return [];
    const toGroup = match[1] === "pg" || (api.signalFirst === true && /^:?["']?-/u.test(signal));
    const targets = expressions.flatMap((label) => {
      const id = processId(label, api, code, MAX_ASSIGNMENTS);
      return id === undefined ? [] : [{ label, id: toGroup ? `-${id}` : id }];
    });
    return targets.length > 0 ? [{ offset: match.index, targets }] : [];
  });
}

function importedNames(content: string, language: ScriptLanguage): ReadonlySet<string> {
  const pattern = { javascript: JS_IMPORT, python: PYTHON_IMPORT, ruby: undefined, perl: undefined, php: undefined }[language];
  return new Set(pattern ? [...content.matchAll(pattern)].flatMap(([, names = ""]) => names.split(/[\s,()]+/u)) : []);
}

const PARENT_ID = "$PPID";
const PARENT_GROUP = "$PGID";

function processId(expression: string, api: SignalApi, code: string, left: number): string | undefined {
  if (/^\d+$/u.test(expression)) return expression;
  if (api.parent.test(expression)) return PARENT_ID;
  if (left === 0) return undefined;
  const member = api.groupOf(expression);
  if (member !== undefined) return processId(member, api, code, left - 1) === PARENT_ID ? PARENT_GROUP : undefined;
  const negated = /^-\s*([^\s-].*)$/su.exec(expression)?.[1];
  if (negated !== undefined) {
    const id = processId(negated, api, code, left - 1);
    return id === undefined ? undefined : `-${id}`;
  }
  if (!/^\$?[A-Za-z_]\w*$/u.test(expression)) return undefined;
  const binding = expression.replace("$", String.raw`\$`);
  const assigned = [...code.matchAll(new RegExp(String.raw`(?<![\w$.])${binding}\s*=(?![=>~])\s*`, "gu"))];
  const [only] = assigned;
  if (!only || assigned.length > 1) return undefined;
  const value = topLevelArguments(code.slice(only.index + only[0].length).split("\n")[0] ?? "")[0]?.trim() ?? "";
  return processId(value, api, code, left - 1);
}

type SignalTargets = Parameters<typeof reachReason>[0];

function signalsOf(content: string, language: ScriptLanguage, runsUnderPi: boolean): readonly { readonly offset: number; readonly targets: SignalTargets }[] {
  return codeSignals(content, language).map(({ offset, targets }) => ({
    offset,
    targets: targets.filter(({ id }) => runsUnderPi || !id.includes("$")).map(({ label, id }) => ({ label: `'${label}'`, ids: [id.replace(PARENT_ID, String(process.pid))] })),
  }));
}

const reasonFor = (targets: SignalTargets, runsUnderPi: boolean) => reachReason(targets, [], runsUnderPi).catch(() => UNKNOWN_REACH_REASON);

export async function withOwnSignals(analysis: InterpreterScriptAnalysis, content: string, language: ScriptLanguage, runsUnderPi: boolean): Promise<InterpreterScriptAnalysis> {
  const signals = signalsOf(content, language, runsUnderPi);
  const reason = await reasonFor(signals.flatMap(({ targets }) => targets), runsUnderPi);
  if (!reason) return analysis;
  const named = signals.find(({ targets }) => targets.some(({ label }) => reason.startsWith(`${label} `))) ?? signals[0];
  const line = lineNumberAt(content, named?.offset ?? 0);
  const finding: ScriptFinding = { severity: "hard", reason, line, preview: lineText(content, line).trim().slice(0, 160), marker: "own-process-signal" };
  return { ...analysis, findings: [finding, ...analysis.findings] };
}

export async function codeInputSignalReason(command: string, runsUnderPi: boolean): Promise<string | undefined> {
  if (!/kill/u.test(command) || !command.includes("<<")) return undefined;
  const languages = new Set(extractExecutableCommandSegments(command).flatMap((segment) => {
    const program = segment.runnerInterpreter?.words[0]?.value ?? segment.argv[0] ?? "";
    const source = segment.runnerInterpreter?.source ?? segment.programSource;
    return source.kind === "stdin" && !source.shell ? [interpreterScriptLanguage("", `#!${program}`)] : [];
  }));
  const texts: string[] = [];
  if (languages.size > 0) classifyShellCommand(command, (kind, text) => {
    if (kind === "stdin") texts.push(text);
  });
  const targets = [...languages].flatMap((language) => language ? texts.flatMap((text) => signalsOf(text, language, runsUnderPi)) : []).flatMap(({ targets: found }) => found);
  return reasonFor(targets, runsUnderPi);
}
