export type LiteralUse = "read" | "named";

interface CodeLiteral {
  readonly text: string;
  readonly start: number;
  readonly end: number;
}

const TRIPLE_LITERAL = /("""|''')([\s\S]*?)\1/uy;
const QUOTED_LITERAL = /(["'])((?:\\.|(?!\1)[^\\\n])*)\1/uy;
const BACKTICK_LITERAL = /(`)((?:\\.|[^\\`])*)`/uy;
const MAX_LOOK_BACK = 4_000;
const CALLEE = /(?<![\w$.?:])[\w$.?:]+$/u;
const CONTROL_WORD = /^(?:in|of|if|while|for|and|or|not|return)$/u;

// Callee names come from CALLEE, which captures only ASCII identifiers and member-access punctuation.
const FILE_READERS: ReadonlySet<string> = new Set([
  "readfile", "readfilesync", "createreadstream", "open", "opensync", "openasblob", "loadenvfile", "copyfile", "copyfilesync",
  "cp", "cpsync", "rename", "renamesync", "link", "linksync", "symlink", "symlinksync", "load_dotenv", "dotenv_values",
  "parse", "config", "file_get_contents", "fopen", "file", "parse_ini_file", "include", "require", "import", "read", "readlines",
  "readlink", "foreach", "copy", "copy2", "copytree", "move", "fileinput", "input", "loadtxt", "text", "slurp",
]);
const PROCESS_STARTERS: ReadonlySet<string> = new Set([
  "exec", "execSync", "execFile", "execFileSync", "execa", "execaSync", "execaCommand", "execaCommandSync", "execl", "execlp", "execv", "execvp", "execvpe",
  "spawn", "spawnSync", "spawnl", "spawnlp", "spawnv", "spawnvp", "fork", "run", "call", "check_call", "check_output",
  "getoutput", "getstatusoutput", "system", "shell_exec", "passthru", "proc_open", "eval", "$", "Command", "sh", "execute",
]);
const NON_READERS: ReadonlySet<string> = new Set([
  "includes", "has", "indexOf", "index", "find", "match", "matches", "search", "test", "fnmatch", "replace", "replaceAll", "sub", "split", "strip",
  "removeprefix", "removesuffix", "discard", "remove", "difference", "intersection", "union", "issubset", "count", "relative_to", "equal", "notEqual",
  "deepEqual", "strictEqual", "ok", "exists", "existsSync", "isfile", "isdir", "is_file", "access", "accessSync", "stat", "statSync", "lstat", "lstatSync",
  "print", "puts", "p", "echo", "log", "error", "warn", "info", "debug", "Error", "join", "write", "add", "append", "push", "filter", "get",
]);

const memberName = (callee: string): string => callee.slice(callee.lastIndexOf(".") + 1);
function readsFile(callee: string): boolean {
  const name = memberName(callee).toLowerCase();
  return FILE_READERS.has(name) || /^read_\w+$/u.test(name);
}

function startsProcess(callee: string): boolean {
  const name = memberName(callee);
  return PROCESS_STARTERS.has(name) || /^(?:(?:Popen|popen|capture)\w*|create_subprocess_\w+)$/u.test(name);
}

function doesNotRead(callee: string): boolean {
  const name = memberName(callee);
  return NON_READERS.has(name) || /^(?:(?:starts|ends)_?with|assert\w*|\w+(?:Error|Exception))$/u.test(name);
}
const COMPARISON_BEFORE = /(?:[=!]==?|\b(?:in|is|not|case|when|eq|ne)|=~)\s*[bfru]{0,2}$/u;
const COMPARISON_AFTER = /^\s*(?:[=!]==?|(?:not\s+)?in\b|:)/u;
const PROCESS_HINTS = [
  /child_process|Bun\.(?:\$|spawn)|Deno\.Command|\bzx\b|\bexeca|pty\.spawn/u,
  /\bsubprocess\b|create_subprocess|\bos\.(?:system|popen|exec|spawn|posix_spawn)/u,
  /\bsystem\b|\bpopen|proc_open|passthru|shell_exec|%x|Open3/u,
  /(?<![.\w])(?:exec|spawn)\w*\s*[("'`]/u,
];
const READ_HINTS = [
  /readFile|createReadStream|loadEnvFile|copyFile|\bcpSync/u,
  /\bopen(?:Sync)?\s*\(|\bopen\s+\w|\.read\w*\s*\(|\.text\s*\(/u,
  /load_dotenv|dotenv|shutil|fileinput/u,
  /file_get_contents|\bfopen|\bfile\s*\(|File\.|IO\./u,
];
const hasProcessHint = (code: string): boolean => PROCESS_HINTS.some((pattern) => pattern.test(code));
const hasReadHint = (code: string): boolean => READ_HINTS.some((pattern) => pattern.test(code));
const MAKES_PATH = /(?:^|\.)(?:Path|PurePath|URL|join|resolve|normalize|expanduser|abspath|str)$/u;
const KEEPS_TEXT = /(?:^|\.)(?:write\w*|append\w*|stringify|dumps?)$/u;
const CHANGES_FILE = String.raw`(?:write\w*|unlink|exists|touch|chmod|is_file|is_dir|mkdir)`;
const BACKTICKS_RUN = /^(?:ruby|perl|php)/u;

function literalsOf(code: string): readonly CodeLiteral[] {
  const literals: CodeLiteral[] = [];
  let end = 0;
  for (const { index, 0: quote } of code.matchAll(/["'`]/gu)) {
    if (index < end) continue;
    const found = quote === "`" ? literalAt(BACKTICK_LITERAL, code, index) : literalAt(TRIPLE_LITERAL, code, index) ?? literalAt(QUOTED_LITERAL, code, index);
    if (!found) continue;
    end = index + found[0].length;
    literals.push({ start: index, end, text: found[2] ?? "" });
  }
  return literals;
}

function literalAt(pattern: RegExp, code: string, index: number): RegExpExecArray | null {
  pattern.lastIndex = index;
  return pattern.exec(code);
}

interface Surroundings {
  readonly calls: readonly string[];
  readonly inList: boolean;
  readonly holder?: string;
}

function* surroundingIndexes(code: string, literals: readonly CodeLiteral[], at: number): Iterable<number> {
  const inside = literals.filter(({ end }) => end <= at);
  let next = inside.length - 1;
  let cursor = at - 1;
  let depth = 0;
  const first = Math.max(0, at - MAX_LOOK_BACK);
  while (cursor >= first) {
    const literal = inside[next];
    if (literal && cursor < literal.end) {
      cursor = literal.start - 1;
      next -= 1;
      continue;
    }
    const index = cursor--;
    const character = code[index] ?? "";
    if (")]}".includes(character)) {
      depth += 1;
      continue;
    }
    if (depth > 0) {
      if ("([{".includes(character)) depth -= 1;
      continue;
    }
    yield index;
  }
}

function isListOpening(code: string, index: number, character: string | undefined): boolean {
  return character === "[" || (character === "{" && !/[)>]$/u.test(code.slice(Math.max(0, index - 40), index).trimEnd()));
}

function listHolder(code: string, listStart: number | undefined): string | undefined {
  if (listStart === undefined) return undefined;
  const before = code.slice(Math.max(0, listStart - 200), listStart);
  const equals = before.lastIndexOf("=");
  if (equals >= 0 && leadsIntoList(before.slice(equals + 1))) {
    const name = bindingNameBeforeEquals(before.slice(0, equals));
    if (name !== undefined) return name;
  }
  return /\b(?:in|of)$/u.test(before.trimEnd()) ? "" : undefined;
}

function leadsIntoList(afterEquals: string): boolean {
  const start = afterEquals.trimStart();
  const tail = start.trimEnd();
  return tail === "" || (tail === "new" && tail !== start) || /^(?:new\s+)?\w+\($/u.test(tail);
}

function surroundingsOf(code: string, literals: readonly CodeLiteral[], at: number): Surroundings {
  const calls: string[] = [];
  let inList = false;
  let listStart: number | undefined;
  for (const index of surroundingIndexes(code, literals, at)) {
    const character = code[index];
    if (character === "(") {
      const callee = CALLEE.exec(code.slice(Math.max(0, index - 200), index).trimEnd())?.[0];
      if (callee !== undefined && !CONTROL_WORD.test(callee)) calls.push(callee);
    } else if (isListOpening(code, index, character)) {
      if (calls.every((name) => MAKES_PATH.test(name))) inList = true;
      listStart ??= index;
    } else if (character === ";" || (character === "\n" && listStart === undefined && calls.length === 0)) break;
  }
  const holder = listHolder(code, listStart);
  return { calls, inList, ...(holder === undefined ? {} : { holder }) };
}

function isLoopedOver(code: string, holder: string | undefined, end: number): boolean {
  if (holder === "") return true;
  if (/^[^;\n]{0,400}?[\]})]\s*\.(?:map|forEach|flatMap|each)\b/u.test(code.slice(end))) return true;
  if (holder === undefined) return false;
  const escaped = escapedBindingName(holder);
  return new RegExp(String.raw`\b(?:in|of)\s+${escaped}\b|\b${escaped}\s*\.\s*(?:map|forEach|flatMap|each)\b|\*${holder}\b`, "u").test(code);
}

function useOfPath(code: string, literals: readonly CodeLiteral[], { start, end }: CodeLiteral, unknownUse: LiteralUse | undefined = undefined): LiteralUse | undefined {
  const before = code.slice(Math.max(0, start - 60), start);
  const after = code.slice(end, end + 120);
  const { calls, inList, holder } = surroundingsOf(code, literals, start);
  if (calls.some((name) => readsFile(name) || startsProcess(name)) || /\b(?:system|exec|open)\s*[bfru]{0,2}$/u.test(before)) return "read";
  const afterCall = after.trimStart().replace(/^\)+/u, "").trimStart();
  if (/^\.\s*(?:read|open|text|bytes|slurp|each_line|foreach)/u.test(afterCall)) return "read";
  if (COMPARISON_BEFORE.test(before) || (!inList && COMPARISON_AFTER.test(after))) return undefined;
  const readsAny = hasReadHint(code) || hasProcessHint(code);
  if (inList) return readsAny && isLoopedOver(code, holder, end) && !/\.(?:exists|is_file|is_dir|existsSync)\s*\(|existsSync\s*\(/u.test(after) ? "read" : "named";
  const nearest = calls.find((name) => !MAKES_PATH.test(name));
  if (nearest !== undefined && doesNotRead(nearest)) return undefined;
  const name = assignedName(code, start);
  if (name !== undefined && isOnlyChanged(code, name)) return "named";
  if (calls.some(isNonReadingPathCall)) return "named";
  return unknownUse ?? (readsAny ? "read" : "named");
}

function isNonReadingPathCall(callee: string): boolean {
  const name = memberName(callee);
  return /^(?:write\w*|append\w*|rm(?:Sync)?|unlink\w*|mkdir\w*|touch)$/u.test(name) || /^(?:exists\w*|access\w*|l?stat\w*)$/u.test(name);
}

export function secretUseAt(code: string, start: number, end: number): LiteralUse | undefined {
  const literal = { text: code.slice(start + 1, end - 1), start, end };
  const literals = literalsOf(code);
  const name = assignedName(code, start);
  return name !== undefined && isReadLater(code, name) ? "read" : useOfPath(code, literals, literal, "named");
}

function assignedName(code: string, at: number): string | undefined {
  const before = code.slice(code.lastIndexOf("\n", at) + 1, at);
  const equals = before.lastIndexOf("=");
  if (equals < 0 || before.includes(";", equals)) return undefined;
  return bindingNameBeforeEquals(before.slice(0, equals));
}

function bindingNameBeforeEquals(before: string): string | undefined {
  // Start at the identifier run's boundary rather than retrying each suffix.
  const binding = before.slice(before.lastIndexOf("=") + 1);
  return /(?<![\w$])\d*([A-Za-z_$][\w$]*)\s*(?::[^=\n]*)?$/u.exec(binding)?.[1];
}

function escapedBindingName(name: string): string {
  return name.replaceAll("$", String.raw`\$`);
}

function nameIn(name: string): string {
  return String.raw`(?<![\w$.])${escapedBindingName(name)}(?![\w$])`;
}

function isReadLater(code: string, name: string): boolean {
  const used = new RegExp(nameIn(name), "u");
  return code.split("\n").some((line) => used.test(line) && (hasReadHint(line) || hasProcessHint(line)));
}

function isOnlyChanged(code: string, name: string): boolean {
  const uses = [...code.matchAll(new RegExp(nameIn(name), "gu"))].length;
  const changes = [...code.matchAll(new RegExp(String.raw`${nameIn(name)}\s*(?:=(?!=)|\.${CHANGES_FILE}\s*\()`, "gu"))].length;
  return uses > 1 && uses === changes;
}

function isHandedToProcess(code: string, literals: readonly CodeLiteral[], { text, start }: CodeLiteral): boolean {
  const nearest = surroundingsOf(code, literals, start).calls.find((name) => !MAKES_PATH.test(name));
  if (nearest !== undefined) return !doesNotRead(nearest) && !KEEPS_TEXT.test(nearest);
  const name = text.includes("\n") ? assignedName(code, start) : undefined;
  return name === undefined || code.split("\n").some((line) => new RegExp(nameIn(name), "u").test(line) && hasProcessHint(line));
}

const KNOWN_FOLDER = /\bcwd\b|getcwd|dirname|__file__|__DIR__|import\.meta|homedir|expanduser|Path\.home|\bHOME\b|\bargv\b/u;
const MADE_FOLDER = /mkdtemp|tmpdir|tempfile|TemporaryDirectory|tmp_path|mktmpdir/u;
function joinedFolder(before: string): string | undefined {
  const argumentsStart = /\b(?:join|resolve|joinpath)\(/gu;
  const firstArgument = /[^"'`,]+/uy;
  const remaining = /,\s*(?:["'][^"']*["']\s*,\s*)*$/uy;
  let checkedThrough = 0;
  for (const match of before.matchAll(argumentsStart)) {
    if (match.index < checkedThrough) continue;
    firstArgument.lastIndex = match.index + match[0].length;
    const argument = firstArgument.exec(before);
    if (!argument) continue;
    checkedThrough = firstArgument.lastIndex;
    remaining.lastIndex = checkedThrough;
    if (remaining.test(before)) return argument[0].trim() || argument[0][0];
  }
  return undefined;
}

const PATH_CHAIN = /(?<![\w$.])([\w$.]+(?:\([^()]*\))?)\s*(?:\/\s*["'][^"']*["']\s*)*[/+]$/u;

export function isBelowUnknownFolder(code: string, before: string, literal: string): boolean {
  const folder = joinedFolder(before) ?? PATH_CHAIN.exec(before.trimEnd())?.[1] ?? /^\$?\{([^}]*)\}/u.exec(literal)?.[1];
  return folder !== undefined && !isKnownFolder(code, folder, 3);
}

function isKnownFolder(code: string, expression: string, depth: number): boolean {
  if (MADE_FOLDER.test(expression)) return false;
  if (KNOWN_FOLDER.test(expression) || /^\s*[bfru]{0,2}["'`]/u.test(expression)) return true;
  const name = /(?:^|[(\s,])([A-Za-z_$][\w$]*)(?!\s*\()/u.exec(expression.trim())?.[1];
  if (name === undefined || depth === 0) return false;
  const assigned = new RegExp(String.raw`(?<![\w$.])${escapedBindingName(name)}\s*(?::[^=\n]*)?=(?!=|>)\s*([^\n]{1,300})`, "u").exec(code)?.[1];
  return assigned !== undefined && isKnownFolder(code, assigned, depth - 1);
}

export function secretUse(code: string, isSecret: (text: string) => boolean, readsSecret: (command: string) => boolean): LiteralUse | undefined {
  if (!isSecret(code)) return undefined;
  const literals = literalsOf(code);
  const hasProcess = hasProcessHint(code);
  let found: LiteralUse | undefined;
  let rest = code;
  for (const literal of [...literals].reverse()) {
    if (!isSecret(literal.text)) continue;
    rest = rest.slice(0, literal.start) + rest.slice(literal.end);
    const isText = /\s|\\[nrt]/u.test(literal.text.trim()) || literal.text !== literal.text.trim();
    let textUse: LiteralUse | undefined;
    if (hasProcess) textUse = readsSecret(literal.text) && isHandedToProcess(code, literals, literal) ? "read" : "named";
    const use = isText ? textUse : useOfPath(code, literals, literal);
    if (use === "read") return "read";
    found ??= use;
  }
  return found ?? (isSecret(rest) ? "named" : undefined);
}

const CLOUD_COMMAND = String.raw`(?:/[\w./-]*/)?(?:aws|az|gcloud)`;
const CLOUD_CALL = new RegExp(String.raw`(?:^|[;|&(\n]|\\n|\$\()\s*(?:\w+=\S*\s+|(?:env|command|exec|sudo|time|nohup)\s+)*${CLOUD_COMMAND}\s+[a-z-]`, "u");
const CLOUD_WORD = new RegExp(`^${CLOUD_COMMAND}$`, "u");

export function runsCloudCli(code: string, interpreter = ""): boolean {
  const backticksRun = BACKTICKS_RUN.test(interpreter);
  if (!hasProcessHint(code) && !(backticksRun && /`|\bopen\b/u.test(code))) return false;
  const literals = literalsOf(code);
  return literals.some((literal) => {
    const { text, start } = literal;
    if (CLOUD_CALL.test(text)) return true;
    if (!CLOUD_WORD.test(text)) return false;
    return !COMPARISON_BEFORE.test(code.slice(Math.max(0, start - 60), start).replace(/\[\s*$/u, "")) && usesAsCommand(code, literals, literal);
  }) || /(?:%x|\bqx)\s*[({[|!/]\s*(?:\S*\/)?(?:aws|az|gcloud)\s/u.test(code);
}

function usesAsCommand(code: string, literals: readonly CodeLiteral[], { start, end }: CodeLiteral): boolean {
  const { calls, inList } = surroundingsOf(code, literals, start);
  if (calls.some(startsProcess) || /\b(?:system|exec|spawn)\s*$/u.test(code.slice(Math.max(0, start - 60), start))) return true;
  if (/^\s*[:\]]/u.test(code.slice(end))) return false;
  const isFirstOfList = /\[\s*$/u.test(code.slice(Math.max(0, start - 60), start));
  if (inList) return isFirstOfList;
  return calls.length === 0 && /[^=!<>]=\s*$/u.test(code.slice(Math.max(0, start - 60), start));
}
