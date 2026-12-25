import { readAwkPrograms } from "./awk-program.ts";

const PROGRAM_VARIABLES: ReadonlySet<string> = new Set([
  "EDITOR", "VISUAL", "PAGER", "MANPAGER", "GIT_EDITOR", "GIT_PAGER", "GIT_SEQUENCE_EDITOR", "GIT_EXTERNAL_DIFF", "GIT_SSH_COMMAND", "GIT_SSH", "GIT_ASKPASS", "SSH_ASKPASS",
  "GIT_PROXY_COMMAND", "KUBE_EDITOR", "RSYNC_RSH", "LESSOPEN", "LESSCLOSE", "NPM_CONFIG_SCRIPT_SHELL", "BAT_PAGER",
]);
const GIT_PROGRAM_KEY = new RegExp([
  String.raw`^(?:core\.(?:pager|editor|sshcommand|fsmonitor|askpass|alternaterefscommand|gitproxy)|sequence\.editor|diff\.external|gpg(?:\.\w+)?\.program|pager\.[\w-]+`,
  String.raw`(?:difftool|mergetool|browser|man)\.[\w-]+\.(?:cmd|path)|filter\.[\w-]+\.(?:clean|smudge|process)|uploadpack\.packobjectshook`,
  String.raw`diff\.[\w-]+\.(?:textconv|command)|merge\.[\w-]+\.driver|interactive\.difffilter|trailer\.[\w-]+\.(?:command|cmd)|tar\.[\w.-]+\.command`,
  String.raw`remote\.[\w./-]+\.(?:uploadpack|receivepack)|sendemail\.sendmailcmd)$`,
].join("|"), "u");
const GIT_GLOBAL_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-C", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix", "--config-env"]);

const ASSIGNING_BUILTINS: ReadonlySet<string> = new Set(["export", "declare", "typeset", "local", "readonly"]);

export interface CarriedCall {
  readonly text: string;
  readonly ownsInput?: true;
  readonly typed?: true;
}

type Carrier = (args: readonly string[], spelled: readonly string[]) => readonly (string | CarriedCall)[];

export function carriedCommands(argv: readonly string[], prefix: readonly string[] = []): readonly string[] {
  return carriedCalls(argv, prefix).map(({ text }) => text);
}

export function carriedCalls(argv: readonly string[], prefix: readonly string[] = [], spelled: readonly string[] = argv.map(spellArgument)): readonly CarriedCall[] {
  const [name = "", ...args] = argv;
  const program = name.slice(name.lastIndexOf("/") + 1).toLowerCase();
  const assigned = [...prefix, ...(ASSIGNING_BUILTINS.has(program) ? args : [])];
  return [...assigned.flatMap(assignedProgram), ...gitSettingsFromVariables(assigned), ...(CARRIERS[program]?.(args, spelled.slice(1)) ?? [])]
    .map((found) => typeof found === "string" ? { text: found.trim() } : { ...found, text: found.text.trim() })
    .filter(({ text }) => text !== "");
}

const UNREAD_SETTINGS = "This call points git to settings or helper programs in a place that GuardMe does not read, and they can name a program to run. " +
  "Give the setting in the call, as in 'git -c name=value', or leave it out.";
const RUNTIME_FILES = "GuardMe cannot check which files 'fd' hands to the command it runs. List the files first and name them in the command, or search with 'rg'.";
const FD_RUNS: ReadonlySet<string> = new Set(["-x", "--exec", "-X", "--exec-batch"]);
const SETTINGS_FILE_VARIABLE = /^GIT_CONFIG(?:_GLOBAL|_SYSTEM)?$/u;
const NO_FILE: ReadonlySet<string> = new Set(["", "/dev/null"]);
const INCLUDED_SETTINGS = /^(?:include(?:if\..*)?\.path|init\.templatedir)$/u;

export function unreadProgramSettings(argv: readonly string[], prefix: readonly string[] = []): string | undefined {
  const [name = "", ...args] = argv;
  const program = name.slice(name.lastIndexOf("/") + 1).toLowerCase();
  for (const word of [...prefix, ...(ASSIGNING_BUILTINS.has(program) ? args : [])]) {
    const [, variable = "", value = ""] = /^([A-Za-z_]\w*)=([\s\S]*)$/u.exec(word) ?? [];
    if (SETTINGS_FILE_VARIABLE.test(variable) && !NO_FILE.has(value)) return UNREAD_SETTINGS;
    if ((variable === "GIT_CONFIG_PARAMETERS" || variable === "GIT_EXEC_PATH" || variable === "GIT_TEMPLATE_DIR") && value !== "") return UNREAD_SETTINGS;
  }
  if ((program === "fd" || program === "fdfind") && args.some((arg) => FD_RUNS.has(arg))) return RUNTIME_FILES;
  return program === "git" && unreadGitSettings(args, prefix) ? UNREAD_SETTINGS : undefined;
}

function unreadGitSettings(args: readonly string[], prefix: readonly string[]): boolean {
  const sameHome: ReadonlySet<string | undefined> = new Set(["~", "$HOME", "${HOME}", process.env.HOME]);
  if (prefix.some((word) => /^XDG_CONFIG_HOME=/u.test(word) || (word.startsWith("HOME=") && !sameHome.has(word.slice(5))))) return true;
  let start = 0;
  while (start < args.length && (args[start] ?? "").startsWith("-")) {
    const option = args[start] ?? "";
    if (option.startsWith("--config-env") || option.startsWith("--exec-path=")) return true;
    if (option === "-c" && INCLUDED_SETTINGS.test((args[start + 1] ?? "").split("=")[0]?.toLowerCase() ?? "")) return true;
    start += option === "-c" || GIT_GLOBAL_VALUE_OPTIONS.has(option) ? 2 : 1;
  }
  const [command = "", ...rest] = args.slice(start);
  if ((command === "init" || command === "clone") && rest.some((arg) => arg === "--template" || arg.startsWith("--template="))) return true;
  const positional = rest.filter((arg) => !arg.startsWith("-"));
  const [key = "", value] = positional[0] === "set" ? positional.slice(1) : positional;
  return command === "config" && value !== undefined && INCLUDED_SETTINGS.test(key.toLowerCase());
}

const BARE_ARGUMENT = /^[\w@%+=:,./~-]+$/u;

export function spellArgument(value: string): string {
  if (BARE_ARGUMENT.test(value)) return value;
  const escaped = value.replaceAll("'", String.raw`'\''`);
  return `'${escaped}'`;
}

const PLAIN_SHELL = /^(?:[\w.+/-]*\/)?(?:sh|bash|dash|zsh|ksh)(?:\s+-[a-zA-Z]+)*$/u;
const ONE_WORD = /^[\w.+/-]+$/u;
const programOptions = (long: readonly string[], short: readonly string[] = []): Carrier => (args) => optionValues(args, long, short);

const CARRIERS: Readonly<Record<string, Carrier>> = {
  git: gitCommands,
  awk: awkCommands,
  gawk: awkCommands,
  mawk: awkCommands,
  nawk: awkCommands,
  tar: (args) => optionValues(args, ["--to-command", "--use-compress-program", "--rsh-command", "--info-script", "--new-volume-script"], ["-I", "-F"])
    .concat(args.flatMap((arg) => /^--checkpoint-action=exec=(.+)$/su.exec(arg)?.[1] ?? [])),
  gtar: (args, spelled) => CARRIERS.tar?.(args, spelled) ?? [],
  bsdtar: (args, spelled) => CARRIERS.tar?.(args, spelled) ?? [],
  rsync: programOptions(["--rsh"], ["-e"]),
  zip: programOptions(["--unzip-command"], ["-TT"]),
  rg: programOptions(["--pre"]),
  sort: programOptions(["--compress-program"]),
  gsort: programOptions(["--compress-program"]),
  npm: programOptions(["--script-shell"]),
  pnpm: programOptions(["--script-shell"]),
  yarn: programOptions(["--script-shell"]),
  fd: untilSemicolon([...FD_RUNS]),
  fdfind: untilSemicolon([...FD_RUNS]),
  nodemon: programOptions(["--exec"], ["-x"]),
  bat: programOptions(["--pager"]),
  batcat: programOptions(["--pager"]),
  wget: programOptions(["--use-askpass"]),
  sqlite3: (args) => args.flatMap((arg) => [...arg.matchAll(/(?:^|[\n;])\s*\.(?:shell|system)\s+([^\n]+)/gu)].map((match) => match[1] ?? "")),
  psql: (args) => args.flatMap((arg) => [...arg.matchAll(/\\!\s*([^\n\\]+)/gu)].map((match) => match[1] ?? "")),
  mysql: (args) => args.flatMap((arg) => [...arg.matchAll(/(?:^|[;\n])\s*(?:system\s|\\!)\s*([^;\n]+)/giu)].map((match) => match[1] ?? "")),
  mariadb: (args, spelled) => CARRIERS.mysql?.(args, spelled) ?? [],
  gh: ghAlias,
  make: (args) => args.flatMap((arg) => /^SHELL=(.+)$/su.exec(arg)?.[1] ?? []).map((text) => PLAIN_SHELL.test(text.trim()) ? { text, ownsInput: true as const } : text),
  gmake: (args, spelled) => CARRIERS.make?.(args, spelled) ?? [],
  tmux: tmuxCommands,
};

function untilSemicolon(options: readonly string[]): Carrier {
  return (args, spelled) => {
    const start = args.findIndex((arg) => options.includes(arg));
    if (start === -1) return [];
    const end = args.findIndex((arg, index) => index > start && arg === ";");
    return [spelled.slice(start + 1, end === -1 ? undefined : end).join(" ")];
  };
}

function ghAlias(args: readonly string[]): readonly string[] {
  const [group, verb, ...rest] = args;
  if (group !== "alias" || verb !== "set") return [];
  const expansion = rest.filter((arg) => !arg.startsWith("-"))[1] ?? "";
  if (rest.includes("--shell") || rest.includes("-s")) return [expansion];
  return expansion.startsWith("!") ? [expansion.slice(1)] : [];
}

function assignedProgram(word: string): readonly string[] {
  const match = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]+)$/u.exec(word);
  const name = (match?.[1] ?? "").toUpperCase();
  const value = match?.[2] ?? "";
  if (!PROGRAM_VARIABLES.has(name) || (name === "NPM_CONFIG_SCRIPT_SHELL" && match?.[1] !== "npm_config_script_shell")) return [];
  return [name.startsWith("LESS") ? value.replace(/^\|+-?/u, "") : value];
}

function gitSettingsFromVariables(words: readonly string[]): readonly string[] {
  const values = new Map(words.flatMap((word) => {
    const match = /^GIT_CONFIG_(KEY|VALUE)_(\d+)=([\s\S]*)$/u.exec(word);
    return match ? [[`${match[1]}${match[2]}`, match[3] ?? ""] as const] : [];
  }));
  return [...values].flatMap(([name, key]) => name.startsWith("KEY") ? gitSetting(key, values.get(`VALUE${name.slice(3)}`) ?? "") : []);
}

function optionValues(args: readonly string[], long: readonly string[], short: readonly string[]): string[] {
  const values: string[] = [];
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--") break;
    const attached = long.find((option) => arg.startsWith(`${option}=`));
    if (attached) values.push(arg.slice(attached.length + 1));
    else if (long.includes(arg) || short.includes(arg)) {
      values.push(args[index + 1] ?? "");
      index += 1;
    }
  }
  return values;
}

function gitSetting(key: string, value: string): readonly string[] {
  const lower = key.toLowerCase();
  if (lower.startsWith("alias.")) return [value.startsWith("!") ? value.slice(1) : `git ${value}`];
  if (/^credential(?:\..+)?\.helper$/u.test(lower)) return value.startsWith("!") && !/^!\s*(?:\S*\/)?gh\s+auth\s+git-credential\b/u.test(value) ? [value.slice(1)] : [];
  if (/^submodule\..+\.update$/u.test(lower)) return value.startsWith("!") ? [value.slice(1)] : [];
  if (lower === "sendemail.smtpserver") return value.includes("/") ? [value] : [];
  return GIT_PROGRAM_KEY.test(lower) ? [value] : [];
}

function gitCommands(args: readonly string[], spelled: readonly string[] = args.map(spellArgument)): readonly string[] {
  const found: string[] = [];
  let start = 0;
  while (start < args.length && (args[start] ?? "").startsWith("-")) {
    const option = args[start] ?? "";
    if (option === "-c") {
      const setting = args[start + 1] ?? "";
      const equals = setting.indexOf("=");
      if (equals > 0) found.push(...gitSetting(setting.slice(0, equals), setting.slice(equals + 1)));
      start += 2;
    } else {
      start += GIT_GLOBAL_VALUE_OPTIONS.has(option) ? 2 : 1;
    }
  }
  const [command = "", ...rest] = args.slice(start);
  const positional = rest.filter((arg) => !arg.startsWith("-"));
  found.push(...rest.flatMap((arg) => /^ext::(.+)$/su.exec(arg)?.[1] ?? []));
  switch (command) {
    case "config": {
      const [key = "", value] = positional[0] === "set" ? positional.slice(1) : positional;
      if (value !== undefined) found.push(...gitSetting(key, value));
      break;
    }
    case "rebase":
      found.push(...optionValues(rest, ["--exec"], ["-x"]), ...rest.flatMap((arg) => /^-x(.+)$/su.exec(arg)?.[1] ?? []));
      break;
    case "bisect":
      if (rest[0] === "run") found.push(spelled.slice(start + 2).join(" "));
      break;
    case "submodule": {
      const each = rest.indexOf("foreach");
      if (each >= 0) found.push(rest.slice(each + 1).filter((arg) => arg !== "--recursive" && arg !== "-q" && arg !== "--quiet").join(" "));
      break;
    }
    case "difftool":
    case "mergetool":
      found.push(...optionValues(rest, ["--extcmd"], ["-x"]));
      break;
    case "filter-branch":
      found.push(...optionValues(rest, ["--env-filter", "--tree-filter", "--index-filter", "--parent-filter", "--msg-filter", "--commit-filter", "--tag-name-filter"], []));
      break;
    case "grep":
      found.push(...optionValues(rest, ["--open-files-in-pager"], []), ...rest.flatMap((arg) => /^-O(.+)$/su.exec(arg)?.[1] ?? []));
      break;
    case "clone":
    case "fetch":
    case "pull":
    case "ls-remote":
      found.push(...optionValues(rest, ["--upload-pack"], ["-u"]));
      break;
    case "push":
      found.push(...optionValues(rest, ["--receive-pack", "--exec"], []));
      break;
    default:
      break;
  }
  return found;
}

function awkCommands(args: readonly string[]): readonly string[] {
  return readAwkPrograms(args).commands;
}

const TMUX_GLOBAL_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-L", "-S", "-f", "-T"]);
const TMUX_TERMINAL_COMMANDS: Readonly<Record<string, string>> = {
  "new-session": "cefFnstxy", new: "cefFnstxy", "new-window": "ceFnt", neww: "ceFnt", "split-window": "ceFlpt", splitw: "ceFlpt",
  "respawn-pane": "cet", respawnp: "cet", "respawn-window": "cet", respawnw: "cet", "display-popup": "bcdehsStTwxy", popup: "bcdehsStTwxy",
};
const TMUX_SHELL_COMMANDS: Readonly<Record<string, string>> = { "run-shell": "cdt", run: "cdt", "pipe-pane": "t", pipep: "t", "if-shell": "t", if: "t" };
const TMUX_KEY_COMMANDS: Readonly<Record<string, string>> = { "send-keys": "cNt", send: "cNt" };
const TMUX_KEY_NAME = /^(?:Enter|Escape|Tab|Space|BSpace|Up|Down|Left|Right|Home|End|[CMS]-.+|F\d+|KP.+|PageUp|PageDown|PgUp|PgDn|IC|DC|NPage|PPage)$/u;

function tmuxOperands(args: readonly string[], valueLetters: string): readonly number[] {
  let index = 0;
  while (index < args.length) {
    const arg = args[index] ?? "";
    if (arg === "--") return args.slice(index + 1).map((_arg, offset) => index + 1 + offset);
    if (!arg.startsWith("-") || arg === "-") break;
    const letters = [...arg.slice(1)];
    const value = letters.findIndex((letter) => valueLetters.includes(letter));
    index += value === letters.length - 1 ? 2 : 1;
  }
  return args.slice(index).map((_arg, offset) => index + offset);
}

function tmuxWords(text: string): readonly string[] {
  return [...text.matchAll(/"((?:\\.|[^"\\])*)"|'([^']*)'|(\S+)/gu)].map(([, double, single, bare]) => double?.replace(/\\(.)/gu, "$1") ?? single ?? bare ?? "");
}

function tmuxCommands(args: readonly string[], spelled: readonly string[] = args.map(spellArgument)): readonly (string | CarriedCall)[] {
  const found: (string | CarriedCall)[] = [];
  let start = 0;
  while (start < args.length && (args[start] ?? "").startsWith("-")) {
    const option = args[start] ?? "";
    if (option === "-c") return [args[start + 1] ?? ""];
    start += TMUX_GLOBAL_VALUE_OPTIONS.has(option) ? 2 : 1;
  }
  let current: number[] = [];
  const calls = [current];
  for (let index = start; index < args.length; index += 1) {
    if (args[index] === ";" || args[index] === "\\;") calls.push(current = []);
    else current.push(index);
  }
  for (const [first, ...rest] of calls) {
    const command = first === undefined ? "" : args[first] ?? "";
    const valueLetters = new Map(Object.entries({ ...TMUX_TERMINAL_COMMANDS, ...TMUX_SHELL_COMMANDS, ...TMUX_KEY_COMMANDS })).get(command);
    if (valueLetters === undefined) continue;
    const operands = tmuxOperands(rest.map((index) => args[index] ?? ""), valueLetters).map((offset) => rest[offset] ?? -1);
    const values = operands.map((index) => args[index] ?? "");
    const text = values.length === 1 ? values[0] ?? "" : operands.map((index) => spelled[index] ?? "").join(" ");
    const typed = values.filter((word) => !TMUX_KEY_NAME.test(word)).join(" ");
    const inTerminal = (shown: string) => ONE_WORD.test(shown.trim()) ? { ownsInput: true as const } : {};
    if (Object.hasOwn(TMUX_KEY_COMMANDS, command)) found.push({ text: typed, ...inTerminal(typed), typed: true });
    else if (Object.hasOwn(TMUX_TERMINAL_COMMANDS, command)) found.push({ text, ...inTerminal(text) });
    else if (command === "if-shell" || command === "if") found.push(values[0] ?? "", ...values.slice(1).flatMap((nested) => tmuxCommands(tmuxWords(nested))));
    else found.push(text);
  }
  return found;
}
