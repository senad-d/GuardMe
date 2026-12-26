export const DOCKER_VALUE_OPTIONS: ReadonlySet<string> = new Set(["--config", "-c", "--context", "-H", "--host", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey"]);
export const COMPOSE_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-f", "--file", "-p", "--project-name", "--project-directory", "--profile", "--env-file", "--parallel", "--ansi", "--progress"]);

// The options of `docker run`, `docker create` and `docker compose run` that stand alone. Every other option takes the next word as its value.
// Docker still takes `--disable-content-trust`, which its help no longer lists. `-h` is the short form of `--hostname`.
const RUN_FLAGS: ReadonlySet<string> = new Set([
  "--detach", "--help", "--init", "--interactive", "--no-healthcheck", "--oom-kill-disable", "--privileged", "--publish-all", "--quiet", "--read-only", "--rm", "--sig-proxy", "--tty",
  "--use-api-socket", "--build", "--dry-run", "--no-deps", "--no-tty", "--no-TTY", "--quiet-build", "--quiet-pull", "--remove-orphans", "--service-ports", "--use-aliases",
  "--disable-content-trust",
]);
const RUN_FLAG_LETTERS: ReadonlySet<string> = new Set(["d", "i", "t", "T", "P", "q"]);

export interface HostPath {
  readonly rawPath: string;
  readonly action: "read" | "write" | "list";
}

export function dockerHostPaths(args: readonly string[]): readonly HostPath[] {
  const [group = "", ...rest] = afterOptions(args, DOCKER_VALUE_OPTIONS);
  const [command, ...words] = containerWords(group, rest);
  if (command === "cp" && group !== "compose") return copiedHostPaths(words);
  if (group === "volume" && words[0] === "create") return createdVolume(words.slice(1)).map(({ rawPath, action }) => ({ rawPath, action }));
  if (command !== "run" && (command !== "create" || group === "compose")) return [];
  const { options, operands } = runWords(words);
  const mounts = options.flatMap(mountOf);
  return [...mounts.map(({ rawPath, action }) => ({ rawPath, action })), ...namedInContainer(mounts, operands.slice(1))];
}

function containerWords(group: string, rest: readonly string[]): readonly string[] {
  if (group === "compose") return afterOptions(rest, COMPOSE_VALUE_OPTIONS);
  if (group === "container") return afterOptions(rest, new Set());
  return [group, ...rest];
}

// The shell drops a variable or a command that gives no text, so Docker can read an option behind it.
const canVanish = (word: string): boolean => /^[$`]/u.test(word);

function afterOptions(words: readonly string[], valueOptions: ReadonlySet<string>): readonly string[] {
  let at = 0;
  for (let word = words[0]; word !== undefined && (word.startsWith("-") || canVanish(word)); word = words[at]) at += valueOptions.has(word) ? 2 : 1;
  return words.slice(at);
}

interface Mount extends HostPath {
  readonly place: string;
}

function mountOf({ name, value }: OptionValue): readonly Mount[] {
  if (name === "-v" || name === "--volume") return boundVolume(value);
  return name === "--mount" ? boundMount(value) : [];
}

function namedInContainer(mounts: readonly Mount[], words: readonly string[]): readonly HostPath[] {
  const names = words.filter((_word, index) => !words[index - 1]?.startsWith("--")).flatMap((word) => word.split(/[\s'"`;|&<>()]+/u));
  return names.flatMap((name) => mounts
    .filter(({ place }) => place !== "" && name.startsWith(`${place}/`) && name.length > place.length + 1)
    .map(({ rawPath, place }) => ({ rawPath: `${rawPath.replace(/\/$/u, "")}${name.slice(place.length)}`, action: "list" as const })));
}

interface OptionValue {
  readonly name: string;
  readonly value: string;
}

function runWords(words: readonly string[], behindNames = false): { readonly options: readonly OptionValue[]; readonly operands: readonly string[] } {
  const options: OptionValue[] = [];
  let index = 0;
  for (; index < words.length; index += 1) {
    const word = words[index] ?? "";
    if (canVanish(word) || (behindNames && !word.startsWith("-"))) continue;
    if (!word.startsWith("-") || word === "-" || word === "--") break;
    const option = word.startsWith("--") ? longOption(word) : shortValueOption(word);
    if (!option) continue;
    options.push({ name: option.name, value: option.value ?? words[++index] ?? "" });
  }
  return { options, operands: words.slice(index) };
}

interface ParsedOption {
  readonly name: string;
  // Undefined means that the option takes the next word as its value.
  readonly value: string | undefined;
}

function longOption(word: string): ParsedOption {
  const equals = word.indexOf("=");
  if (equals >= 0) return { name: word.slice(0, equals), value: word.slice(equals + 1) };
  return { name: word, value: RUN_FLAGS.has(word) ? "true" : undefined };
}

function shortValueOption(word: string): ParsedOption | undefined {
  for (let at = 1; at < word.length; at += 1) {
    const letter = word[at] ?? "";
    if (!RUN_FLAG_LETTERS.has(letter)) return { name: `-${letter}`, value: word.slice(at + 1).replace(/^=/u, "") || undefined };
  }
  return undefined;
}

const WORKING_FOLDERS = [
  /^\$\(\s*pwd(?:\s+-[LP])?\s*\)(?=\/|$)/u,
  /^`\s*pwd(?:\s+-[LP])?\s*`(?=\/|$)/u,
  /^(?:\$PWD|\$\{PWD\})(?=\/|$)/u,
];
const SHELL_TEXT = /\$\{[^}]*\}|\$\([^)]*\)|`[^`]*`/gu;

// Docker takes a source without a slash, dot or tilde at its start as the name of a volume.
function mounted(source: string, target = ""): readonly Mount[] {
  const workingFolder = WORKING_FOLDERS.find((pattern) => pattern.test(source));
  const rawPath = workingFolder ? source.replace(workingFolder, ".") : source;
  if (!/^[/.~]/u.test(rawPath) || /[$`]/u.test(rawPath)) return [];
  let end = target.length;
  while (end > 0 && target[end - 1] === "/") end -= 1;
  return [{ rawPath, action: "list", place: target.slice(0, end) }];
}

function boundVolume(value: string): readonly Mount[] {
  const end = value.replace(SHELL_TEXT, (text) => "$".repeat(text.length)).indexOf(":");
  return end < 0 ? [] : mounted(value.slice(0, end), value.slice(end + 1).split(":")[0]);
}

// Docker reads the fields of `--mount` as CSV, in which a field can stand in quotes. It ignores the case of a name and of the type, and the last of two fields counts.
function boundMount(value: string): readonly Mount[] {
  const fields = [...value.trim().matchAll(/(?:^|,)(?:"((?:[^"]|"")*)"|([^,]*))/gu)].map(([, quoted, plain = ""]) => {
    const [name = "", ...rest] = (quoted?.replaceAll('""', '"') ?? plain).split("=");
    const key = name.toLowerCase();
    return [key === "src" ? "source" : key, rest.length > 0 ? rest.join("=") : "true"] as const;
  });
  const last = new Map(fields);
  const type = last.get("type")?.toLowerCase() ?? "volume";
  if (type === "bind" || canVanish(type)) return mounted(last.get("source") ?? "", last.get("target") ?? last.get("destination") ?? last.get("dst"));
  return volumeDevice(fields.flatMap(([name, option]) => name === "volume-opt" ? [option] : []));
}

function createdVolume(words: readonly string[]): readonly Mount[] {
  return volumeDevice(runWords(words, true).options.flatMap(({ name, value }) => name === "-o" || name === "--opt" ? [value] : []));
}

// Docker mounts `device` of a volume as mount(8) does. For nfs and cifs it names a folder of another host, for tmpfs nothing.
function volumeDevice(options: readonly string[]): readonly Mount[] {
  const found = new Map(options.map((option) => {
    const [name = "", ...rest] = option.split("=");
    return [name, rest.join("=")] as const;
  }));
  return /^(?:nfs\d?|cifs|smb\w*|tmpfs)$/iu.test(found.get("type") ?? "") ? [] : mounted(found.get("device") ?? "");
}

function copiedHostPaths(words: readonly string[]): readonly HostPath[] {
  const [source = "", destination = ""] = words.filter((word) => word === "-" || !word.startsWith("-"));
  const isHostPath = (name: string) => name !== "" && name !== "-" && !/[$`]/u.test(name) && (/^[/.~]/u.test(name) || !name.includes(":"));
  return [
    ...(isHostPath(source) ? [{ rawPath: source, action: "read" as const }] : []),
    ...(isHostPath(destination) ? [{ rawPath: destination, action: "write" as const }] : []),
  ];
}

export function composeConfigOptions(args: readonly string[], viaDocker: boolean): readonly string[] | undefined {
  const own = viaDocker ? operandAt(args, DOCKER_VALUE_OPTIONS) : 0;
  if (viaDocker && args[own] !== "compose") return undefined;
  const rest = args.slice(viaDocker ? own + 1 : 0);
  const at = operandAt(rest, COMPOSE_VALUE_OPTIONS);
  return rest[at] === "config" || rest[at] === "convert" ? rest.slice(at + 1) : undefined;
}

function operandAt(args: readonly string[], valueOptions: ReadonlySet<string>): number {
  let at = 0;
  while (args[at]?.startsWith("-")) at += valueOptions.has(args[at] ?? "") ? 2 : 1;
  return at;
}
