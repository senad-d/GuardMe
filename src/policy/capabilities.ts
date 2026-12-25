import { AWK_SHELL_VALUE, readAwkCall, readAwkPrograms } from "./awk-program.ts";

export interface CapabilityVerdict {
  readonly kind: "safe" | "deny" | "review";
  readonly reason: string;
}

export interface CapabilityWord {
  readonly value: string;
  readonly dynamic: boolean;
}

const deny = (reason: string): CapabilityVerdict => ({ kind: "deny", reason });
const review = (reason: string): CapabilityVerdict => ({ kind: "review", reason });

export function commandCapability(name: string, args: readonly CapabilityWord[]): CapabilityVerdict | undefined {
  const values = args.map(({ value }) => value);
  switch (name) {
    case "export":
      return listsVariables(name, args, () => false);
    case "set":
      return listsVariables(name, args, (value) => value.startsWith("-") || value.startsWith("+"));
    case "declare":
    case "typeset":
      return declareVerdict(name, args);
    case "ps":
      return psVerdict(values);
    case "gh":
      return ghVerdict(values);
    case "pi":
      return piVerdict(values);
    case "docker":
    case "podman":
      return composeVerdict(values, true);
    case "docker-compose":
    case "podman-compose":
      return composeVerdict(values, false);
    case "envsubst":
      return values.some((value) => /^(?:-[vhV]|--variables|--help|--version)$/u.test(value)) ? undefined
        : review("'envsubst' writes the values of environment variables into its output, which may contain secrets.");
    case "npm":
      return /^(?:run|run-script|rum|urn)$/u.test(subcommands(values, NPM_VALUE_OPTIONS)[0] ?? "") && subcommands(values, NPM_VALUE_OPTIONS)[1] === "env"
        ? deny("'npm run env' prints process environment variables, which may contain secrets.") : undefined;
    case "yarn":
      return subcommands(values, NPM_VALUE_OPTIONS)[0] === "env" ? deny("'yarn env' prints process environment variables, which may contain secrets.") : undefined;
    case "jq":
    case "gojq":
    case "jaq":
      return jqVerdict(values);
    case "awk":
    case "gawk":
    case "mawk":
    case "nawk":
      return awkVerdict(args);
    case "kubectl":
    case "oc":
      return kubectlVerdict(name, values);
    case "chmod":
      return chmodVerdict(values);
    case "terraform":
    case "tofu":
      return stateVerdict(name, values.slice(Math.max(0, values.findIndex((value) => !value.startsWith("-")))));
    case "terragrunt": {
      const own = values.filter((value, index) => !TERRAGRUNT_VALUE_OPTION.test(values[index - 1] ?? ""));
      return own.map((value, index) => (STATE_COMMANDS.has(value) ? stateVerdict(name, own.slice(index)) : undefined)).find(Boolean);
    }
    default:
      return undefined;
  }
}

const ENVIRONMENT_LISTING = "prints every shell variable with its value, which may contain secrets";

function mayVanish({ value, dynamic }: CapabilityWord): boolean {
  return dynamic && /^(?:\$|`)/u.test(value) && !value.includes("=");
}

function listsVariables(name: string, args: readonly CapabilityWord[], isOption: (value: string) => boolean): CapabilityVerdict | undefined {
  const emptyReason = `'${name}' with nothing but an expansion ${ENVIRONMENT_LISTING} when the expansion is empty. Use a fixed word, such as '${name} -- "$value"'.`;
  if (name === "set") {
    if (args.length === 0) return deny(`'set' without a word ${ENVIRONMENT_LISTING}.`);
    return args.every(mayVanish) && !args.some(({ value }) => isOption(value)) ? deny(emptyReason) : undefined;
  }
  const names = args.filter(({ value }) => !value.startsWith("-"));
  if (names.length === 0) return deny(`'${name}' without a name ${ENVIRONMENT_LISTING}.`);
  return names.every(mayVanish) ? deny(emptyReason) : undefined;
}

function declareVerdict(name: string, args: readonly CapabilityWord[]): CapabilityVerdict | undefined {
  const flags = args.filter(({ value }) => /^[-+]/u.test(value)).map(({ value }) => value).join("");
  const names = args.filter(({ value }) => !/^[-+]/u.test(value));
  if (names.length === 0) return /[fF]/u.test(flags) ? undefined : deny(`'${name}' without a name ${ENVIRONMENT_LISTING}.`);
  return names.every(mayVanish) && /p/u.test(flags)
    ? deny(`'${name} -p' with nothing but an expansion ${ENVIRONMENT_LISTING} when the expansion is empty.`) : undefined;
}

const PS_DASH_VALUE = /^-[A-Za-z]*[oOpugGtUCkqsN]$/u;
const PS_BSD_VALUE = /^[A-Za-z]*[oOptUk]$/u;
const PS_LONG_VALUE = /^--(?:pid|ppid|user|User|group|Group|sid|tty|format|sort|cols|columns|lines|rows|width|quick-pid)$/u;

function psVerdict(values: readonly string[]): CapabilityVerdict | undefined {
  const reason = "This 'ps' form shows the environment of each process, which may contain secrets. List processes without it, for example 'ps aux' or 'ps -ef'.";
  let value = false;
  for (const word of values) {
    if (value) {
      value = false;
      continue;
    }
    if (word.startsWith("--")) {
      value = PS_LONG_VALUE.test(word);
      continue;
    }
    if (word.startsWith("-")) {
      if (/^-[A-Za-z]*E/u.test(word)) return deny(reason);
      value = PS_DASH_VALUE.test(word);
      continue;
    }
    if (!/^[A-Za-z]+$/u.test(word)) continue;
    if (word.includes("e")) return deny(reason);
    value = PS_BSD_VALUE.test(word);
  }
  return undefined;
}

function subcommands(values: readonly string[], valueOptions: ReadonlySet<string>): readonly string[] {
  const found: string[] = [];
  for (let index = 0; index < values.length; index += 1) {
    const word = values[index] ?? "";
    if (word === "--") break;
    if (!word.startsWith("-")) found.push(word);
    else if (valueOptions.has(word)) index += 1;
  }
  return found;
}

const NPM_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-C", "--prefix", "--cwd", "-w", "--workspace", "--userconfig", "--registry", "--cache", "--loglevel"]);
const GH_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-R", "--repo", "-h", "--hostname"]);

function ghVerdict(values: readonly string[]): CapabilityVerdict | undefined {
  const [group, command] = subcommands(values, GH_VALUE_OPTIONS);
  if (group !== "auth") return undefined;
  if (command === "token") return deny("'gh auth token' prints the GitHub OAuth token.");
  if (command === "git-credential") return deny("'gh auth git-credential' hands out the stored GitHub token.");
  if (command === "status" && values.some((value) => value === "--show-token" || /^-[A-Za-z]*t/u.test(value))) {
    return deny("'gh auth status --show-token' prints the GitHub OAuth token. Run 'gh auth status' without it.");
  }
  return undefined;
}

const PI_VALUE_OPTIONS: ReadonlySet<string> = new Set([
  "--provider", "--model", "--api-key", "--system-prompt", "--append-system-prompt", "--mode", "--session", "--session-id", "--fork", "--session-dir",
  "--agent-dir", "--name", "-n", "--models", "--tools", "-t", "--exclude-tools", "-xt", "--thinking", "--extension", "-e", "--skill",
  "--prompt-template", "--theme", "--use-theme", "--tui-mode",
]);
const PI_PACKAGE_COMMANDS: ReadonlySet<string> = new Set(["install", "remove", "uninstall", "update", "config", "mcp"]);
const PI_PRINTS_AND_EXITS = /^(?:--help|-h|--version|-v|--list-models|--export)$/u;

function piVerdict(values: readonly string[]): CapabilityVerdict | undefined {
  const [command, action] = subcommands(values, PI_VALUE_OPTIONS);
  const help = values.includes("--help") || values.includes("-h");
  if (command === "auth") {
    const answersOnly = help || (action === "check" && !values.includes("--credentials"));
    return answersOnly ? undefined : deny("'pi auth' prints or changes the credentials of model providers. 'pi auth check' says whether a provider is ready.");
  }
  if (values.some((value) => PI_PRINTS_AND_EXITS.test(value)) || command === "list") return undefined;
  if (command !== undefined && PI_PACKAGE_COMMANDS.has(command)) {
    return review(`'pi ${command}' changes which extensions and tools Pi loads, GuardMe among them.`);
  }
  const mode = values[values.indexOf("--mode") + 1];
  const printsOnly = (values.includes("-p") || values.includes("--print") || (values.includes("--mode") && mode !== "rpc")) && mode !== "rpc";
  const noTools = (values.includes("--no-tools") || values.includes("-nt")) && !values.includes("--tools") && !values.includes("-t");
  if (printsOnly && noTools) return undefined;
  return review("This starts another Pi session, and GuardMe cannot confirm that the new session is guarded. A session with '--no-tools' and '-p' needs no consent.");
}

const DOCKER_VALUE_OPTIONS: ReadonlySet<string> = new Set(["--config", "-c", "--context", "-H", "--host", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey"]);
const COMPOSE_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-f", "--file", "-p", "--project-name", "--project-directory", "--profile", "--env-file", "--parallel", "--ansi", "--progress"]);
const COMPOSE_NAMES_ONLY = /^(?:-q|--quiet|--services|--volumes|--profiles|--images|--networks|--variables|--hash(?:=.*)?|--help|-h)$/u;

function composeVerdict(values: readonly string[], viaDocker: boolean): CapabilityVerdict | undefined {
  let rest = values;
  if (viaDocker) {
    const start = values.indexOf("compose");
    if (start < 0 || subcommands(values.slice(0, start), DOCKER_VALUE_OPTIONS).length > 0) return undefined;
    rest = values.slice(start + 1);
  }
  const [command] = subcommands(rest, COMPOSE_VALUE_OPTIONS);
  if (command !== "config" && command !== "convert") return undefined;
  const options = rest.slice(rest.indexOf(command) + 1);
  if (options.includes("--environment")) return deny("'compose config --environment' prints the environment that Compose reads, which may contain secrets.");
  if (options.some((option) => COMPOSE_NAMES_ONLY.test(option))) return undefined;
  return deny("'compose config' prints the Compose file with every variable replaced by its value, also from an env file. Validate with 'compose config --quiet', or list with '--services'.");
}

const JQ_TWO_VALUE_OPTIONS: ReadonlySet<string> = new Set(["--arg", "--argjson", "--slurpfile", "--rawfile"]);
const JQ_ONE_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-L", "--indent", "--library-path"]);

function jqProgram(values: readonly string[]): string | undefined {
  for (let index = 0; index < values.length; index += 1) {
    const word = values[index] ?? "";
    if (word === "-f" || word === "--from-file") return undefined;
    if (JQ_TWO_VALUE_OPTIONS.has(word)) index += 2;
    else if (JQ_ONE_VALUE_OPTIONS.has(word)) index += 1;
    else if (!word.startsWith("-") || word === "-") return word;
  }
  return undefined;
}

function jqVerdict(values: readonly string[]): CapabilityVerdict | undefined {
  const program = jqProgram(values);
  if (program === undefined) return undefined;
  const code = program.includes("\\(") ? program : program.replace(/"(?:\\.|[^"\\])*"/gu, '""');
  const reads = /\$ENV\b|\$__prog_env\b/u.test(code) || [...code.matchAll(/(?<![.\w$])env(?![\w(])/gu)].some(({ index }) => {
    const before = code.slice(0, index).trimEnd().at(-1) ?? "";
    const after = code.slice(index + 3).trimStart()[0] ?? "";
    return !((before === "{" || before === ",") && (after === ":" || after === "}" || after === ","));
  });
  return reads
    ? deny("This jq filter reads the process environment ('env' or '$ENV'), which may contain secrets. Pass the values it needs with '--arg name value'.")
    : undefined;
}

function awkVerdict(args: readonly CapabilityWord[]): CapabilityVerdict | undefined {
  const values = args.map(({ value }) => value);
  const { programs } = readAwkCall(values);
  if (programs.some((program) => /\bENVIRON\b/u.test(program))) {
    return deny("This awk program reads the process environment ('ENVIRON'), which may contain secrets. Pass the values it needs with '-v name=value'.");
  }
  if (args.some(({ value, dynamic }) => dynamic && programs.includes(value))) return review(AWK_SHELL_VALUE);
  const { unknown } = readAwkPrograms(values);
  return unknown === undefined ? undefined : review(unknown);
}

const KUBECTL_VALUE_OPTIONS: ReadonlySet<string> = new Set([
  "-n", "--namespace", "-l", "--selector", "--field-selector", "--context", "--cluster", "--user", "--kubeconfig", "-s", "--server", "-f", "--filename",
  "-o", "--output", "--template", "--sort-by", "--as", "--chunk-size", "--request-timeout",
]);

function kubectlVerdict(name: string, values: readonly string[]): CapabilityVerdict | undefined {
  const verb = values.indexOf("get");
  if (verb < 0 || subcommands(values.slice(0, verb), KUBECTL_VALUE_OPTIONS).length > 0) return undefined;
  const rest = values.slice(verb + 1);
  const [resource = ""] = subcommands(rest, KUBECTL_VALUE_OPTIONS);
  if (!resource.split(",").some((kind) => /^(?:secrets?|sealedsecrets?)(?:[./]|$)/iu.test(kind))) return undefined;
  const format = rest.flatMap((word, index) => {
    if (word === "-o" || word === "--output") return [rest[index + 1] ?? ""];
    const attached = /^(?:-o=?|--output=)(.+)$/u.exec(word)?.[1];
    if (attached !== undefined) return [attached];
    return /^--template(?:=|$)/u.test(word) ? ["template"] : [];
  });
  return format.some((value) => !/^(?:name|wide)$/u.test(value))
    ? deny(`'${name} get secret' with this output format prints the values of the secret. List the names, or use '${name} describe secret'.`)
    : undefined;
}

const STATE_COMMANDS: ReadonlySet<string> = new Set(["output", "show", "state"]);
const TERRAGRUNT_VALUE_OPTION = /^--(?:terragrunt-)?(?:working-dir|config|source|download-dir|iam-role|log-level|parallelism)$/u;

function stateVerdict(name: string, [command, ...rest]: readonly string[]): CapabilityVerdict | undefined {
  const has = (option: string) => rest.some((value) => new RegExp(`^--?${option}(?:=(?!false$).*)?$`, "u").test(value));
  const operands = rest.filter((value) => !value.startsWith("-"));
  if (command === "output" && (has("json") || operands.length > 0)) {
    return deny(`'${name} output' with '-json', '-raw' or the name of an output prints the value, also when it is marked sensitive. Run '${name} output' alone: it lists every output and hides the sensitive ones.`);
  }
  if (command === "show" && has("json")) {
    return deny(`'${name} show -json' prints the state or plan with every sensitive value in it. Run '${name} show' without '-json', which hides them.`);
  }
  if (command === "state" && operands[0] === "pull") {
    return deny(`'${name} state pull' prints the whole state with every secret in it. Use '${name} state list' and '${name} state show ADDRESS'.`);
  }
  return undefined;
}

function chmodVerdict(values: readonly string[]): CapabilityVerdict | undefined {
  if (values.some((value) => value.startsWith("--reference"))) return undefined;
  const mode = values.find((value) => !/^-[A-Za-z]+$/u.test(value) && !value.startsWith("--"));
  if (mode === undefined) return undefined;
  const octal = /^[0-7]{3,4}$/u.test(mode) && (Number(mode.at(-1)) & 2) !== 0;
  const symbolic = mode.split(",").some((clause) => /^[ugoa]*[oa][ugoa]*[+=][rwxXst]*w/u.test(clause));
  return octal || symbolic ? deny(`World-writable permissions are unsafe by default: '${mode}' lets every user change the file.`) : undefined;
}
