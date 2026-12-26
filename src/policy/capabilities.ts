import { readAwkCall } from "./awk-program.ts";
import { composeConfigOptions } from "./docker-call.ts";
import { PI_VALUE_OPTIONS, isPi } from "./pi-call.ts";

export interface CapabilityVerdict {
  readonly kind: "safe" | "deny" | "review" | "environment";
  readonly reason: string;
}

export interface CapabilityWord {
  readonly value: string;
  readonly dynamic: boolean;
}

const deny = (reason: string): CapabilityVerdict => ({ kind: "deny", reason });
const review = (reason: string): CapabilityVerdict => ({ kind: "review", reason });
const listing = (reason: string): CapabilityVerdict => ({ kind: "environment", reason });

export function commandCapability(name: string, args: readonly CapabilityWord[]): CapabilityVerdict | undefined {
  const values = args.map(({ value }) => value);
  switch (isPi(name) ? "pi" : name) {
    case "export":
    case "printenv":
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
      return composeVerdict(composeConfigOptions(values, true));
    case "docker-compose":
    case "podman-compose":
      return composeVerdict(composeConfigOptions(values, false));
    case "envsubst":
      return values.some((value) => /^(?:-[vhV]|--variables|--help|--version)$/u.test(value)) ? undefined
        : listing("'envsubst' writes the values of environment variables into its output.");
    case "npm":
      return /^(?:run|run-script|rum|urn)$/u.test(subcommands(values, NPM_VALUE_OPTIONS)[0] ?? "") && subcommands(values, NPM_VALUE_OPTIONS)[1] === "env"
        ? listing("'npm run env' prints process environment variables.") : undefined;
    case "yarn":
      return subcommands(values, NPM_VALUE_OPTIONS)[0] === "env" ? listing("'yarn env' prints process environment variables.") : undefined;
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
    default:
      return undefined;
  }
}

const ENVIRONMENT_LISTING = "prints every shell variable with its value";

function mayVanish({ value, dynamic }: CapabilityWord): boolean {
  return dynamic && /^[$`]/u.test(value) && !value.includes("=");
}

function listsVariables(name: string, args: readonly CapabilityWord[], isOption: (value: string) => boolean): CapabilityVerdict | undefined {
  const emptyReason = `'${name}' with nothing but an expansion ${ENVIRONMENT_LISTING} when the expansion is empty.`;
  if (name === "set") {
    if (args.length === 0) return listing(`'set' without a word ${ENVIRONMENT_LISTING}.`);
    return args.every(mayVanish) && !args.some(({ value }) => isOption(value)) ? listing(emptyReason) : undefined;
  }
  const names = args.filter(({ value }) => !value.startsWith("-"));
  if (names.length === 0) return listing(`'${name}' without a name ${ENVIRONMENT_LISTING}.`);
  return names.every(mayVanish) ? listing(emptyReason) : undefined;
}

function declareVerdict(name: string, args: readonly CapabilityWord[]): CapabilityVerdict | undefined {
  const flags = args.filter(({ value }) => /^[-+]/u.test(value)).map(({ value }) => value).join("");
  const names = args.filter(({ value }) => !/^[-+]/u.test(value));
  if (names.length === 0) return /[fF]/u.test(flags) ? undefined : listing(`'${name}' without a name ${ENVIRONMENT_LISTING}.`);
  return names.every(mayVanish) && /p/u.test(flags)
    ? listing(`'${name} -p' with nothing but an expansion ${ENVIRONMENT_LISTING} when the expansion is empty.`) : undefined;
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

function piVerdict(values: readonly string[]): CapabilityVerdict | undefined {
  const [group, action] = subcommands(values, PI_VALUE_OPTIONS);
  if (values.includes("--help") || values.includes("-h")) return undefined;
  if (group === "auth" && !(action === "check" && !values.includes("--credentials"))) {
    return deny("'pi auth' prints or changes the credentials of model providers. 'pi auth check' says whether a provider is ready.");
  }
  // Pi takes `--agent-dir DIR` out of its words before it reads a package command, which must be the first word.
  const start = values.findIndex((value, index) => value !== "--agent-dir" && values[index - 1] !== "--agent-dir");
  const [command = "", ...rest] = values.slice(Math.max(start, 0));
  return /^(?:remove|uninstall)$/u.test(command) && rest.some((source) => /guardme/iu.test(source))
    ? review(`'pi ${command}' takes GuardMe itself out of Pi.`) : undefined;
}

function composeVerdict(options: readonly string[] | undefined): CapabilityVerdict | undefined {
  return options?.includes("--environment") ? listing("'compose config --environment' prints the environment that Compose reads.") : undefined;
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
  const code = program.includes(String.raw`\(`) ? program : program.replace(/"(?:\\.|[^"\\])*"/gu, '""');
  const reads = /\$ENV\b|\$__prog_env\b/u.test(code) || [...code.matchAll(/(?<![.\w$])env(?![\w(])/gu)].some(({ index }) => {
    const before = code.slice(0, index).trimEnd().at(-1) ?? "";
    const after = code.slice(index + 3).trimStart()[0] ?? "";
    return !((before === "{" || before === ",") && (after === ":" || after === "}" || after === ","));
  });
  return reads
    ? listing("This jq filter reads the process environment ('env' or '$ENV').")
    : undefined;
}

function awkVerdict(args: readonly CapabilityWord[]): CapabilityVerdict | undefined {
  return readAwkCall(args.map(({ value }) => value)).programs.some((program) => /\bENVIRON\b/u.test(program))
    ? listing("This awk program reads the process environment ('ENVIRON').") : undefined;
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
