export const PROJECT_BIN_PATH_ASSIGNMENT = 'PATH="$PWD/node_modules/.bin:$PATH"';

export interface ShellWord {
  readonly value: string;
  readonly role: "word" | "redirect";
  readonly start: number;
  readonly end: number;
  readonly dynamic: boolean;
  readonly processSubstitution?: true;
}

export interface Redirect {
  readonly operator: string;
  readonly target: ShellWord;
}

export interface InvocationWords {
  readonly words: readonly ShellWord[];
  readonly redirects: readonly Redirect[];
  readonly stdin: "none" | "data" | "here-string" | "unknown";
}

type RedirectOperator = { readonly token: string; readonly nextIndex: number };
type SyntaxError = { readonly error: string };

const REDIRECT_OPERATORS = ["<<<", "<<-", "<<", "<>", "<&", ">>", ">|", ">&", "&>>", "&>", "<", ">"] as const;
const DESCRIPTOR_PREFIX = /^(?:[0-9]+|\{[a-zA-Z_]\w*\})(?=[<>])/u;
const FD_OPERAND = /^([0-9])(-?)$/u;

/** Read one whole operator at a lexical boundary; do not salvage an invalid run. */
export function readRedirectOperator(source: string, index: number): RedirectOperator | SyntaxError | undefined {
  const descriptor = /^[0-9{]/u.test(source[index] ?? "") ? DESCRIPTOR_PREFIX.exec(source.slice(index))?.[0] ?? "" : "";
  if (descriptor.length > 1) return { error: "Unsupported shell redirection descriptor." };
  const operatorIndex = index + descriptor.length;
  const operator = REDIRECT_OPERATORS.find((candidate) => source.startsWith(candidate, operatorIndex));
  if (!operator) return undefined;
  const nextIndex = operatorIndex + operator.length;
  if (/[<>]/u.test(source[nextIndex] ?? "")) return { error: "Unsupported shell redirection operator." };
  if ((operator === "<<" || operator === "<<-") && descriptor && descriptor !== "0") {
    return { error: "Only stdin (fd 0) heredocs can be inspected safely." };
  }
  return { token: descriptor + operator, nextIndex };
}

type RedirectEffect =
  | { readonly kind: "file"; readonly fd: number; readonly read: boolean; readonly write: boolean; readonly stderr?: boolean }
  | { readonly kind: "document" | "here-string" | "close" | "unknown"; readonly fd: number }
  | { readonly kind: "copy" | "move"; readonly fd: number; readonly from: number };

/** Interpret an already validated operator/target pair. */
export function redirectEffect({ operator, target }: Redirect): RedirectEffect | SyntaxError {
  const explicitFd = /^[0-9]/u.test(operator);
  const form = explicitFd ? operator.slice(1) : operator;
  const combinedOutput = form === "&>" || form === "&>>";
  const fd = explicitFd ? Number(operator[0]) : Number(combinedOutput || form.startsWith(">"));
  if (form === "<<" || form === "<<-") return { kind: "document", fd };
  if (form === "<<<") return { kind: "here-string", fd };
  if (form !== "<&" && form !== ">&") {
    return { kind: "file", fd, read: form.startsWith("<"), write: form !== "<", stderr: combinedOutput };
  }
  if (target.dynamic) {
    return operator === ">&" ? { error: "Ambiguous shell descriptor or output filename." } : { kind: "unknown", fd };
  }
  if (target.value === "-") return { kind: "close", fd };
  const descriptor = FD_OPERAND.exec(target.value);
  if (descriptor) return { kind: descriptor[2] ? "move" : "copy", fd, from: Number(descriptor[1]) };
  if (operator === ">&" && target.value !== "" && !/^[0-9]+-?$/u.test(target.value)) {
    return { kind: "file", fd, read: false, write: true, stderr: true };
  }
  return { error: "Unsupported shell redirection descriptor operand." };
}

type StdinBinding =
  | { readonly kind: "none" | "unknown" | "file" }
  | { readonly kind: "document" | "here-string"; readonly redirect: Redirect };

/** A duplication snapshots the current open binding, not the descriptor number. */
export function stdinBinding(redirects: readonly Redirect[]): StdinBinding {
  const descriptors = new Map<number, StdinBinding>();
  for (const redirect of redirects) {
    const effect = redirectEffect(redirect);
    if ("error" in effect) return { kind: "unknown" };
    switch (effect.kind) {
      case "copy":
      case "move":
        descriptors.set(effect.fd, descriptors.get(effect.from) ?? { kind: "unknown" });
        if (effect.kind === "move") descriptors.set(effect.from, { kind: "unknown" });
        break;
      case "document":
      case "here-string":
        descriptors.set(effect.fd, { kind: effect.kind, redirect });
        break;
      case "file":
        descriptors.set(effect.fd, { kind: effect.read ? "file" : "unknown" });
        if (effect.stderr) descriptors.set(2, { kind: "unknown" });
        break;
      default:
        descriptors.set(effect.fd, { kind: "unknown" });
    }
  }
  return descriptors.get(0) ?? { kind: "none" };
}

/** Select a program from exec's role-separated arguments, not its redirects. */
export function execProgramIndex(args: readonly string[]): number | "unknown" | undefined {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--") {
      const program = args[index + 1];
      if (program === undefined) return undefined;
      return program === "" ? "unknown" : index + 1;
    }
    if (arg === "") return "unknown";
    if (!arg.startsWith("-") || arg === "-") return index;
    const labelIndex = arg.indexOf("a", 1);
    if (!/^[cl]*$/u.test(arg.slice(1, labelIndex < 0 ? arg.length : labelIndex))) return "unknown";
    if (labelIndex === arg.length - 1) {
      index += 1;
      if (index >= args.length) return "unknown";
    }
  }
  return undefined;
}

export function splitInvocation(tokens: readonly ShellWord[]): InvocationWords | SyntaxError {
  const words: ShellWord[] = [];
  const redirects: Redirect[] = [];
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (!token) continue;
    if (token.role === "word") {
      words.push(token);
      continue;
    }
    const operator = readRedirectOperator(token.value, 0);
    const target = tokens[index + 1];
    if (!operator || "error" in operator || operator.nextIndex !== token.value.length || token.dynamic || target?.role !== "word") {
      return { error: "Invalid shell redirection operator or missing operand." };
    }
    const redirect = { operator: operator.token, target };
    const effect = redirectEffect(redirect);
    if ("error" in effect) return effect;
    redirects.push(redirect);
    index += 1;
  }
  const binding = stdinBinding(redirects).kind;
  const stdin = binding === "document" || binding === "file" ? "data" : binding;
  return { words, redirects, stdin };
}
