const ENV_TEMPLATE_SUFFIXES = new Set(["example", "sample", "template", "dist"]);
const SOURCE_FILE_NAME = /\.(?:[cm]?[jt]s|[jt]sx)$/u;

export function hasGlobWildcard(segment: string): boolean {
  return segment.includes("*") || segment.includes("?") || segment.includes("[") || segment.includes("]");
}

export function isProtectedEnvFileSegment(segment: string): boolean {
  const lower = segment.toLowerCase();
  if (lower === ".env") {
    return true;
  }
  if (!lower.startsWith(".env")) {
    return false;
  }
  if (hasGlobWildcard(lower)) {
    return true;
  }
  if (!lower.startsWith(".env.") || SOURCE_FILE_NAME.test(lower)) {
    return false;
  }
  return !ENV_TEMPLATE_SUFFIXES.has(lower.slice(lower.lastIndexOf(".") + 1));
}

export function isEnvTemplateFileSegment(segment: string): boolean {
  const lower = segment.toLowerCase();
  return lower.startsWith(".env.") && !hasGlobWildcard(lower) && ENV_TEMPLATE_SUFFIXES.has(lower.slice(lower.lastIndexOf(".") + 1));
}

const HIDDEN_SECRET_NAMES = [".env", ".env.local", ".npmrc", ".pypirc", ".netrc", ".ssh", ".aws", ".azure", ".gnupg", ".1password", ".git-credentials"] as const;

export function mayNameHiddenSecret(pattern: string): boolean {
  return pattern.split("/").some((segment) => {
    const shape = segment.replace(/^\{(?=[^{}]*\.)/u, "").toLowerCase();
    if (!shape.startsWith(".") || !/[*?[{$`]/u.test(segment)) return false;
    const [known = ""] = /^[^*?[{$`,}]*/u.exec(shape) ?? [];
    return HIDDEN_SECRET_NAMES.some((name) => name.startsWith(known) || known.startsWith(name));
  });
}

export function containsCredentialKeyword(value: string): boolean {
  const lower = value.toLowerCase();
  const judged = SOURCE_FILE_NAME.test(lower) ? lower.slice(0, lower.replaceAll("\\", "/").lastIndexOf("/") + 1) : lower;
  return /(?:credential|secret|token)s?(?![a-z0-9])/u.test(judged);
}

export type SecretNaming = "secret" | "doubt";

const KEYWORD_END = /(?:credential|secret|token)s?$/u;
const DOCUMENT = /\.(?:md|mdx|markdown|rst|adoc|html?|log|pdf|svg|png|jpe?g|gif|webp)$/u;
const CODE_EXTENSIONS: ReadonlySet<string> = new Set([
  "js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx", "sh", "bash", "zsh", "py", "go", "rb", "rs", "java", "kt",
  "swift", "c", "h", "cc", "cpp", "cs", "php", "lua", "sql", "vue", "svelte", "css", "scss", "pyc", "pyo", "class", "map",
]);

function isCode(name: string): boolean {
  const dot = name.lastIndexOf(".");
  return dot >= 0 && CODE_EXTENSIONS.has(name.slice(dot + 1));
}
const CONFIGURATION_CODE = /^readme(?:\.|$)|\.(?:tf|hcl|example|sample|template|dist)$|\.gitlab-ci\.ya?ml$/u;
const ABOUT_SECRETS = /(?:credential|secret|token)s?[-_.](?:are[-_.])?(?:detect|scan|rotat|encrypt)/u;
const PACKAGE_FOLDERS: ReadonlySet<string> = new Set([".terraform", "node_modules", "site-packages"]);

function wordsOfName(name: string): readonly string[] {
  return name.split(/[^a-z0-9]+/u).filter(Boolean);
}

function fileNaming(name: string): SecretNaming | undefined {
  const words = wordsOfName(name.replace(/(?<=.)\.[a-z0-9]{1,8}$/u, ""));
  if (isCode(name)) return words.length === 1 && !SOURCE_FILE_NAME.test(name) && /^(?:credential|secret|token)s?$/u.test(words[0] ?? "") ? "secret" : undefined;
  if (!containsCredentialKeyword(name)) return undefined;
  if (/^secrets?\.(?:md|mdx|rst|adoc)$/u.test(name)) return "doubt";
  if (DOCUMENT.test(name)) return words.length <= 3 && (KEYWORD_END.test(words.at(-1) ?? "") || name.includes("credential")) ? "secret" : undefined;
  const isClear = words.length <= 3 || KEYWORD_END.test(words.at(-1) ?? "") || words.slice(0, 2).some((word) => KEYWORD_END.test(word));
  return isClear && !ABOUT_SECRETS.test(name) ? "secret" : "doubt";
}

function folderNaming(name: string): SecretNaming | undefined {
  if (!containsCredentialKeyword(name)) return undefined;
  const words = wordsOfName(name);
  const isNumbered = words.some((word) => /^\d+$/u.test(word));
  if (/^tokens?$/u.test(words.join(" "))) return "doubt";
  if (!isNumbered && words.length <= 2 && KEYWORD_END.test(words.at(-1) ?? "")) return "secret";
  return isNumbered && /credential|secret/u.test(name) ? "doubt" : undefined;
}

export function secretNaming(path: string, isFound = false): SecretNaming | undefined {
  const names = path.replace(/(?<=[a-z0-9])(?=[A-Z][a-z])/gu, "-").toLowerCase().replaceAll("\\", "/").split("/").filter((name) => name !== "" && name !== ".");
  const file = names.pop() ?? "";
  if (CONFIGURATION_CODE.test(file)) return undefined;
  if (isFound && (isCode(file) || DOCUMENT.test(file))) return undefined;
  const packaged = Math.max(...[...PACKAGE_FOLDERS].map((folder) => names.lastIndexOf(folder)));
  const namings = [fileNaming(file), ...names.slice(packaged + 1).map(folderNaming)];
  return namings.includes("secret") ? "secret" : namings.find((naming) => naming !== undefined);
}

// `.aws-docs` and `.azure-pipelines` are other folders than `.aws` and `.azure`. A copy such as `.aws.bak` or `.aws-old` holds the same logins.
const OTHER_FOLDER = "[a-z0-9]|-(?!bak|backup|copy|old)";
const CREDENTIAL_FOLDER = new RegExp(String.raw`^\.(?:ssh|gnupg|1password|aws|azure)(?!${OTHER_FOLDER})`, "u");
const CREDENTIAL_FOLDERS: ReadonlySet<string> = new Set([".ssh", ".gnupg", ".1password", ".aws", ".azure"]);
const NAMES_OTHER_FOLDER = new RegExp(`^(?:${OTHER_FOLDER})`, "u");

export function namesOtherFolder(folder: string, following: string): boolean {
  return CREDENTIAL_FOLDERS.has(folder) && NAMES_OTHER_FOLDER.test(following);
}

export function credentialFolder(path: string): string | undefined {
  return path.toLowerCase().replaceAll("\\", "/").split("/").map((name) => CREDENTIAL_FOLDER.exec(name)?.[0]).find((name) => name !== undefined);
}
