import type { Dirent } from "node:fs";
import { readdir, readFile, stat } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import { configFileValues, isConfigFile, isConfigTemplate } from "./config-values.ts";
import { expandHome } from "./paths.ts";
import { SECRET_VARIABLES_ENV } from "./secret-env.ts";
import { declaredSecretNames, envFileTexts, envFileValues, netrcValues, npmrcValues, storeFileValues, type EnvFileOptions, type HiddenValue } from "./secret-values.ts";
import { hasGlobWildcard, isEnvTemplateFileSegment, isProtectedEnvFileSegment } from "./sensitive-paths.ts";
import { TERRAFORM_STATE_FILE, terraformStateValues } from "./terraform-state.ts";

export const MAX_ENV_FILE_FOLDERS = 2000;
export const MAX_ENV_FILES = 64;
const MAX_STATE_FILES = 128;
export const MAX_ENV_FILE_BYTES = 256 * 1024;
export const MAX_STORE_FILE_BYTES = 4 * 1024 * 1024;
const MAX_PROJECTS = 8;

const PASSED_FOLDERS: ReadonlySet<string> = new Set([
  "node_modules", ".git", "dist", "build", "out", "target", "vendor", "coverage", ".next", ".nuxt", ".venv", "venv", "__pycache__", ".cache", ".terraform",
]);

type ValueReader = (text: string, options: EnvFileOptions) => readonly HiddenValue[];
const TOKEN_FILES: ReadonlyMap<string, ValueReader> = new Map<string, ValueReader>([[".npmrc", npmrcValues], [".netrc", netrcValues], [".pypirc", envFileValues], [".envrc", envFileValues]]);

export const MAX_STORE_FOLDER_FILES = 32;
// The files in which Pi, git, the cloud and registry tools and other coding agents keep a login as text, each below the home folder.
const PI_AGENT_STORES: readonly string[] = ["auth.json", "mcp-auth.json", "mcp.json", "models.json", "litellm.json"];
const PI_AGENT_FOLDER_ENV = "PI_CODING_AGENT_DIR";
const HOME_STORES: readonly string[] = [
  ...PI_AGENT_STORES.map((name) => `.pi/agent/${name}`), ".codex/auth.json", ".claude.json",
  ".aws/credentials", ".config/gcloud/application_default_credentials.json", ".azure/msal_token_cache.json", ".config/gh/hosts.yml", ".git-credentials", ".config/git/credentials",
  ".docker/config.json", ".kube/config", ".config/helm/registry/config.json", ".terraform.d/credentials.tfrc.json", ".terraformrc", ".pulumi/credentials.json",
  ".cargo/credentials.toml", ".cargo/credentials", ".gradle/gradle.properties", ".m2/settings.xml", ".vault-token", ".my.cnf", ".boto", ".s3cfg", ".config/doctl/config.yaml", ".fly/config.yml",
  ".config/rclone/rclone.conf",
];
// ssh keeps a public key in `NAME.pub`, and the hosts and keys it accepts in `known_hosts`, `authorized_keys` and `config`.
const NO_PUBLIC_SSH_FILE = /^(?!known_hosts|authorized_keys|config$)(?!.*\.pub$)/u;
const HOME_STORE_FOLDERS: readonly (readonly [folder: string, files: RegExp])[] = [[".ssh", NO_PUBLIC_SSH_FILE], [".aws/sso/cache", /\.json$/u], [".aws/cli/cache", /\.json$/u]];
const PROJECT_STORES: readonly string[] = [".pi/mcp.json"];
const MAX_KEY_FILES = 64;
export const MAX_CONFIG_FILES = 512;
// The names that ssh-keygen, openssl, Rails, Google Cloud, Firebase and Kubernetes projects give a file with a key or a login.
const PROJECT_KEY_FILES: readonly RegExp[] = [
  /\.(?:pem|key|p8|pk8)$/iu,
  /^id_(?:rsa|dsa|ecdsa|ed25519)(?!.*\.pub$)/iu,
  /^(?:.*[-_.])?(?:service[-_]?account|adminsdk|credentials?)(?:[-_.].*)?\.json$/iu,
  /^(?:.*[-_.])?client[-_]secrets?(?:[-_.].*)?\.json$/iu,
  /^secrets?\.(?:json|ya?ml|toml)$/iu,
];

export interface EnvFiles {
  readonly files: readonly string[];
  readonly templates: readonly string[];
  readonly states: readonly string[];
  readonly keys: readonly string[];
  readonly configs: readonly string[];
  readonly configTemplates: readonly string[];
}

export interface SecretFileOptions {
  readonly homeDir?: string;
  readonly storeFiles?: readonly string[];
}

export interface ProtectedPathRule {
  readonly pattern: string;
  readonly source?: { readonly kind?: string };
}

export function policyStoreFiles(rules: readonly ProtectedPathRule[], homeDir: string): readonly string[] {
  return rules
    .filter(({ pattern, source }) => source?.kind !== "builtin" && !hasGlobWildcard(pattern) && !pattern.includes("{"))
    .map(({ pattern }) => expandHome(pattern, homeDir))
    .filter((file) => isAbsolute(file));
}

interface ReadEnvFile {
  readonly stamp: string;
  readonly texts: readonly string[];
  readonly values: readonly HiddenValue[];
}

const readByProject = new Map<string, ReadonlyMap<string, ReadEnvFile>>();

export async function envFilesOf(projectFolder: string): Promise<EnvFiles> {
  const files: string[] = [];
  const templates: string[] = [];
  const states: string[] = [];
  const backends: string[] = [];
  const keys: string[] = [];
  const configs: string[] = [];
  const configTemplates: string[] = [];
  const sort = (folder: string, entries: readonly Dirent[]): string[] => {
    const below: string[] = [];
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!PASSED_FOLDERS.has(entry.name)) below.push(join(folder, entry.name));
        else if (entry.name === ".terraform") backends.push(join(folder, entry.name, "terraform.tfstate"));
      } else if (isProtectedEnvFileSegment(entry.name) || TOKEN_FILES.has(entry.name)) {
        files.push(join(folder, entry.name));
      } else if (isEnvTemplateFileSegment(entry.name)) {
        templates.push(join(folder, entry.name));
      } else if (TERRAFORM_STATE_FILE.test(entry.name)) {
        states.push(join(folder, entry.name));
      } else if (PROJECT_KEY_FILES.some((pattern) => pattern.test(entry.name))) {
        keys.push(join(folder, entry.name));
      } else if (isConfigFile(entry.name)) {
        (isConfigTemplate(entry.name) ? configTemplates : configs).push(join(folder, entry.name));
      }
    }
    return below;
  };
  const list = async (folder: string): Promise<readonly Dirent[]> => readdir(folder, { withFileTypes: true }).catch((): Dirent[] => []);

  let opened = 0;
  for (let level = [projectFolder]; level.length > 0 && opened < MAX_ENV_FILE_FOLDERS;) {
    const batch = level.slice(0, MAX_ENV_FILE_FOLDERS - opened);
    opened += batch.length;
    const listings = await Promise.all(batch.map(async (folder) => ({ folder, entries: await list(folder) })));
    level = listings.flatMap(({ folder, entries }) => sort(folder, entries));
  }
  for (const folder of await foldersUpToRepository(projectFolder)) sort(folder, await list(folder));
  return {
    files: files.slice(0, MAX_ENV_FILES),
    templates: templates.slice(0, MAX_ENV_FILES),
    states: [...states.slice(0, MAX_STATE_FILES), ...backends.slice(0, MAX_STATE_FILES)],
    keys: keys.slice(0, MAX_KEY_FILES),
    configs: configs.slice(0, MAX_CONFIG_FILES),
    configTemplates: configTemplates.slice(0, MAX_ENV_FILES),
  };
}

// git marks the top folder of a repository with an entry named `.git`: a folder, or a file in a linked worktree.
async function foldersUpToRepository(projectFolder: string): Promise<readonly string[]> {
  const above: string[] = [];
  for (let folder = projectFolder; ;) {
    if (await stat(join(folder, ".git")).then(() => true, () => false)) return above;
    const parent = dirname(folder);
    if (parent === folder) return [];
    above.push(parent);
    folder = parent;
  }
}

async function storeFilesOf(projectFolder: string, homeDir: string | undefined, named: readonly string[], agentFolder = ""): Promise<readonly string[]> {
  const inAgentFolder = agentFolder === "" ? [] : PI_AGENT_STORES.map((name) => resolve(projectFolder, agentFolder, name));
  const inHome = homeDir === undefined ? [] : HOME_STORES.map((name) => join(homeDir, name));
  const inFolders = homeDir === undefined ? [] : await Promise.all(HOME_STORE_FOLDERS.map(async ([name, files]) => {
    const folder = join(homeDir, name);
    const entries = await readdir(folder, { withFileTypes: true }).catch((): Dirent[] => []);
    // Keep the capped selection independent of the host's locale.
    return entries.filter((entry) => !entry.isDirectory() && files.test(entry.name))
      .map((entry) => join(folder, entry.name))
      .sort((a, b) => a < b ? -1 : Number(a > b))
      .slice(0, MAX_STORE_FOLDER_FILES);
  }));
  return [...new Set([...PROJECT_STORES.map((name) => join(projectFolder, name)), ...named.slice(0, MAX_STORE_FOLDER_FILES), ...inAgentFolder, ...inHome, ...inFolders.flat()])];
}

function shownPath(file: string, projectFolder: string, homeDir: string | undefined): string {
  const below = (folder: string): string | undefined => {
    const path = relative(folder, file);
    return path !== "" && !path.startsWith("..") && !isAbsolute(path) ? path.split(sep).join("/") : undefined;
  };
  const inProject = below(projectFolder);
  const inHome = homeDir === undefined ? undefined : below(homeDir);
  return (inProject ?? (inHome === undefined ? file : `~/${inHome}`)).replace(/[\0-\u001f\u007f]/gu, "?");
}

async function readTemplates(
  templates: readonly string[],
  textsOf: (text: string) => readonly string[],
  known: ReadonlyMap<string, ReadEnvFile> | undefined,
  read: Map<string, ReadEnvFile>,
): Promise<{ templateStamps: readonly string[]; templateValues: ReadonlySet<string> }> {
  const templateStamps: string[] = [];
  const templateValues = new Set<string>();
  for (const file of templates) {
    const entry = await readEnvFile(file, "", known?.get(file), (text) => ({ texts: textsOf(text), values: [] }));
    if (!entry) continue;
    read.set(file, entry);
    templateStamps.push(`${file}:${entry.stamp}`);
    for (const text of entry.texts) templateValues.add(text);
  }
  return { templateStamps, templateValues };
}

export async function projectFileValues(
  projectFolder: string,
  environment: Readonly<Record<string, string | undefined>>,
  { homeDir, storeFiles = [] }: SecretFileOptions = {},
): Promise<readonly HiddenValue[]> {
  const declaredText = environment[SECRET_VARIABLES_ENV] ?? "";
  const declared = declaredSecretNames(environment);
  const known = readByProject.get(projectFolder);
  const read = new Map<string, ReadEnvFile>();
  const { files, templates, states, keys, configs, configTemplates } = await envFilesOf(projectFolder);
  const { templateStamps, templateValues } = await readTemplates(templates, envFileTexts, known, read);
  const { templateStamps: configStamps, templateValues: configTexts } = await readTemplates(configTemplates, (text) => [text], known, read);

  const values: HiddenValue[] = [];
  const dependsOn = `${declaredText}\n${templateStamps.join("\n")}`;
  const inHome = homeDir === undefined ? [] : [...TOKEN_FILES.keys()].map((name) => join(homeDir, name)).filter((file) => !files.includes(file));
  for (const file of [...files, ...inHome]) {
    const shown = inHome.includes(file) ? `~/${basename(file)}` : relative(projectFolder, file).split(sep).join("/");
    const options: EnvFileOptions = { source: shown.replace(/[\0-\u001f\u007f]/gu, "?"), folder: dirname(file), declared, templateValues };
    const reader = TOKEN_FILES.get(basename(file)) ?? envFileValues;
    const entry = await readEnvFile(file, dependsOn, known?.get(file), (text) => ({ texts: [], values: reader(text, options) }));
    if (!entry) continue;
    read.set(file, entry);
    values.push(...entry.values);
  }

  const homeStores = await storeFilesOf(projectFolder, homeDir, storeFiles, environment[PI_AGENT_FOLDER_ENV]);
  const stores = [...new Set([...homeStores, ...keys])].filter((file) => !read.has(file));
  const inProject = new Set([...PROJECT_STORES.map((name) => join(projectFolder, name)), ...keys.filter((file) => !homeStores.includes(file))]);
  const stateFiles = new Set(states);
  const storeEntries = await Promise.all([...stateFiles, ...stores.filter((file) => !stateFiles.has(file))].map(async (file) => {
    const options = { source: shownPath(file, projectFolder, homeDir), folder: dirname(file), declared };
    const reader = stateFiles.has(file) ? terraformStateValues : storeFileValues;
    const entry = await readEnvFile(file, declaredText, known?.get(file), (text) => ({ texts: [], values: reader(text, options) }), inProject.has(file) ? MAX_ENV_FILE_BYTES : MAX_STORE_FILE_BYTES);
    return { file, entry };
  }));
  for (const { file, entry } of storeEntries) {
    if (!entry) continue;
    read.set(file, entry);
    values.push(...entry.values);
  }

  const isTemplateValue = (_name: string, value: string): boolean => templateValues.has(value) || [...configTexts].some((text) => text.includes(value));
  const configsDependOn = `${dependsOn}\n${configStamps.join("\n")}`;
  const configEntries = await Promise.all(configs.filter((file) => !read.has(file)).map(async (file) => {
    const options = { source: shownPath(file, projectFolder, homeDir), folder: dirname(file), declared, isPlain: isTemplateValue };
    return { file, entry: await readEnvFile(file, configsDependOn, known?.get(file), (text) => ({ texts: [], values: configFileValues(text, options) })) };
  }));
  for (const { file, entry } of configEntries) {
    if (!entry) continue;
    read.set(file, entry);
    values.push(...entry.values);
  }

  if (readByProject.size >= MAX_PROJECTS && !readByProject.has(projectFolder)) readByProject.clear();
  readByProject.set(projectFolder, read);
  return values;
}

async function readEnvFile(
  file: string,
  dependsOn: string,
  known: ReadEnvFile | undefined,
  parse: (text: string) => Pick<ReadEnvFile, "texts" | "values">,
  maxBytes = MAX_ENV_FILE_BYTES,
): Promise<ReadEnvFile | undefined> {
  try {
    const info = await stat(file);
    if (!info.isFile() || info.size > maxBytes) return undefined;
    const stamp = `${info.mtimeMs}:${info.size}:${dependsOn}`;
    return known?.stamp === stamp ? known : { stamp, ...parse(await readFile(file, "utf8")) };
  } catch {
    return undefined;
  }
}
