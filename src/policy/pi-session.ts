import { readFile, readdir, stat } from "node:fs/promises";
import { basename, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { extractCommandWords, quoteCommandToken } from "./commands.ts";
import type { InterpreterScriptExecution } from "./interpreter-scripts.ts";
import { isPi, localExtensions } from "./pi-call.ts";
import { expandGlob } from "./shell-target-facts.ts";

const MAX_EXTENSION_FILES = 500;

function localPath(source: string): readonly string[] {
  if (!source.startsWith("file://")) return [source];
  try {
    return [fileURLToPath(source)];
  } catch {
    return [];
  }
}

export function piExtensions(command: string): readonly InterpreterScriptExecution[] {
  return extractCommandWords(command).segments.filter(({ commandName }) => isPi(basename(commandName ?? ""))).flatMap((segment) => {
    const sources = new Set(localExtensions(segment.effectiveWords.slice(1).map(({ value }) => value)));
    return [...sources].flatMap(localPath).map((rawPath) => ({
      segmentId: segment.segmentId,
      rawPath,
      invocation: segment.argv.map(quoteCommandToken).join(" "),
      language: "javascript" as const,
    }));
  });
}

const RESOURCE_KINDS = ["extensions", "skills", "prompts", "themes"] as const;

// Pi loads a folder that `-e` names by the `pi` part of its package.json, by its `extensions` folder, or as one module.
export async function extensionFiles(source: string, path: string): Promise<readonly string[]> {
  if (!(await isFolder(path))) return [source];
  const files = await extensionsIn(path);
  return [...new Set(files)].slice(0, MAX_EXTENSION_FILES).map((file) => join(source, relative(path, file)));
}

async function extensionsIn(path: string): Promise<readonly string[]> {
  const { pi } = await packageOf(path);
  if (RESOURCE_KINDS.some((kind) => Array.isArray(pi[kind]))) return declaredFiles(path, textsOf(pi.extensions));
  const resourceFolders = await existing(RESOURCE_KINDS.map((kind) => join(path, kind)));
  return resourceFolders.length > 0 ? filesInExtensionFolder(join(path, "extensions")) : moduleFiles(path);
}

async function declaredFiles(folder: string, entries: readonly string[]): Promise<readonly string[]> {
  const files: string[] = [];
  for (const entry of entries.filter((name) => !/^[!+-]/u.test(name))) {
    const paths = /[*?]/u.test(entry) ? await expandGlob(entry, folder, MAX_EXTENSION_FILES) : [entry];
    for (const path of await existing(paths.map((name) => resolve(folder, name)))) {
      files.push(...await isFolder(path) ? await filesInExtensionFolder(path) : [path]);
    }
  }
  return files;
}

async function filesInExtensionFolder(folder: string): Promise<readonly string[]> {
  const own = await entryFiles(folder);
  if (own.length > 0) return own;
  const files: string[] = [];
  for (const name of await namesIn(folder)) {
    const path = join(folder, name);
    if (await isFolder(path)) files.push(...await entryFiles(path));
    else if (/\.[jt]s$/u.test(name)) files.push(path);
  }
  return files;
}

async function entryFiles(folder: string): Promise<readonly string[]> {
  const declared = await existing(textsOf((await packageOf(folder)).pi.extensions).map((entry) => resolve(folder, entry)));
  if (declared.length === 0) return (await existing(["index.ts", "index.js"].map((name) => join(folder, name)))).slice(0, 1);
  return (await Promise.all(declared.map(async (path) => await isFolder(path) ? moduleFiles(path) : [path]))).flat();
}

async function moduleFiles(folder: string): Promise<readonly string[]> {
  const { main } = await packageOf(folder);
  return existing([...(typeof main === "string" ? [main] : []), ...["ts", "js", "mjs", "cjs", "mts", "cts"].map((extension) => `index.${extension}`)].map((name) => resolve(folder, name)));
}

type Settings = Readonly<Record<string, unknown>>;

function settingsOf(value: unknown): Settings {
  return typeof value === "object" && value !== null ? value as Settings : {};
}

function textsOf(value: unknown): readonly string[] {
  return Array.isArray(value) ? value.filter((entry) => typeof entry === "string") : [];
}

async function readSettings(file: string): Promise<Settings> {
  try {
    return settingsOf(JSON.parse((await readFile(file, "utf8")).replace(/^\uFEFF/u, "")));
  } catch {
    return {};
  }
}

async function packageOf(folder: string): Promise<{ readonly main: unknown; readonly pi: Settings }> {
  const { main, pi } = await readSettings(join(folder, "package.json"));
  return { main, pi: settingsOf(pi) };
}

async function namesIn(folder: string): Promise<readonly string[]> {
  return (await readdir(folder).catch((): string[] => [])).filter((name) => !name.startsWith(".") && name !== "node_modules");
}

async function isFolder(path: string): Promise<boolean> {
  return stat(path).then((found) => found.isDirectory(), () => false);
}

async function existing(paths: readonly string[]): Promise<readonly string[]> {
  const found = await Promise.all(paths.map((path) => stat(path).then(() => true, () => false)));
  return paths.filter((_path, index) => found[index]);
}
