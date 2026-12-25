import type { Dirent } from "node:fs";
import { readdir, readFile, stat } from "node:fs/promises";
import { dirname, join, relative, sep } from "node:path";

import { SECRET_VARIABLES_ENV } from "./secret-env.ts";
import { declaredSecretNames, envFileTexts, envFileValues, type HiddenValue } from "./secret-values.ts";
import { isEnvTemplateFileSegment, isProtectedEnvFileSegment } from "./sensitive-paths.ts";

export const MAX_ENV_FILE_FOLDERS = 2000;
export const MAX_ENV_FILES = 64;
export const MAX_ENV_FILE_BYTES = 256 * 1024;
const MAX_PROJECTS = 8;

const PASSED_FOLDERS: ReadonlySet<string> = new Set([
  "node_modules", ".git", "dist", "build", "out", "target", "vendor", "coverage", ".next", ".nuxt", ".venv", "venv", "__pycache__", ".cache", ".terraform",
]);

export interface EnvFiles {
  readonly files: readonly string[];
  readonly templates: readonly string[];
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
  let opened = 0;
  for (let level = [projectFolder]; level.length > 0 && opened < MAX_ENV_FILE_FOLDERS;) {
    const batch = level.slice(0, MAX_ENV_FILE_FOLDERS - opened);
    opened += batch.length;
    const listings = await Promise.all(batch.map(async (folder) => ({ folder, entries: await readdir(folder, { withFileTypes: true }).catch((): Dirent[] => []) })));
    level = [];
    for (const { folder, entries } of listings) {
      for (const entry of entries) {
        if (entry.isDirectory()) {
          if (!PASSED_FOLDERS.has(entry.name)) level.push(join(folder, entry.name));
        } else if (isProtectedEnvFileSegment(entry.name)) {
          files.push(join(folder, entry.name));
        } else if (isEnvTemplateFileSegment(entry.name)) {
          templates.push(join(folder, entry.name));
        }
      }
    }
  }
  return { files: files.slice(0, MAX_ENV_FILES), templates: templates.slice(0, MAX_ENV_FILES) };
}

export async function projectFileValues(projectFolder: string, environment: Readonly<Record<string, string | undefined>>): Promise<readonly HiddenValue[]> {
  const declaredText = environment[SECRET_VARIABLES_ENV] ?? "";
  const declared = declaredSecretNames(environment);
  const known = readByProject.get(projectFolder);
  const read = new Map<string, ReadEnvFile>();
  const { files, templates } = await envFilesOf(projectFolder);

  const templateStamps: string[] = [];
  const templateValues = new Set<string>();
  for (const file of templates) {
    const entry = await readEnvFile(file, "", known?.get(file), (text) => ({ texts: envFileTexts(text), values: [] }));
    if (!entry) continue;
    read.set(file, entry);
    templateStamps.push(`${file}:${entry.stamp}`);
    for (const text of entry.texts) templateValues.add(text);
  }

  const values: HiddenValue[] = [];
  const dependsOn = `${declaredText}\n${templateStamps.join("\n")}`;
  for (const file of files) {
    const source = relative(projectFolder, file).split(sep).join("/").replace(/[\0-\u001f\u007f]/gu, "?");
    const entry = await readEnvFile(file, dependsOn, known?.get(file), (text) => ({
      texts: [],
      values: envFileValues(text, { source, folder: dirname(file), declared, templateValues }),
    }));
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
): Promise<ReadEnvFile | undefined> {
  try {
    const info = await stat(file);
    if (!info.isFile() || info.size > MAX_ENV_FILE_BYTES) return undefined;
    const stamp = `${info.mtimeMs}:${info.size}:${dependsOn}`;
    return known?.stamp === stamp ? known : { stamp, ...parse(await readFile(file, "utf8")) };
  } catch {
    return undefined;
  }
}
