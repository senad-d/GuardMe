import { homedir } from "node:os";

import type { ExtensionAPI, ToolResultEventResult } from "@earendil-works/pi-coding-agent";

import { policyStoreFiles, projectFileValues } from "../policy/secret-files.ts";
import { hiddenValues, hideValues, type HiddenValue } from "../policy/secret-values.ts";
import { takeEnvironmentListing } from "./environment-listings.ts";
import { getGuardMeSessionState } from "./session-store.ts";

export interface ShownToolResult {
  readonly content: ToolResultEventResult["content"];
  readonly details?: unknown;
  readonly structuredContent?: ToolResultEventResult["structuredContent"];
}

type Environment = Readonly<Record<string, string | undefined>>;

const UNCHECKED_RESULT = "GuardMe could not check this tool result for secret values, so it is hidden.";
const unchecked = (): ToolResultEventResult => ({ content: [{ type: "text", text: UNCHECKED_RESULT }], isError: true });

export function registerRedaction(pi: ExtensionAPI): void {
  pi.on("tool_result", (event, ctx) => {
    const state = getGuardMeSessionState();
    const homeDir = state?.homeDir ?? homedir();
    const policy = state?.config?.config;
    return hideShownValues(event, {
      projectFolder: ctx.cwd,
      homeDir,
      storeFiles: policyStoreFiles([...(policy?.zeroAccessPaths ?? []), ...(policy?.protectedCredentialPaths ?? [])], homeDir),
      everyValue: takeEnvironmentListing(event.toolCallId),
    });
  });
}

export interface ShownValueSources {
  readonly projectFolder?: string;
  readonly homeDir?: string;
  readonly storeFiles?: readonly string[];
  readonly environment?: Environment;
  readonly everyValue?: boolean;
}

export async function hideShownValues(
  result: ShownToolResult,
  { projectFolder, homeDir, storeFiles, environment = process.env, everyValue = false }: ShownValueSources,
): Promise<ToolResultEventResult | undefined> {
  if (getGuardMeSessionState()?.enabled === false) return undefined;
  try {
    const fileValues = projectFolder === undefined ? [] : await projectFileValues(projectFolder, environment, { homeDir, ...(storeFiles ? { storeFiles } : {}) });
    return hideSecretValues(result, environment, fileValues, everyValue);
  } catch {
    return unchecked();
  }
}

export function hideSecretValues(
  result: ShownToolResult,
  environment: Environment = process.env,
  fileValues: readonly HiddenValue[] = [],
  everyValue = false,
): ToolResultEventResult | undefined {
  if (getGuardMeSessionState()?.enabled === false) return undefined;
  try {
    const values = [...hiddenValues(environment, { everyValue }), ...fileValues];
    if (values.length === 0) return undefined;
    const names = new Set<string>();
    const content = hideIn(result.content ?? [], values, names) as NonNullable<ToolResultEventResult["content"]>;
    const details = hideIn(result.details, values, names);
    const structuredContent = hideIn(result.structuredContent, values, names) as ToolResultEventResult["structuredContent"];
    if (names.size === 0) return undefined;
    return { content, ...(details === undefined ? {} : { details }), ...(structuredContent === undefined ? {} : { structuredContent }) };
  } catch {
    return unchecked();
  }
}

function hideIn(value: unknown, values: readonly HiddenValue[], names: Set<string>): unknown {
  if (typeof value === "string") {
    const hidden = hideValues(value, values);
    for (const name of hidden.names) names.add(name);
    return hidden.text;
  }
  if (Array.isArray(value)) return value.map((item) => hideIn(item, values, names));
  if (!isPlainObject(value) || value.type === "image") return value;
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [hideIn(key, values, names), hideIn(item, values, names)]));
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}
