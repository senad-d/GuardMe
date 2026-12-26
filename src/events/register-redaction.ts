import { homedir } from "node:os";

import type { ExtensionAPI, ToolResultEventResult } from "@earendil-works/pi-coding-agent";

import { policyStoreFiles, projectFileValues } from "../policy/secret-files.ts";
import { hiddenMarkersIn, hiddenValues, valueHider, type HiddenText, type HiddenValue } from "../policy/secret-values.ts";
import { takeEnvironmentListing } from "./environment-listings.ts";
import { getGuardMeSessionState } from "./session-store.ts";

export interface ShownToolResult {
  readonly content: ToolResultEventResult["content"];
  readonly details?: unknown;
  readonly structuredContent?: ToolResultEventResult["structuredContent"];
}

type Environment = Readonly<Record<string, string | undefined>>;

const UNCHECKED_RESULT = "GuardMe could not check this tool result for secret values, so it is hidden.";
const unchecked = (): ToolResultEventResult => ({ content: [{ type: "text", text: UNCHECKED_RESULT }], details: {}, isError: true });

export function registerRedaction(pi: ExtensionAPI): void {
  pi.on("tool_result", (event, ctx) => hideShownValues(event, { ...sessionSources(ctx.cwd), everyValue: takeEnvironmentListing(event.toolCallId) }));
}

function sessionSources(projectFolder: string): ShownValueSources {
  const state = getGuardMeSessionState();
  const homeDir = state?.homeDir ?? homedir();
  const policy = state?.config?.config;
  return { projectFolder, homeDir, storeFiles: policyStoreFiles([...(policy?.zeroAccessPaths ?? []), ...(policy?.protectedCredentialPaths ?? [])], homeDir) };
}

export async function markersShownFor(text: string, projectFolder: string): Promise<readonly string[]> {
  const written = hiddenMarkersIn(text);
  const result = await hideShownValues({ content: [{ type: "text", text }] }, sessionSources(projectFolder));
  const shown = result?.content?.flatMap((part) => (part.type === "text" ? hiddenMarkersIn(part.text) : [])) ?? [];
  const count = (markers: readonly string[], marker: string): number => markers.filter((other) => other === marker).length;
  return shown.filter((marker) => count(shown, marker) > count(written, marker));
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
    const hide = valueHider(values);
    const content = hideIn(result.content ?? [], hide, names) as NonNullable<ToolResultEventResult["content"]>;
    const details = hideIn(result.details, hide, names);
    const structuredContent = hideIn(result.structuredContent, hide, names) as ToolResultEventResult["structuredContent"];
    if (names.size === 0) return undefined;
    return { content, ...(details === undefined ? {} : { details }), ...(structuredContent === undefined ? {} : { structuredContent }) };
  } catch {
    return unchecked();
  }
}

function hideIn(value: unknown, hide: (text: string) => HiddenText, names: Set<string>): unknown {
  if (typeof value === "string") {
    const hidden = hide(value);
    for (const name of hidden.names) names.add(name);
    return hidden.text;
  }
  if (Array.isArray(value)) return value.map((item) => hideIn(item, hide, names));
  if (!isPlainObject(value) || value.type === "image") return value;
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [hideIn(key, hide, names), hideIn(item, hide, names)]));
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}
