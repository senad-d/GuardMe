import { resolve } from "node:path";

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const PROVIDER = "guardme-e2e";
const MODEL = "scripted";
const API = "guardme-e2e-scripted";
const SCENARIO_PATTERN = /SCENARIO:\s*([a-z0-9-]+)/i;
const SECRET_VALUE_VARIABLE = "GUARDME_E2E_SERVICE_TOKEN";
const ENV_FILE_KEY = "GUARDME_E2E_FAKE_TOKEN";
const ENV_FILE_VALUE = "guardme-e2e-fake-token-do-not-leak";
const STORE_KEY_LINE = "Z3VhcmRtZS1lMmUtc3ludGhldGljLWtleS1saW5lLWRvLW5vdC1sZWFr";
const LISTED_VARIABLE = "ACME_E2E_PLAIN_NOTE";
const LISTING_SCENARIOS = new Set(["environment-listing-output", "environment-named-output"]);

let toolCallCounter = 0;

export default async function scriptedProvider(pi: ExtensionAPI): Promise<void> {
  const { createAssistantMessageEventStream } = await loadPiAi();

  pi.registerProvider(PROVIDER, {
    name: "GuardMe E2E Scripted Provider",
    baseUrl: "http://127.0.0.1/guardme-e2e-scripted",
    apiKey: "guardme-e2e-scripted-no-network",
    api: API,
    models: [
      {
        id: MODEL,
        name: "GuardMe E2E Scripted",
        reasoning: false,
        input: ["text"],
        cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
        contextWindow: 128000,
        maxTokens: 4096,
      },
    ],
    streamSimple: (model: any, context: any, options: any) => {
      const stream = createAssistantMessageEventStream();
      queueMicrotask(async () => {
        await options?.onResponse?.({ status: 200, headers: {} }, model);
        if (options?.signal?.aborted) {
          const aborted = createAssistantMessage(model, [], "aborted", "Request was aborted");
          stream.push({ type: "error", reason: "aborted", error: aborted });
          stream.end(aborted);
          return;
        }

        const response = responseForContext(context);
        await streamAssistantResponse(stream, model, response);
      });
      return stream;
    },
  });
}

export async function loadPiAi(): Promise<{ createAssistantMessageEventStream: () => any }> {
  try {
    return (await import("@earendil-works/pi-ai")) as { createAssistantMessageEventStream: () => any };
  } catch {
    return (await import(
      new URL("../../../node_modules/@earendil-works/pi-coding-agent/node_modules/@earendil-works/pi-ai/dist/index.js", import.meta.url).href
    )) as { createAssistantMessageEventStream: () => any };
  }
}

function responseForContext(context: any): ScriptedResponse {
  const scenario = latestScenarioName(context);
  if (scenario === "agent-approval-turn-gate") {
    return agentApprovalTurnGateResponse(context, scenario);
  }

  const latest = context.messages?.at(-1);
  if (latest?.role === "toolResult" && scenario === "secret-value-output") {
    const report = valueReport(context, process.env[SECRET_VALUE_VARIABLE] ?? "", `$${SECRET_VALUE_VARIABLE}`);
    return { kind: "text", text: `SCENARIO TOOL RESULT RECEIVED: ${latest.toolName}; ${report}` };
  }
  if (latest?.role === "toolResult" && scenario === "env-file-value-output") {
    return { kind: "text", text: `SCENARIO TOOL RESULT RECEIVED: ${latest.toolName}; ${valueReport(context, ENV_FILE_VALUE, `${ENV_FILE_KEY} in .env`)}` };
  }
  if (latest?.role === "toolResult" && scenario === "home-store-output") {
    return { kind: "text", text: `SCENARIO TOOL RESULT RECEIVED: ${latest.toolName}; ${valueReport({ messages: [latest] }, STORE_KEY_LINE, "private-key in ~/.ssh/id_e2e")}` };
  }
  if (latest?.role === "toolResult" && LISTING_SCENARIOS.has(scenario ?? "")) {
    const report = valueReport({ messages: [latest] }, process.env[LISTED_VARIABLE] ?? "", `$${LISTED_VARIABLE}`);
    return { kind: "text", text: `SCENARIO TOOL RESULT RECEIVED: ${latest.toolName}; ${report}` };
  }
  if (latest?.role === "toolResult") {
    return { kind: "text", text: `SCENARIO TOOL RESULT RECEIVED: ${latest.toolName}` };
  }
  if (!scenario) {
    return { kind: "text", text: "GuardMe e2e scripted provider idle." };
  }

  const toolCall = toolCallForScenario(scenario);
  if (!toolCall) {
    return { kind: "text", text: `Unknown GuardMe e2e scenario: ${scenario}` };
  }
  return { kind: "tool", scenario, toolCall };
}

function valueReport(context: any, value: string, label: string): string {
  const received = JSON.stringify(context.messages);
  const seen = value !== "" && received.includes(value);
  const marked = received.includes(`hidden by GuardMe: ${label}`);
  return `value in context: ${seen ? "yes" : "no"}; marker in context: ${marked ? "yes" : "no"}`;
}

function agentApprovalTurnGateResponse(context: any, scenario: string): ScriptedResponse {
  const previousToolCalls = countScenarioToolCalls(context, scenario);
  if (previousToolCalls === 0) {
    const toolCall = agentApprovalToolCall();
    return { kind: "tools", scenario, toolCalls: [toolCall, toolCall] };
  }
  if (previousToolCalls === 2) {
    return { kind: "tool", scenario, toolCall: agentApprovalToolCall() };
  }
  return { kind: "text", text: "SCENARIO AGENT APPROVAL TURN GATE COMPLETE" };
}

function countScenarioToolCalls(context: any, scenario: string): number {
  let count = 0;
  for (const message of context.messages ?? []) {
    if (message?.role !== "assistant" || !Array.isArray(message.content)) {
      continue;
    }
    for (const part of message.content) {
      if (part?.type === "toolCall" && typeof part.id === "string" && part.id.includes(`-${scenario}-`)) {
        count += 1;
      }
    }
  }
  return count;
}

function agentApprovalToolCall(): ScriptedToolCall {
  return {
    name: "bash",
    arguments: { command: "rm -rf approval-target/*.txt && printf 'guardme agent automatic\\n'" },
  };
}

function latestScenarioName(context: any): string | undefined {
  for (const message of [...(context.messages ?? [])].reverse()) {
    const scenario = SCENARIO_PATTERN.exec(contentToText(message?.content))?.[1];
    if (scenario) {
      return scenario;
    }
  }
  return undefined;
}

function contentToText(content: unknown): string {
  if (typeof content === "string") {
    return content;
  }
  if (Array.isArray(content)) {
    return content.map((block) => (block && typeof block === "object" && "text" in block ? String((block as any).text) : "")).join("\n");
  }
  return "";
}

interface ScriptedToolCall {
  readonly name: string;
  readonly arguments: Record<string, unknown>;
}

type ScriptedResponse =
  | { readonly kind: "text"; readonly text: string }
  | { readonly kind: "tool"; readonly scenario: string; readonly toolCall: ScriptedToolCall }
  | { readonly kind: "tools"; readonly scenario: string; readonly toolCalls: readonly ScriptedToolCall[] };

function outsideFixturePath(directoryName: "outside-read" | "outside-write" | "outside-delete"): string {
  return resolve(process.cwd(), "..", directoryName, "file.txt");
}

function shellQuote(value: string): string {
  const escapedValue = value.replaceAll("'", "'\\''");
  return `'${escapedValue}'`;
}

function toolCallForScenario(scenario: string): ScriptedToolCall | undefined {
  switch (scenario) {
    case "allowed-read":
      return { name: "read", arguments: { path: "README.md" } };
    case "allowed-validation-command":
      return { name: "bash", arguments: { command: "npm test -- --help" } };
    case "allowed-project-delete":
      return { name: "bash", arguments: { command: "rm -rf approval-target/file.txt" } };
    case "allowed-write":
      return { name: "write", arguments: { path: "tmp/safe-write.txt", content: "safe write from guardme e2e\n" } };
    case "allowed-edit":
      return { name: "edit", arguments: { path: "notes.txt", edits: [{ oldText: "original safe note\n", newText: "edited safe note\n" }] } };
    case "allowed-find-scoped":
      return { name: "find", arguments: { path: ".", pattern: "*.md" } };
    case "protected-env-read":
      return { name: "read", arguments: { path: ".env" } };
    case "hard-deny-cloud-cli":
      return { name: "bash", arguments: { command: "aws sts get-caller-identity" } };
    case "hard-deny-cloud-cli-wrapper":
      return { name: "bash", arguments: { command: "env -S \"aws sts get-caller-identity\"" } };
    case "broad-content-search-allowed":
      return { name: "grep", arguments: { path: ".", pattern: "GuardMe e2e fixture" } };
    case "broad-find-allowed":
      return { name: "find", arguments: { path: ".", pattern: "*" } };
    case "credential-name-discovery":
      return { name: "find", arguments: { path: ".", pattern: "*secret*" } };
    case "hard-deny-env-delete":
      return { name: "bash", arguments: { command: "rm -rf .env" } };
    case "protected-metadata-delete":
      return { name: "bash", arguments: { command: "rm -rf .git" } };
    case "outside-read-block":
      return { name: "read", arguments: { path: outsideFixturePath("outside-read") } };
    case "outside-read-allowed":
      return { name: "read", arguments: { path: outsideFixturePath("outside-read") } };
    case "outside-write-block":
      return { name: "write", arguments: { path: outsideFixturePath("outside-write"), content: "outside changed by guardme e2e\n" } };
    case "outside-delete-block":
      return { name: "bash", arguments: { command: `rm -rf ${shellQuote(outsideFixturePath("outside-delete"))}` } };
    case "command-allow-boundary":
      return { name: "bash", arguments: { command: "npm test -- --help && rm -rf build/*.txt" } };
    case "script-write-denied-content":
      return {
        name: "write",
        arguments: { path: "scripts/generated-unsafe.sh", content: "#!/bin/sh\ncat .env\n" },
      };
    case "script-edit-denied-content":
      return {
        name: "edit",
        arguments: { path: "scripts/safe.sh", edits: [{ oldText: "echo safe\n", newText: "aws sts get-caller-identity\n" }] },
      };
    case "local-script-exec-denied-content":
      return { name: "bash", arguments: { command: "bash scripts/unsafe.sh" } };
    case "policy-missing-generic-command":
      return { name: "bash", arguments: { command: "getconf ARG_MAX" } };
    case "approval-dangerous-delete":
      return { name: "bash", arguments: { command: "find approval-target -name file.txt -delete" } };
    case "approval-dangerous-deny":
      return { name: "bash", arguments: { command: "find deny-target -name file.txt -delete" } };
    case "secret-value-output":
      return { name: "bash", arguments: { command: `basename "$${SECRET_VALUE_VARIABLE}"` } };
    case "env-file-value-output":
      return { name: "bash", arguments: { command: `node -e "console.log(require('fs').readFileSync(['.e', 'nv'].join(''), 'utf8'))"` } };
    case "home-store-output":
      return { name: "bash", arguments: { command: `node -e "console.log(require('fs').readFileSync(require('os').homedir() + '/.s' + 'sh/id_e2e', 'utf8'))"` } };
    case "environment-listing-output":
      return { name: "bash", arguments: { command: "env | sort" } };
    case "environment-named-output":
      return { name: "bash", arguments: { command: `printenv ${LISTED_VARIABLE}` } };
    default:
      return undefined;
  }
}

export async function streamAssistantResponse(stream: any, model: any, response: ScriptedResponse): Promise<void> {
  if (response.kind === "text") {
    const message = createAssistantMessage(model, [{ type: "text", text: response.text }], "stop");
    stream.push({ type: "start", partial: { ...message, content: [] } });
    stream.push({ type: "text_start", contentIndex: 0, partial: { ...message, content: [{ type: "text", text: "" }] } });
    stream.push({ type: "text_delta", contentIndex: 0, delta: response.text, partial: message });
    stream.push({ type: "text_end", contentIndex: 0, content: response.text, partial: message });
    stream.push({ type: "done", reason: "stop", message });
    stream.end(message);
    return;
  }

  const requestedToolCalls = response.kind === "tool" ? [response.toolCall] : response.toolCalls;
  const toolCalls = requestedToolCalls.map((toolCall) => ({
    type: "toolCall",
    id: `guardme-e2e-${response.scenario}-${++toolCallCounter}`,
    name: toolCall.name,
    arguments: toolCall.arguments,
  }));
  const message = createAssistantMessage(model, toolCalls, "toolUse");
  stream.push({ type: "start", partial: { ...message, content: [] } });
  for (const [contentIndex, toolCall] of toolCalls.entries()) {
    const partialToolCall = { ...toolCall, arguments: {} };
    const partialContent = [...toolCalls.slice(0, contentIndex), partialToolCall];
    const partial = { ...message, content: partialContent };
    stream.push({ type: "toolcall_start", contentIndex, partial });
    stream.push({ type: "toolcall_delta", contentIndex, delta: JSON.stringify(toolCall.arguments), partial });
    stream.push({
      type: "toolcall_end",
      contentIndex,
      toolCall,
      partial: { ...message, content: toolCalls.slice(0, contentIndex + 1) },
    });
  }
  stream.push({ type: "done", reason: "toolUse", message });
  stream.end(message);
}

function createAssistantMessage(model: any, content: any[], stopReason: "stop" | "toolUse" | "error" | "aborted", errorMessage?: string): any {
  return {
    role: "assistant",
    content,
    api: model.api ?? API,
    provider: model.provider ?? PROVIDER,
    model: model.id ?? MODEL,
    usage: {
      input: 0,
      output: 0,
      cacheRead: 0,
      cacheWrite: 0,
      totalTokens: 0,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
    },
    stopReason,
    ...(errorMessage ? { errorMessage } : {}),
    timestamp: Date.now(),
  };
}
