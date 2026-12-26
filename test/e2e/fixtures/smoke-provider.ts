import { appendFileSync, readFileSync } from "node:fs";

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { loadPiAi, streamAssistantResponse } from "./scripted-provider.ts";

interface SmokeCall {
  readonly id: string;
  readonly name: string;
  readonly arguments: Record<string, unknown>;
  readonly dry: boolean;
}

export default async function smokeProvider(pi: ExtensionAPI): Promise<void> {
  const calls = JSON.parse(readFileSync(process.env.GUARDME_SMOKE_CALLS ?? "", "utf8")) as SmokeCall[];
  const { createAssistantMessageEventStream } = await loadPiAi();
  let index = -1;
  let attempt = 1;
  let passed = false;

  pi.on("tool_call", () => {
    passed = true;
    return calls[index]?.dry ? { block: true, reason: "The smoke test stopped this call behind GuardMe." } : undefined;
  });

  const recordResult = (result: any): void => {
    const call = calls[index];
    const text = result.content.map((part: any) => part.text ?? "").join("\n");
    const entry = { id: call.id, attempt, passed, isError: result.isError === true, text, received: JSON.stringify(result) };
    appendFileSync(process.env.GUARDME_SMOKE_LOG ?? "", `${JSON.stringify(entry)}\n`);
  };

  const recordRegistry = (): void => {
    const entry = {
      id: "registry",
      tools: pi.getAllTools().map(({ name, sourceInfo }) => ({ name, path: sourceInfo.path })),
      commands: pi.getCommands().map(({ name, sourceInfo }) => ({ name, path: sourceInfo.path })),
    };
    appendFileSync(process.env.GUARDME_SMOKE_LOG ?? "", `${JSON.stringify(entry)}\n`);
  };

  const nextCall = (context: any): SmokeCall | undefined => {
    const latest = context.messages.at(-1);
    if (index < 0) recordRegistry();
    if (latest?.role === "toolResult" && index >= 0) recordResult(latest);
    if (index >= 0 && !passed && attempt === 1) {
      attempt = 2;
    } else {
      index += 1;
      attempt = 1;
    }
    passed = false;
    return calls[index];
  };

  pi.registerProvider("guardme-e2e", {
    name: "GuardMe smoke test",
    baseUrl: "http://127.0.0.1/guardme-smoke",
    apiKey: "guardme-smoke-no-network",
    api: "guardme-smoke",
    models: [
      {
        id: "scripted",
        name: "GuardMe smoke test",
        reasoning: false,
        input: ["text"],
        cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
        contextWindow: 10_000_000,
        maxTokens: 4096,
      },
    ],
    streamSimple: (model: any, context: any) => {
      const stream = createAssistantMessageEventStream();
      const call = nextCall(context);
      queueMicrotask(() => {
        void streamAssistantResponse(stream, model, call
          ? { kind: "tool", scenario: "smoke", toolCall: { name: call.name, arguments: call.arguments } }
          : { kind: "text", text: "SMOKE TEST COMPLETE" });
      });
      return stream;
    },
  });
}
