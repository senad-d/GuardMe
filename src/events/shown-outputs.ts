import type { BareOutput } from "../policy/bare-outputs.ts";

export interface ShownOutput {
  readonly source: string;
  readonly bare: readonly BareOutput[];
}

const MAX_OPEN_CALLS = 256;
const openCalls = new Map<string, ShownOutput>();

export function markShownOutput(toolCallId: string, output: ShownOutput): void {
  if (openCalls.size >= MAX_OPEN_CALLS) {
    const [oldest] = openCalls.keys();
    if (oldest !== undefined) openCalls.delete(oldest);
  }
  openCalls.set(toolCallId, output);
}

export function takeShownOutput(toolCallId: unknown): ShownOutput | undefined {
  if (typeof toolCallId !== "string") return undefined;
  const output = openCalls.get(toolCallId);
  openCalls.delete(toolCallId);
  return output;
}
