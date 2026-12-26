import { AsyncLocalStorage } from "node:async_hooks";

const MAX_OPEN_LISTINGS = 256;

interface CallFacts {
  listsEnvironment: boolean;
}

const callFacts = new AsyncLocalStorage<CallFacts>();
const openListings = new Set<string>();

export async function withCallFacts<Result>(judge: () => Promise<Result>): Promise<{ readonly result: Result; readonly listsEnvironment: boolean }> {
  const facts: CallFacts = { listsEnvironment: false };
  const result = await callFacts.run(facts, judge);
  return { result, listsEnvironment: facts.listsEnvironment };
}

export function noteEnvironmentListing(): void {
  const facts = callFacts.getStore();
  if (facts) facts.listsEnvironment = true;
}

export function markEnvironmentListing(toolCallId: string): void {
  if (openListings.size >= MAX_OPEN_LISTINGS) {
    const [oldest] = openListings;
    if (oldest !== undefined) openListings.delete(oldest);
  }
  openListings.add(toolCallId);
}

export function takeEnvironmentListing(toolCallId: unknown): boolean {
  return typeof toolCallId === "string" && openListings.delete(toolCallId);
}
