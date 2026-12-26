import { AsyncLocalStorage } from "node:async_hooks";
import type { AgentCall, CallIdentity } from "./agent-approvals.ts";
import type { ShownOutput } from "./shown-outputs.ts";

interface CallFacts {
  listsEnvironment: boolean;
  approvedByPerson: boolean;
  readonly agentCall: AgentCall | undefined;
  shownOutput?: ShownOutput;
}

const callFacts = new AsyncLocalStorage<CallFacts>();

export async function withCallFacts<Result>(judge: () => Promise<Result>, identity?: CallIdentity): Promise<{ readonly result: Result; readonly listsEnvironment: boolean; readonly shownOutput?: ShownOutput }> {
  const facts: CallFacts = { listsEnvironment: false, approvedByPerson: false, agentCall: identity && { identity, asks: [], released: undefined } };
  const result = await callFacts.run(facts, judge);
  return { result, listsEnvironment: facts.listsEnvironment, ...(facts.shownOutput ? { shownOutput: facts.shownOutput } : {}) };
}

export function noteEnvironmentListing(): void {
  const facts = callFacts.getStore();
  if (facts) facts.listsEnvironment = true;
}

export function noteShownOutput(output: ShownOutput | undefined): void {
  const facts = callFacts.getStore();
  if (facts && output) facts.shownOutput = facts.shownOutput ? { source: facts.shownOutput.source, bare: [...facts.shownOutput.bare, ...output.bare] } : output;
}

export function notePersonApproval(): void {
  const facts = callFacts.getStore();
  if (facts) facts.approvedByPerson = true;
}

export function hasPersonApproval(): boolean {
  return callFacts.getStore()?.approvedByPerson ?? false;
}

export function currentAgentCall(): AgentCall | undefined {
  return callFacts.getStore()?.agentCall;
}
