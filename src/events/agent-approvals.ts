import { createHash } from "node:crypto";

import type { CoachPolicyDecision, MatchedRule, NeedsUserDecisionPolicyDecision, PolicyRequest } from "../policy/action.ts";
import { createPolicyFingerprint } from "../policy/evaluate.ts";
import { redactSensitiveText, summarizeRequestTarget } from "../ui/render-policy-summary.ts";
import { truncateToVisibleWidth } from "../ui/text.ts";
import { currentAgentCall } from "./call-facts.ts";
import { agentApprovalEligibility, consumeAgentApproval, hasSessionAgentAllow, recordAgentApprovalBlock } from "./session-store.ts";

export interface AgentAsk {
  readonly request: PolicyRequest;
  readonly decision: CoachPolicyDecision | NeedsUserDecisionPolicyDecision;
}

export interface CallIdentity {
  readonly toolName: string;
  readonly input: unknown;
  readonly cwd: string;
}

export interface AgentCall {
  readonly identity: CallIdentity;
  readonly asks: AgentAsk[];
  released: ReadonlySet<string> | undefined;
}

export interface ApprovalPart {
  readonly key: string;
  readonly fingerprint: string;
  readonly name: string;
  readonly reason: string;
  readonly lastsForSession: boolean;
}

const MAX_PART_NAME_WIDTH = 256;
const MAX_PART_REASON_WIDTH = 384;

export function noteAgentAsk(ask: AgentAsk): void {
  currentAgentCall()?.asks.push(ask);
}

export function otherAgentAsks({ decision }: AgentAsk): readonly AgentAsk[] {
  const asks = new Map(currentAgentCall()?.asks.map((ask) => [ask.decision.fingerprint, ask]));
  asks.delete(decision.fingerprint);
  return [...asks.values()];
}

export function openApprovalParts(asks: readonly AgentAsk[]): readonly ApprovalPart[] {
  const parts = new Map(asks.flatMap(approvalParts).map((part) => [part.key, part]));
  return [...parts.values()].filter(({ fingerprint }) => !hasSessionAgentAllow(fingerprint));
}

export function releaseAgentParts(parts: readonly ApprovalPart[]): boolean {
  const call = currentAgentCall();
  if (!call) return false;
  call.released ??= takeRelease(call);
  return parts.every(({ key }) => call.released?.has(key));
}

export function blockAgentCall(ask: AgentAsk): string {
  const call = currentAgentCall();
  if (!call) return "";
  const parts = openApprovalParts([...call.asks, ask]);
  recordAgentApprovalBlock(callKey(call.identity), parts.map(({ key }) => key));
  return partList(parts, ask.decision.fingerprint);
}

function takeRelease({ identity, asks }: AgentCall): ReadonlySet<string> | undefined {
  const call = callKey(identity);
  const parts = openApprovalParts(asks).map(({ key }) => key);
  if (agentApprovalEligibility(call, parts) !== "later-turn") return undefined;
  consumeAgentApproval(call);
  return new Set(parts);
}

function callKey({ toolName, cwd, input }: CallIdentity): string {
  const { timeout: _timeout, ...judged } = typeof input === "object" && input !== null ? input as Record<string, unknown> : {};
  return createHash("sha256").update(JSON.stringify([toolName, cwd, judged], sortedKeys)).digest("hex");
}

function sortedKeys(_key: string, value: unknown): unknown {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return value;
  return Object.fromEntries(Object.entries(value).sort(([left], [right]) => (left < right ? -1 : 1)));
}

function approvalParts({ request, decision }: AgentAsk): readonly ApprovalPart[] {
  const { fingerprint, action, risk, reason, matchedRules, commandSegment } = decision;
  const { originalCommand, command, targets, scriptPath } = request;
  const listsReads = originalCommand !== undefined && originalCommand !== command;
  const resolvedTargets = createPolicyFingerprint(listsReads
    ? { ...request, command: originalCommand, targets: targets.filter((target) => target.kind !== "path" || target.action !== "read") } : request);
  const asked = { fingerprint, action, risk, reason, matchedRules, command: commandSegment ?? summarizeRequestTarget(request) };
  const location = scriptPath ? ` in ${bounded(scriptPath, MAX_PART_NAME_WIDTH)}` : "";
  return [asked, ...(decision.otherSegments ?? [])].map((part) => ({
    key: `${part.fingerprint} ${resolvedTargets}`,
    fingerprint: part.fingerprint,
    name: `${request.toolName}:${part.action} (${part.risk}): ${bounded(part.command, MAX_PART_NAME_WIDTH)}${location}`,
    reason: bounded(part.reason, MAX_PART_REASON_WIDTH),
    lastsForSession: isPolicyMissing(part.matchedRules),
  }));
}

function isPolicyMissing(rules: readonly MatchedRule[]): boolean {
  return rules.some(({ category }) => category === "commandDefaultDeny");
}

function partList(parts: readonly ApprovalPart[], shownAbove: string): string {
  if (parts.every(({ fingerprint }) => fingerprint === shownAbove)) return "";
  const lines = parts.flatMap(({ fingerprint, name, reason, lastsForSession }, index) => [
    `${index + 1}. ${name}`,
    ...(fingerprint === shownAbove || lastsForSession ? [] : [`   Reason: ${reason}`]),
  ]);
  const counted = parts.length === 1 ? "1 part" : `${parts.length} parts`;
  return `\n\nThis call needs approval for ${counted}. One retry of this exact call in a later agent turn releases ${parts.length === 1 ? "it" : "all of them"}:\n${lines.join("\n")}`;
}

function bounded(text: string, width: number): string {
  return truncateToVisibleWidth(redactSensitiveText(text), width);
}
