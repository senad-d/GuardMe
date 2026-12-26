import type { GuardedToolContract } from "../constants.ts";
import type { LoadedGuardMeConfig } from "../config/load-config.ts";
import type { LoadedGuardMeRuntimeSettings } from "../config/runtime-settings.ts";
import type { MatchedRule, PolicyDiagnostic } from "../policy/action.ts";
import type { LoadedWarningState } from "../state/warnings.ts";

export interface GuardMeGuidanceEvent {
  readonly timestamp: string;
  readonly toolName: string;
  readonly action: string;
  readonly risk: string;
  readonly reason: string;
  readonly guidance: string;
  readonly matchedRules: readonly MatchedRule[];
  readonly target?: string;
  readonly reasonCode?: string;
}

export interface AgentApprovalState {
  readonly currentTurn: number;
  readonly blockedTurnByFingerprint: ReadonlyMap<string, number>;
  readonly sessionAllowedFingerprints: ReadonlySet<string>;
}

export type AgentApprovalEligibility = "unseen" | "same-turn" | "later-turn";

export interface GuardMeSessionState {
  readonly cwd: string;
  readonly homeDir?: string;
  readonly projectTrusted: boolean;
  readonly enabled: boolean;
  readonly insecureEdits: boolean;
  readonly loadedAt: string;
  readonly config: LoadedGuardMeConfig;
  readonly settings: LoadedGuardMeRuntimeSettings;
  readonly warnings: LoadedWarningState;
  readonly agentApprovals: AgentApprovalState;
  readonly diagnostics: readonly PolicyDiagnostic[];
  readonly degraded: boolean;
  readonly lastGuidance?: GuardMeGuidanceEvent;
}

let currentSessionState: GuardMeSessionState | undefined;
let lastKnownGuardedTools: Readonly<Record<string, GuardedToolContract>> | undefined;

export function setGuardMeSessionState(state: GuardMeSessionState): void {
  currentSessionState = state;
  lastKnownGuardedTools = state.config.config.guardedTools;
}

export function getLastKnownGuardedTools(): Readonly<Record<string, GuardedToolContract>> | undefined {
  return lastKnownGuardedTools;
}

export function getGuardMeSessionState(): GuardMeSessionState | undefined {
  return currentSessionState;
}

export function clearGuardMeSessionState(): void {
  currentSessionState = undefined;
}

export function beginGuardMeAgentTurn(): void {
  if (!currentSessionState) {
    return;
  }
  currentSessionState = {
    ...currentSessionState,
    agentApprovals: {
      ...currentSessionState.agentApprovals,
      currentTurn: currentSessionState.agentApprovals.currentTurn + 1,
    },
  };
}

export function agentApprovalEligibility(call: string, parts: readonly string[]): AgentApprovalEligibility {
  if (!currentSessionState || parts.length === 0) {
    return "unseen";
  }
  const { blockedTurnByFingerprint, currentTurn } = currentSessionState.agentApprovals;
  const blockedTurns = parts.map((part) => blockedTurnByFingerprint.get(blockedPartKey(call, part)));
  if (blockedTurns.includes(undefined)) {
    return "unseen";
  }
  return blockedTurns.every((turn) => turn !== undefined && turn < currentTurn) ? "later-turn" : "same-turn";
}

export function recordAgentApprovalBlock(call: string, parts: readonly string[]): void {
  if (!currentSessionState) {
    return;
  }
  const { agentApprovals } = currentSessionState;
  const otherCalls = [...agentApprovals.blockedTurnByFingerprint].filter(([key]) => !key.startsWith(blockedPartKey(call, "")));
  const blocked = parts.map((part) => [blockedPartKey(call, part), agentApprovals.currentTurn] as const);
  currentSessionState = {
    ...currentSessionState,
    agentApprovals: {
      ...agentApprovals,
      blockedTurnByFingerprint: new Map([...otherCalls, ...blocked]),
    },
  };
}

export function consumeAgentApproval(call: string): void {
  recordAgentApprovalBlock(call, []);
}

function blockedPartKey(call: string, part: string): string {
  return `${call} ${part}`;
}

export function recordSessionAgentAllow(fingerprint: string): void {
  if (!currentSessionState || currentSessionState.agentApprovals.sessionAllowedFingerprints.has(fingerprint)) {
    return;
  }
  const sessionAllowedFingerprints = new Set(currentSessionState.agentApprovals.sessionAllowedFingerprints);
  sessionAllowedFingerprints.add(fingerprint);
  currentSessionState = {
    ...currentSessionState,
    agentApprovals: {
      ...currentSessionState.agentApprovals,
      sessionAllowedFingerprints,
    },
  };
}

export function hasSessionAgentAllow(fingerprint: string): boolean {
  return currentSessionState?.agentApprovals.sessionAllowedFingerprints.has(fingerprint) ?? false;
}

export function recordGuardMeGuidance(guidance: Omit<GuardMeGuidanceEvent, "timestamp">): void {
  if (!currentSessionState) {
    return;
  }
  currentSessionState = {
    ...currentSessionState,
    lastGuidance: {
      ...guidance,
      timestamp: new Date().toISOString(),
    },
  };
}

export function clearGuardMeGuidance(): void {
  if (!currentSessionState?.lastGuidance) {
    return;
  }
  const { lastGuidance: _lastGuidance, ...state } = currentSessionState;
  currentSessionState = state;
}

export function formatGuardMeStatus(state: GuardMeSessionState): string | undefined {
  if (!state.enabled) {
    return undefined;
  }
  return "🛡️\u00a0";
}
