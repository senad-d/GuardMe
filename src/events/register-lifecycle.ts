import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { EXTENSION_DISPLAY_NAME, EXTENSION_STATUS_KEY } from "../constants.ts";
import { loadGuardMeConfig, setSessionMemoryPolicy } from "../config/load-config.ts";
import { loadGuardMeRuntimeSettings } from "../config/runtime-settings.ts";
import { loadWarningState } from "../state/warnings.ts";
import {
  clearGuardMeSessionState,
  formatGuardMeStatus,
  setGuardMeSessionState,
  type GuardMeSessionState,
} from "./session-store.ts";

export interface GuardMeLifecycleContext {
  readonly cwd: string;
  readonly hasUI: boolean;
  readonly isProjectTrusted: () => boolean;
  readonly ui: {
    readonly setStatus: (key: string, text: string | undefined) => void;
    readonly notify?: (message: string, type?: "info" | "warning" | "error") => void;
  };
}

export interface StartGuardMeSessionOptions {
  readonly homeDir?: string;
  readonly projectTrusted?: boolean;
  readonly environment?: Readonly<Record<string, string | undefined>>;
}

/** Emitted on `pi.events` once the session's policy is loaded. A failed start never emits it. */
export const GUARDME_READY_EVENT = "guardme:ready";

/** Register GuardMe session lifecycle handlers. */
export function registerLifecycle(pi: ExtensionAPI): void {
  pi.on("session_start", async (_event, ctx) => {
    // Session rules end with the session they were approved in.
    setSessionMemoryPolicy();
    const state = await startGuardMeSession(ctx, {});
    // Pi hides a throwing session_start from other extensions: this is an orchestrator's only proof that the guard started.
    pi.events?.emit(GUARDME_READY_EVENT, { enabled: state.enabled, degraded: state.degraded });
  });

  pi.on("session_shutdown", (_event, ctx) => {
    stopGuardMeSession(ctx);
  });
}

export async function startGuardMeSession(
  ctx: GuardMeLifecycleContext,
  options: StartGuardMeSessionOptions = {},
): Promise<GuardMeSessionState> {
  const projectTrusted = options.projectTrusted ?? ctx.isProjectTrusted();
  const settings = await loadGuardMeRuntimeSettings({ cwd: ctx.cwd, loadLocalSettings: projectTrusted });
  const config = await loadGuardMeConfig({
    cwd: ctx.cwd,
    homeDir: options.homeDir,
    loadLocalPolicy: projectTrusted,
    environment: options.environment,
  });
  const warnings = await loadWarningState({ cwd: ctx.cwd, homeDir: options.homeDir, loadLocalState: projectTrusted });
  const diagnostics = [...settings.diagnostics, ...config.diagnostics, ...warnings.diagnostics];
  const degraded = diagnostics.some((diagnostic) => diagnostic.severity === "error");
  const state: GuardMeSessionState = {
    cwd: ctx.cwd,
    ...(options.homeDir ? { homeDir: options.homeDir } : {}),
    projectTrusted,
    enabled: settings.settings.enabled,
    insecureEdits: settings.settings.insecureEdits,
    loadedAt: new Date().toISOString(),
    config,
    settings,
    warnings,
    agentApprovals: {
      currentTurn: 0,
      blockedTurnByFingerprint: new Map(),
      sessionAllowedFingerprints: new Set(),
    },
    diagnostics,
    degraded,
  };

  setGuardMeSessionState(state);
  ctx.ui.setStatus(EXTENSION_STATUS_KEY, formatGuardMeStatus(state));

  const movedPolicy = config.diagnostics.find((diagnostic) => diagnostic.code === "config.localPolicyMoved");
  if (ctx.hasUI && movedPolicy) {
    ctx.ui.notify?.(movedPolicy.message, "warning");
  }
    if (ctx.hasUI && degraded) {
    ctx.ui.notify?.(`${EXTENSION_DISPLAY_NAME} loaded with ${diagnostics.length} diagnostic${diagnostics.length === 1 ? "" : "s"}. Run /guardme for details.`, "warning");
  }

  return state;
}

export function stopGuardMeSession(ctx: Pick<GuardMeLifecycleContext, "ui">): void {
  clearGuardMeSessionState();
  ctx.ui.setStatus(EXTENSION_STATUS_KEY, undefined);
}

export { getGuardMeSessionState } from "./session-store.ts";
