import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { registerGuardMeCommand } from "./commands/guardme-command.ts";
import { registerGuard } from "./events/register-guard.ts";
import { registerGuidance } from "./events/register-guidance.ts";
import { registerLifecycle } from "./events/register-lifecycle.ts";
import { registerRedaction } from "./events/register-redaction.ts";

export default function guardMe(pi: ExtensionAPI): void {
  registerLifecycle(pi);
  registerGuard(pi);
  registerRedaction(pi);
  registerGuidance(pi);
  registerGuardMeCommand(pi);
}
