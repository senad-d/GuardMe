import type { DenyPolicyDecision, MatchedRule, PolicyRequest } from "./action.ts";
import { containsCredentialStoreLiteral, containsProtectedEnvReference, extractExecutableCommandSegments, isCredentialLikePath, isCredentialOnlyByKeyword } from "./commands.ts";
import { isControlPath } from "./interpreter-scripts.ts";

export type LenientlyJudged = "inline code" | "started file";

const PATH_RULES: ReadonlySet<string> = new Set(["denyPaths", "zeroAccessPaths", "readOnlyPaths", "noDeletePaths", "protectedCredentialPaths"]);
const DANGEROUS_COMMANDS = /^(?:sudo|sudoedit|doas|gh auth token|git credential|npm config get)\b/u;
const DANGEROUS_FORMS = /(?:^|\s)(?:own-process-signal|typed-into-pi|mkfs\S*|fdisk|diskutil|(?:ps|gh|pi|kubectl|oc) capability)(?=\s|$)/u;
const CREDENTIAL_FORMS = /(?:^|\s)credential-(?:read|literal)(?=\s|$)/u;
const DISK_DEVICE = /^\/dev\/r?(?:disk|sd|hd|nvme|vd|mmcblk)/u;
const SHOWS_NO_CONTENT: ReadonlySet<string> = new Set(["test", "[", "[[", "ls", "stat", "mkdir", "touch", "chmod", "rm", "echo", "printf", "ssh-keygen"]);
const WRITTEN_FILE = /&?>{1,2}\|?\s*(?:"[^"]*"|'[^']*'|[^\s;&|]+)/gu;
const PROJECT_REPOSITORY = /^(?:\.\/)?\.git\/?$/u;
const KEPT_LABELS: ReadonlySet<string> = new Set(["interpreter script inspection", "process environment path"]);

export function passesInStartedCode({ hard, matchedRules }: DenyPolicyDecision, judged: LenientlyJudged | undefined, request: PolicyRequest): boolean {
  if (!judged) return false;
  if (matchedRules.length === 0) return hard || judged === "started file";
  return !matchedRules.some((rule) => isClearDanger(rule, request));
}

function isClearDanger({ category, source, pattern = "" }: MatchedRule, request: PolicyRequest): boolean {
  if (source.kind !== "builtin") return source.kind !== "default";
  const words = namedWords(request);
  if (category === "denyCommands") return DANGEROUS_COMMANDS.test(pattern);
  if (PATH_RULES.has(category)) return namesControlFile(words, request) || readsCredentialStore(request);
  if (category !== "hardDeny") return false;
  if (source.label === "credential path classifier" || CREDENTIAL_FORMS.test(pattern)) return readsCredentialStore(request);
  if (KEPT_LABELS.has(source.label ?? "") || DANGEROUS_FORMS.test(pattern)) return true;
  return namesControlFile(words, request) || words.some((word) => DISK_DEVICE.test(word));
}

function namedWords({ command, targets }: PolicyRequest): readonly string[] {
  return command === undefined ? targets.map(({ raw }) => raw) : wordsOf(command);
}

function wordsOf(command: string): readonly string[] {
  return command.split(/[\s"'`<>;|&(){}=]+/u).filter(Boolean);
}

function namesControlFile(words: readonly string[], { action }: PolicyRequest): boolean {
  return words.some((word) => isControlPath(word, action === "delete" ? "delete" : "write") || PROJECT_REPOSITORY.test(word));
}

function readsCredentialStore({ command, targets, action }: PolicyRequest): boolean {
  if (command === undefined) return action === "read" && targets.some(({ raw }) => isCredentialStore(raw));
  return extractExecutableCommandSegments(command).some(({ originalText }) => {
    const words = wordsOf(originalText.replace(WRITTEN_FILE, " "));
    return !SHOWS_NO_CONTENT.has(words[0] ?? "") && words.some(isCredentialStore);
  });
}

function isCredentialStore(name: string): boolean {
  return containsCredentialStoreLiteral(name) || (isCredentialLikePath(name) && !containsProtectedEnvReference(name) && !isCredentialOnlyByKeyword(name));
}
