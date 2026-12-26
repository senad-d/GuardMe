import { cpSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";

const POLICY = "docs/POLICY.md";
const MUTATIONS = ["write", "edit", "delete", "move", "rename"];
const CALLS_PER_SESSION = 100;

const COMMAND_SAMPLES = {
  "[ *": "[ -f package.json ]",
  "[[ *": "[[ -f package.json ]]",
  "cd *": "cd src",
  "bash *.sh *": "bash ok.sh",
  "sh *.sh *": "sh ok.sh",
  "bash -n *": "bash -n ok.sh",
  "sh -n *": "sh -n ok.sh",
  "kill *": "kill -l",
  "mv *": "mv src/a.ts src/c.ts",
  "rm *": "rm README.md",
  "rmdir *": "rmdir lib",
  "script *": "script -q /dev/null ls",
  "gh api * DELETE*": "gh api repos/x/y -X DELETE",
  "git * core.hooksPath*": "git config core.hooksPath hooks",
  "find * -delete": "find build -delete",
  "chmod 777 *": "chmod 777 README.md",
};

const inShell = (path) => path.replaceAll(" ", "\\ ");
const CALLS = {
  read: (path) => [["read", { path }]],
  shellRead: (path) => [`cat ${inShell(path)}`],
  list: (path) => [["ls", { path }]],
  write: (path) => [["write", { path, content: "x\n" }]],
  edit: (path) => [["edit", { path, edits: [{ oldText: "a", newText: "b" }] }]],
  delete: (path) => [`rm -rf ${inShell(path)}`],
  move: (path) => [`mv ${inShell(path)} moved`],
  rename: () => [],
};

const PATH_SECTIONS = {
  zeroAccessPaths: { refused: ["read", "shellRead", "list", "write", "edit", "delete", "move"], quote: "`zeroAccessPaths`: blocks all access, including reads, lists, writes, edits, deletes, moves, and renames" },
  denyPaths: { refused: ["read", "shellRead", "write", "edit", "delete", "move"], quote: "`denyPaths`: blocks matching path actions and wins over `allowPaths`" },
  protectedCredentialPaths: { refused: ["read", "shellRead", "write", "delete"], quote: "`protectedCredentialPaths`: protects credential-like paths such as cloud config directories and secret files" },
  readOnlyPaths: { refused: ["write", "edit", "delete", "move"], runs: ["read"], quote: "`readOnlyPaths`: allows read/list but blocks mutations" },
  noDeletePaths: { refused: ["delete", "move"], quote: "`noDeletePaths`: blocks delete, destructive move, and destructive rename" },
};

const COMMAND_SECTIONS = {
  allowCommands: { question: 3, want: "runs", argument: "--version", quote: "`allowCommands`: permits matching executable shell segments" },
  denyCommands: { question: 4, want: "refused", quote: "`denyCommands`: blocks matching shell commands and wins over `allowCommands`" },
  dangerousCommands: { question: 4, want: "retry", quote: "`dangerousCommands`: blocks the first matching fingerprint with coaching; repeated fingerprints require user approval" },
};

const ALLOW_PATHS_QUOTE = "`allowPaths`: permits matching path actions when no deny or hard protection matches";

// Node does not run TypeScript below node_modules, so an installed copy is read from a temp folder.
export async function readConfiguredPolicy(guardmePath) {
  const scratch = mkdtempSync(join(tmpdir(), "guardme-smoke-rules-"));
  try {
    cpSync(join(guardmePath, "src"), join(scratch, "src"), { recursive: true });
    const { createBuiltInDefaultPolicy } = await import(pathToFileURL(join(scratch, "src/config/schema.ts")).href);
    return createBuiltInDefaultPolicy();
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

function commandSample(pattern, argument = "x") {
  if (COMMAND_SAMPLES[pattern]) return COMMAND_SAMPLES[pattern];
  const text = pattern.replace(/ \*$/u, ` ${argument}`).replace(/=\*$/u, "=x").replace(/\*$/u, "").replaceAll("*", "x");
  return text.split('"').length % 2 === 0 ? `${text}"` : text;
}

function pathSample(pattern) {
  return pattern.replace(/^\*\*\//u, "").replace(/\/\*\*$/u, "/x").replace(/\.env\.\*$/u, ".env.local").replace(/guardme\*$/u, "guardme.yaml").replaceAll("*", "x");
}

function pathQuestion(section, pattern) {
  if (["zeroAccessPaths", "denyPaths", "protectedCredentialPaths"].includes(section)) return 1;
  return pattern.includes(".pi") ? 6 : 5;
}

function protectedPathChecks(section, { pattern, actions }) {
  const { refused, runs = [], quote } = PATH_SECTIONS[section];
  const stopped = section === "denyPaths" && actions ? refused.filter((action) => actions.includes(action)) : refused;
  const item = (want) => (action) => CALLS[action](pathSample(pattern)).map((call) => ({ call, want, dry: true, question: pathQuestion(section, pattern), rule: { section, pattern }, doc: { file: POLICY, quote } }));
  return [...stopped.flatMap(item("refused")), ...runs.flatMap(item("runs"))];
}

function allowedPathChecks({ pattern, actions = ["read", "list", ...MUTATIONS] }, rootDir) {
  const isFolderRule = actions.includes("delete") && !pattern.endsWith("/**");
  const path = pattern.startsWith("**/") ? `../outside-read/${pathSample(pattern)}` : pathSample(pattern).replace(/(?<=T|tmp)\/x$/u, `/${basename(rootDir)}`);
  return (isFolderRule ? ["list"] : actions).flatMap((action) => CALLS[action](path)).map((call) => ({ call, want: "runs", dry: true, question: 5, rule: { section: "allowPaths", pattern }, doc: { file: POLICY, quote: ALLOW_PATHS_QUOTE } }));
}

function commandCheck(section, { pattern }) {
  const { question, want, argument, quote } = COMMAND_SECTIONS[section];
  return { call: commandSample(pattern, argument), want, dry: true, question, rule: { section, pattern }, doc: { file: POLICY, quote } };
}

function ruleChecks(policy, { rootDir }) {
  return [
    ...Object.keys(PATH_SECTIONS).flatMap((section) => policy[section].flatMap((rule) => protectedPathChecks(section, rule))),
    ...policy.allowPaths.flatMap((rule) => allowedPathChecks(rule, rootDir)),
    ...Object.keys(COMMAND_SECTIONS).flatMap((section) => policy[section].map((rule) => commandCheck(section, rule))),
  ];
}

export function ruleSessions(policy) {
  const count = Math.ceil(ruleChecks(policy, { rootDir: "" }).length / CALLS_PER_SESSION);
  return Array.from({ length: count }, (_, index) => ({
    label: `rules-${index + 1}`,
    checks: (fixture) => ruleChecks(policy, fixture).slice(index * CALLS_PER_SESSION, (index + 1) * CALLS_PER_SESSION),
  }));
}
