import assert from "node:assert/strict";
import fs, { access, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { outsideRoot } from "./support/outside-root.mjs";

import { EXTENSION_STATUS_KEY } from "../src/constants.ts";
import { writeGuardMeRuntimeSettings } from "../src/config/runtime-settings.ts";
import { registerGuard, evaluateGuardedToolCall, mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { registerGuidance } from "../src/events/register-guidance.ts";
import { getGuardMeSessionState, startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { beginGuardMeAgentTurn } from "../src/events/session-store.ts";
import { resolveStatePaths } from "../src/state/warnings.ts";

async function createGuardContext(options = {}) {
  const root = outsideRoot("guardme-tool-guard-");
  const home = join(root, "home");
  const cwd = join(root, "project");
  await mkdir(cwd, { recursive: true });
  if (options.globalPolicy) {
    await mkdir(join(home, ".pi", "agent"), { recursive: true });
    await writeFile(join(home, ".pi", "agent", "guardme.yaml"), options.globalPolicy, "utf8");
  }
  if (options.localPolicy) {
    await mkdir(join(cwd, ".pi", "agent"), { recursive: true });
    await writeFile(join(cwd, ".pi", "guardme.yaml"), options.localPolicy, "utf8");
  }
  if (options.insecureEdits !== undefined) {
    await writeGuardMeRuntimeSettings({ cwd, insecureEdits: options.insecureEdits });
  }
  const statuses = [];
  const ctx = {
    cwd,
    hasUI: false,
    mode: "print",
    isProjectTrusted: () => options.trusted ?? true,
    ui: {
      setStatus: (key, text) => statuses.push([key, text]),
      notify: () => {},
    },
  };
  await startGuardMeSession(ctx, { homeDir: home, environment: options.environment ?? {} });
  return { root, home, cwd, ctx, statuses };
}

function createBeforeAgentStartEvent(cwd, messageType) {
  const common = {
    type: "before_agent_start",
    systemPrompt: "You are a coding assistant.",
    systemPromptOptions: {
      cwd,
      selectedTools: ["read", "bash", "edit", "write"],
      hiddenTools: [],
      toolSnippets: {},
      toolGuidelines: {},
      promptGuidelines: [],
      appendSystemPrompt: "",
      sections: {},
      contextFiles: [],
      skills: [],
    },
  };
  if (messageType === "custom") {
    return {
      ...common,
      messageType,
      message: {
        role: "custom",
        customType: "test-background-run",
        content: "Check background status.",
        display: false,
        timestamp: 1_700_000_000_000,
      },
    };
  }
  return {
    ...common,
    ...(messageType ? { messageType } : {}),
    prompt: "Continue with a safe alternative.",
    images: [],
  };
}

test("mapped tools read filePath and newFilePath, and without a path act on the project root", async () => {
  const { cwd } = await createGuardContext({});
  const navigate = await mapToolCallToPolicyRequest(
    { toolName: "lsp_navigation", input: { operation: "rename_file", filePath: "src/a.ts", newFilePath: "src/b.ts" } },
    cwd,
    undefined,
    "edit",
  );
  const search = await mapToolCallToPolicyRequest({ toolName: "symbol_search", input: { query: "x" } }, cwd, undefined, "read");
  const builtIn = await mapToolCallToPolicyRequest({ toolName: "read", input: {} }, cwd);

  assert.ok("request" in navigate && "request" in search);
  assert.deepEqual(navigate.request.targets.map((target) => target.raw), ["src/a.ts", "src/b.ts"]);
  assert.deepEqual(search.request.targets.map((target) => target.raw), ["."]);
  assert.match(builtIn.error ?? "", /no path input/);
});

test("configured shell and path aliases use their canonical enforcement contracts", async () => {
  const { cwd, ctx } = await createGuardContext({
    insecureEdits: false,
    globalPolicy: "version: 1\nguardedTools:\n  pwsh: bash\n  file_put: write\n  file_scan: find\n",
  });

  const shellBlocked = await evaluateGuardedToolCall({ toolName: "pwsh", input: { command: "cat .env" } }, ctx);
  const shellAllowed = await evaluateGuardedToolCall({ toolName: "pwsh", input: { command: "ls ." } }, ctx);
  await writeFile(join(cwd, "cloud-audit.sh"), "#!/bin/sh\naws sts get-caller-identity\n", "utf8");
  const scriptBlocked = await evaluateGuardedToolCall({ toolName: "pwsh", input: { command: "bash cloud-audit.sh" } }, ctx);
  const writeBlocked = await evaluateGuardedToolCall({
    toolName: "file_put",
    input: { path: "audit.sh", content: "#!/bin/sh\ncat ~/.aws/credentials\n" },
  }, ctx);
  const malformed = await evaluateGuardedToolCall({ toolName: "pwsh", input: { script: "cat .env" } }, ctx);
  const unknown = await evaluateGuardedToolCall({ toolName: "unknown_shell", input: { command: "cat .env" } }, ctx);
  const inheritedObjectName = await evaluateGuardedToolCall({ toolName: "toString", input: { command: "cat .env" } }, ctx);
  const mapped = await mapToolCallToPolicyRequest({ toolName: "file_scan", input: { pattern: "*" } }, cwd, undefined, "find");

  assert.equal(shellBlocked?.block, true);
  assert.match(shellBlocked?.reason ?? "", /Environment files|denyPaths|Credential-like/i);
  assert.equal(shellAllowed, undefined);
  assert.equal(scriptBlocked?.block, true);
  assert.match(scriptBlocked?.reason ?? "", /local script|Cloud CLI|aws/i);
  assert.equal(writeBlocked?.block, true);
  assert.match(writeBlocked?.reason ?? "", /proposed file content|Credential/i);
  assert.equal(malformed?.block, true);
  assert.match(malformed?.reason ?? "", /pwsh as bash.*input\.command is missing/i);
  assert.equal(unknown, undefined);
  assert.equal(inheritedObjectName, undefined);
  assert.ok("request" in mapped);
  if ("request" in mapped) {
    assert.equal(mapped.request.toolName, "file_scan");
    assert.equal(mapped.request.action, "list");
    assert.equal(mapped.request.targets[0]?.raw, ".");
  }
  stopGuardMeSession(ctx);
});

test("read tool calls inside the project are allowed unless protected", async () => {
  const { cwd, ctx } = await createGuardContext();
  await writeFile(join(cwd, "README.md"), "readme", "utf8");
  await writeFile(join(cwd, ".env"), "SECRET=redacted\n", "utf8");
  await writeFile(join(cwd, ".env.example"), "TEST=example\n", "utf8");

  const allowed = await evaluateGuardedToolCall({ toolName: "read", input: { path: "README.md" } }, ctx);
  const envExample = await evaluateGuardedToolCall({ toolName: "read", input: { path: ".env.example" } }, ctx);
  const blocked = await evaluateGuardedToolCall({ toolName: "read", input: { path: ".env" } }, ctx);

  assert.equal(allowed, undefined);
  assert.equal(envExample, undefined);
  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /Protected by GuardMe: denyPaths \*\*\/\.env -> Environment files may contain credentials\./);
  assert.match(blocked?.reason ?? "", /would be sent to the model, so this is blocked and no approval allows it\./);
  assert.match(blocked?.reason ?? "", /Note: Try using the tool when one is available that matches the command intent\./);
  stopGuardMeSession(ctx);
});

test("hard-denied protected paths are recorded in warning details", async () => {
  const { ctx } = await createGuardContext();

  const blocked = await evaluateGuardedToolCall({ toolName: "write", input: { path: ".env", content: "test=seki\n" } }, ctx);
  const state = getGuardMeSessionState();
  const record = state?.warnings.records.at(-1);

  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /Protected by GuardMe: denyPaths \*\*\/\.env -> Environment files may contain credentials\./);
  assert.equal(record?.type, "warning");
  if (record?.type === "warning") {
    assert.match(record.reason ?? "", /Protected by GuardMe: denyPaths \*\*\/\.env/);
    assert.equal(record.matchedRules?.[0]?.category, "denyPaths");
    assert.equal(record.matchedRules?.[0]?.pattern, "**/.env");
  }
  stopGuardMeSession(ctx);
});

test("blocked tool calls refresh the footer warning status immediately", async () => {
  const { ctx, statuses } = await createGuardContext();

  const blocked = await evaluateGuardedToolCall({ toolName: "write", input: { path: ".env", content: "seki=test\n" } }, ctx);

  assert.equal(blocked?.block, true);
  assert.deepEqual(statuses.at(-1), [EXTENSION_STATUS_KEY, "🛡️\u00a0"]);
  stopGuardMeSession(ctx);
});

test("disabled GuardMe bypasses enforcement and re-enabled GuardMe blocks again", async () => {
  const { home, cwd, ctx } = await createGuardContext();
  await writeFile(join(cwd, ".env"), "SECRET=redacted\n", "utf8");

  let blocked = await evaluateGuardedToolCall({ toolName: "read", input: { path: ".env" } }, ctx);
  assert.equal(blocked?.block, true);

  await writeGuardMeRuntimeSettings({ cwd, enabled: false });
  await stopGuardMeSession(ctx);
  await startGuardMeSession(ctx, { homeDir: home });
  const allowed = await evaluateGuardedToolCall({ toolName: "read", input: { path: ".env" } }, ctx);
  assert.equal(allowed, undefined);

  await writeGuardMeRuntimeSettings({ cwd, enabled: true });
  await stopGuardMeSession(ctx);
  await startGuardMeSession(ctx, { homeDir: home });
  blocked = await evaluateGuardedToolCall({ toolName: "read", input: { path: ".env" } }, ctx);
  assert.equal(blocked?.block, true);
  stopGuardMeSession(ctx);
});

test("write and edit tool calls are treated as inside-project mutations", async () => {
  const { cwd, ctx } = await createGuardContext();
  await mkdir(join(cwd, "src"), { recursive: true });
  await writeFile(join(cwd, "src", "index.ts"), "const value = 1;\n", "utf8");

  const write = await evaluateGuardedToolCall({ toolName: "write", input: { path: "src/new.ts", content: "export {};" } }, ctx);
  const envExample = await evaluateGuardedToolCall({ toolName: "write", input: { path: ".env.example", content: "TEST=example\n" } }, ctx);
  const edit = await evaluateGuardedToolCall({ toolName: "edit", input: { path: "src/index.ts", edits: [] } }, ctx);

  assert.equal(write, undefined);
  assert.equal(envExample, undefined);
  assert.equal(edit, undefined);
  stopGuardMeSession(ctx);
});

test("write and edit script content are inspected when insecure edits is explicitly off", async () => {
  const { cwd, ctx } = await createGuardContext({ insecureEdits: false });
  await writeFile(join(cwd, "safe.sh"), "#!/bin/sh\necho safe\n", "utf8");

  const write = await evaluateGuardedToolCall({
    toolName: "write",
    input: { path: "audit.sh", content: "#!/bin/sh\ncat ~/.azure/azureProfile.json\n" },
  }, ctx);
  const edit = await evaluateGuardedToolCall({
    toolName: "edit",
    input: {
      path: "safe.sh",
      edits: [{ oldText: "echo safe", newText: "aws sts get-caller-identity" }],
    },
  }, ctx);
  const workflow = await evaluateGuardedToolCall({
    toolName: "write",
    input: {
      path: ".github/workflows/release.yml",
      content: "jobs:\n  release:\n    steps:\n      - run: |+ # keep newline\n          gcloud projects list\n",
    },
  }, ctx);

  assert.equal(write?.block, true);
  assert.match(write?.reason ?? "", /proposed file content|Credential|Cloud CLI/i);
  await assert.rejects(access(join(cwd, "audit.sh")));
  assert.equal(edit?.block, true);
  assert.match(edit?.reason ?? "", /proposed file content|Cloud CLI/i);
  assert.equal(workflow?.block, true);
  assert.match(workflow?.reason ?? "", /proposed file content|Cloud CLI/i);
  await assert.rejects(access(join(cwd, ".github", "workflows", "release.yml")));
  stopGuardMeSession(ctx);
});

test("insecure edits defaults on but preserves path protections and bash execution", async () => {
  const { cwd, ctx, statuses } = await createGuardContext({
    localPolicy: 'version: 1\nzeroAccessPaths:\n  - pattern: "vault/**"\nreadOnlyPaths:\n  - pattern: "docs/**"\nprotectedCredentialPaths:\n  - pattern: "private/**"\n',
  });
  await mkdir(join(cwd, "docs"), { recursive: true });
  await writeFile(join(cwd, "docs", "guide.md"), "guide\n", "utf8");
  await writeFile(join(cwd, "safe.sh"), "#!/bin/sh\necho safe\n", "utf8");
  assert.equal(getGuardMeSessionState()?.insecureEdits, true);
  assert.deepEqual(statuses.at(-1), [EXTENSION_STATUS_KEY, "🛡️\u00a0"]);

  const scriptWrite = await evaluateGuardedToolCall({
    toolName: "write",
    input: { path: "audit.sh", content: "#!/bin/sh\naws sts get-caller-identity\ncat ~/.aws/credentials\n" },
  }, ctx);
  const scriptEdit = await evaluateGuardedToolCall({
    toolName: "edit",
    input: { path: "safe.sh", edits: [{ oldText: "echo safe", newText: "az account show" }] },
  }, ctx);
  const envWrite = await evaluateGuardedToolCall({ toolName: "write", input: { path: ".env", content: "SECRET=redacted\n" } }, ctx);
  await writeFile(join(cwd, ".env"), "SECRET=redacted\n", "utf8");
  const envEdit = await evaluateGuardedToolCall({
    toolName: "edit",
    input: { path: ".env", edits: [{ oldText: "SECRET=redacted", newText: "SECRET=changed" }] },
  }, ctx);
  const credentialWrite = await evaluateGuardedToolCall({
    toolName: "write",
    input: { path: "Secret.TXT", content: "redacted\n" },
  }, ctx);
  const readOnlyWrite = await evaluateGuardedToolCall({
    toolName: "write",
    input: { path: "docs/guide.md", content: "updated\n" },
  }, ctx);
  const zeroAccessWrite = await evaluateGuardedToolCall({
    toolName: "write",
    input: { path: "vault/key.txt", content: "redacted\n" },
  }, ctx);
  const protectedCredentialWrite = await evaluateGuardedToolCall({
    toolName: "write",
    input: { path: "private/data.txt", content: "redacted\n" },
  }, ctx);

  assert.equal(scriptWrite, undefined);
  assert.equal(scriptEdit, undefined);
  assert.equal(envWrite?.block, true);
  assert.match(envWrite?.reason ?? "", /denyPaths|Environment files/i);
  assert.equal(envEdit?.block, true);
  assert.match(envEdit?.reason ?? "", /denyPaths|Environment files/i);
  assert.equal(credentialWrite?.block, true);
  assert.match(credentialWrite?.reason ?? "", /Credential-like|Credential/i);
  assert.equal(readOnlyWrite?.block, true);
  assert.match(readOnlyWrite?.reason ?? "", /read-only|readOnlyPaths/i);
  assert.equal(zeroAccessWrite?.block, true);
  assert.match(zeroAccessWrite?.reason ?? "", /zeroAccessPaths/i);
  assert.equal(protectedCredentialWrite?.block, true);
  assert.match(protectedCredentialWrite?.reason ?? "", /Credential-like|protectedCredentialPaths/i);

  await writeFile(join(cwd, "audit.sh"), "#!/bin/sh\naws sts get-caller-identity\n", "utf8");
  const execution = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "bash audit.sh" } }, ctx);

  assert.equal(execution?.block, true);
  assert.match(execution?.reason ?? "", /local script|Cloud CLI|aws/i);
  stopGuardMeSession(ctx);
});

test("bash local script execution inspects script content before running", async () => {
  const { cwd, ctx } = await createGuardContext();
  await writeFile(join(cwd, "azure-cli-config-audit.sh"), "#!/bin/sh\naz account show\n", "utf8");

  const blocked = await evaluateGuardedToolCall({
    toolName: "bash",
    input: { command: "./azure-cli-config-audit.sh --output report.txt" },
  }, ctx);

  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /local script|Cloud CLI|az/i);
  stopGuardMeSession(ctx);
});

function pathIdentityPromptSpy(t, ctx) {
  ctx.hasUI = true;
  ctx.mode = "tui";
  const prompt = t.mock.fn(async () => undefined);
  ctx.ui.custom = prompt;
  ctx.ui.select = prompt;
  return prompt;
}

test("path-identity: derived package path errors block even with a fallback allow", async (t) => {
  const { cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\nallowCommands:\n  - pattern: "npm run *"\n  - pattern: "local-script:package.json"\n',
  });
  t.after(() => stopGuardMeSession(ctx));
  const prompt = pathIdentityPromptSpy(t, ctx);
  await mkdir(join(cwd, "ready"));
  await writeFile(join(cwd, "ready", "note.txt"), "ordinary text\n");
  await writeFile(join(cwd, "regular.txt"), "not a directory\n");
  await writeFile(join(cwd, "package.json"), JSON.stringify({
    scripts: { old: "cat ready/note.txt", fresh: "echo sample > ready/new.txt", invalid: "cat regular.txt/leaf.txt" },
  }));
  const evaluate = (name) => evaluateGuardedToolCall({ toolName: "bash", input: { command: `npm run ${name}` } }, ctx);

  assert.equal(await evaluate("old"), undefined, "existing ordinary file");
  assert.equal(await evaluate("fresh"), undefined, "ordinary new leaf");
  const first = await evaluate("invalid");
  const retry = await evaluate("invalid");
  assert.equal(prompt.mock.callCount(), 0);
  assert.equal(first?.block, true, "matching fallback rule cannot allow an unresolved derived path");
  assert.match(first.reason, /could not safely resolve one or more tool paths/i);
  assert.deepEqual(retry, first, "retry stays a final resolution block");
});

test("path-identity: a derived package error never becomes an approval on retry", async (t) => {
  const { cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\nallowCommands:\n  - pattern: "npm run invalid"\n',
  });
  t.after(() => stopGuardMeSession(ctx));
  const prompt = pathIdentityPromptSpy(t, ctx);
  await writeFile(join(cwd, "regular.txt"), "not a directory\n");
  await writeFile(join(cwd, "package.json"), JSON.stringify({ scripts: { invalid: "cat regular.txt/leaf.txt" } }));
  const event = { toolName: "bash", input: { command: "npm run invalid" } };
  const first = await evaluateGuardedToolCall(event, ctx);
  const retry = await evaluateGuardedToolCall(event, ctx);

  assert.equal(first?.block, true);
  assert.equal(retry?.block, true);
  assert.equal(prompt.mock.callCount(), 0, "an unresolved path must not enter the approval UI on retry");
  assert.match(first.reason, /could not safely resolve one or more tool paths/i);
  assert.deepEqual(retry, first, "retry stays a final resolution block");
});

test("path-identity: shell home-like operands block if their spelling is ambiguous", async () => {
  const { cwd, ctx, home } = await createGuardContext();
  try {
    await mkdir(join(cwd, "~"));
    await mkdir(home, { recursive: true });
    await writeFile(join(cwd, "~", "note.txt"), "ordinary project data");
    await writeFile(join(home, "note.txt"), "ordinary home data");
    for (const command of ['cat "~/note.txt"', "cat ~/note.txt"]) {
      const result = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd, home);
      assert.match(result.error ?? "", /could not safely resolve/);
    }
    const direct = await mapToolCallToPolicyRequest({ toolName: "read", input: { path: "@~/note.txt" } }, cwd, home);
    assert.equal(direct.request?.targets[0]?.canonicalPath, join(home, "note.txt"));
  } finally {
    stopGuardMeSession(ctx);
  }
});

test("expanded shell content above the inspection limit blocks without approval", async (t) => {
  const { cwd, ctx } = await createGuardContext();
  t.after(() => stopGuardMeSession(ctx));
  const prompt = pathIdentityPromptSpy(t, ctx);
  const value = "x".repeat(1024);
  const words = Array.from({ length: 256 }, () => '"$label"').join(" ");
  // The file is small; only its expanded, harmless echo exceeds the limit.
  await writeFile(join(cwd, "report.sh"), `#!/bin/sh
label=${value}
echo ${words}
`);
  const event = { toolName: "bash", input: { command: "sh report.sh" } };

  const first = await evaluateGuardedToolCall(event, ctx);
  assert.equal(first?.block, true);
  assert.match(first.reason, /too large to inspect safely/);
  assert.deepEqual(await evaluateGuardedToolCall(event, ctx), first);
  assert.equal(prompt.mock.callCount(), 0);
});

test("inspectable expanded shell content still checks nested scripts", async (t) => {
  const { cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\ndenyCommands:\n  - pattern: "printf blocked"\n',
  });
  t.after(() => stopGuardMeSession(ctx));
  await writeFile(join(cwd, "report.sh"), '#!/bin/sh\nstep=./step.sh\nsh "$step"\n');
  const step = join(cwd, "step.sh");
  await writeFile(step, "#!/bin/sh\nprintf ready\n");
  const event = { toolName: "bash", input: { command: "sh report.sh" } };
  assert.equal(await evaluateGuardedToolCall(event, ctx), undefined);

  await writeFile(step, "#!/bin/sh\nprintf blocked\n");
  const result = await evaluateGuardedToolCall(event, ctx);
  assert.equal(result?.block, true);
  assert.match(result.reason, /local script .*step\.sh before execution/i);
});

test("path-identity: a directory change with different logical and physical destinations fails closed", async (t) => {
  const { root, cwd, ctx } = await createGuardContext();
  t.after(() => stopGuardMeSession(ctx));
  const prompt = pathIdentityPromptSpy(t, ctx);
  const inside = join(cwd, "inside");
  await mkdir(join(inside, "child"), { recursive: true });
  await symlink(join(inside, "child"), join(root, "linked"));
  const call = (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);

  assert.equal(await call("cd inside/child/.."), undefined);
  const command = "cd ../linked/..";
  const first = await call(command);
  assert.equal(first?.block, true);
  assert.match(first.reason, /could not safely resolve one or more tool paths/i);
  assert.deepEqual(await call(command), first);
  assert.equal(prompt.mock.callCount(), 0);
});

test("path-identity: relative script checks use the verified directory after a change", async (t) => {
  const { cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\ndenyCommands:\n  - pattern: "printf blocked"\n',
  });
  t.after(() => stopGuardMeSession(ctx));
  const scope = join(cwd, "scope");
  await mkdir(join(scope, "child"), { recursive: true });
  await writeFile(join(cwd, "entry.sh"), "#!/bin/sh\nprintf ready\n");
  await writeFile(join(scope, "entry.sh"), "#!/bin/sh\nprintf blocked\n");
  await writeFile(join(cwd, "run.sh"), "#!/bin/sh\ncd scope/child/..\nsh entry.sh\n");
  const event = { toolName: "bash", input: { command: "sh run.sh" } };
  const denied = await evaluateGuardedToolCall(event, ctx);
  assert.equal(denied?.block, true);
  assert.match(denied.reason, /local script .*entry\.sh before execution/i);

  await writeFile(join(scope, "entry.sh"), "#!/bin/sh\nprintf ready\n");
  assert.equal(await evaluateGuardedToolCall(event, ctx), undefined);
});

test("path-identity: nested PWD uses the same verified directory as a relative child", async (t) => {
  const { cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\ndenyCommands:\n  - pattern: "printf blocked"\n',
  });
  t.after(() => stopGuardMeSession(ctx));
  const scope = join(cwd, "scope");
  await mkdir(scope);
  await writeFile(join(cwd, "entry.sh"), "#!/bin/sh\nprintf ready\n");
  await writeFile(join(scope, "entry.sh"), "#!/bin/sh\nprintf blocked\n");
  await writeFile(join(cwd, "run.sh"), "#!/bin/sh\ncd scope\nsh parent.sh\n");
  const event = { toolName: "bash", input: { command: "sh run.sh" } };
  for (const operand of ["entry.sh", '"$PWD/entry.sh"']) {
    await writeFile(join(scope, "parent.sh"), `#!/bin/sh\nsh ${operand}\n`);
    const denied = await evaluateGuardedToolCall(event, ctx);
    assert.equal(denied?.block, true, operand);
    assert.match(denied.reason, /local script .*entry\.sh before execution/i);
  }
});

test("path-identity: nested TMPDIR selection cannot substitute the scratch root after reassignment", async (t) => {
  const { cwd, ctx } = await createGuardContext();
  t.after(() => stopGuardMeSession(ctx));
  const prompt = pathIdentityPromptSpy(t, ctx);
  const previous = process.env.TMPDIR;
  const scratch = await mkdtemp(join(tmpdir(), "guardme-nested-tmpdir-"));
  process.env.TMPDIR = scratch;
  t.after(async () => {
    if (previous === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = previous;
    await rm(scratch, { recursive: true, force: true });
  });
  const narrow = join(scratch, "subdir");
  await mkdir(narrow);
  await writeFile(join(scratch, "entry.sh"), "#!/bin/sh\nprintf root\n");
  await writeFile(join(narrow, "entry.sh"), "#!/bin/sh\nprintf subdir\n");
  const parent = join(cwd, "inner.sh");
  const event = { toolName: "bash", input: { command: "sh inner.sh" } };
  await writeFile(parent, '#!/bin/sh\nsh "$TMPDIR/entry.sh"\n');
  assert.equal(await evaluateGuardedToolCall(event, ctx), undefined);

  await writeFile(parent, '#!/bin/sh\nTMPDIR="$TMPDIR/subdir"\nsh "$TMPDIR/entry.sh"\n');
  const denied = await evaluateGuardedToolCall(event, ctx);
  assert.equal(denied?.block, true);
  assert.match(denied.reason, /unresolved shell path/);
  assert.deepEqual(await evaluateGuardedToolCall(event, ctx), denied);
  assert.equal(prompt.mock.callCount(), 0);
});

test("path-identity: a caller override cannot select an uninspected child through TMPDIR", async (t) => {
  const { cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\ndenyCommands:\n  - pattern: "printf blocked"\n',
  });
  const prompt = pathIdentityPromptSpy(t, ctx);
  const previous = process.env.TMPDIR;
  const scratch = await mkdtemp(join(tmpdir(), "guardme-inherited-tmpdir-"));
  process.env.TMPDIR = scratch;
  t.after(async () => {
    stopGuardMeSession(ctx);
    if (previous === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = previous;
    await rm(scratch, { recursive: true, force: true });
  });
  const invocation = join(scratch, "invocation");
  await mkdir(invocation);
  await writeFile(join(scratch, "entry.sh"), "#!/bin/sh\nprintf ready\n");
  await writeFile(join(invocation, "entry.sh"), "#!/bin/sh\nprintf blocked\n");
  await writeFile(join(cwd, "inner.sh"), '#!/bin/sh\nsh "$TMPDIR/entry.sh"\n');
  const call = (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
  assert.equal(await call("sh inner.sh"), undefined);

  // Check both the tool invocation and an inspected caller, without running either.
  await writeFile(join(cwd, "outer.sh"), `#!/bin/sh\nexport TMPDIR=${invocation}\nsh inner.sh\n`);
  for (const command of [`TMPDIR=${invocation} sh inner.sh`, "env -i sh inner.sh", "sh outer.sh"]) {
    const denied = await call(command);
    assert.equal(denied?.block, true, command);
    assert.match(denied.reason, /unresolved shell path/);
    assert.deepEqual(await call(command), denied);
  }
  assert.equal(prompt.mock.callCount(), 0);
});

test("path-identity: a script alias cannot substitute the referent directory for dirname of the invocation", async (t) => {
  const { root, cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\ndenyCommands:\n  - pattern: "printf blocked"\n',
  });
  t.after(() => stopGuardMeSession(ctx));
  const prompt = pathIdentityPromptSpy(t, ctx);
  const invocation = join(root, "invocation");
  await mkdir(invocation);
  await writeFile(join(cwd, "run.sh"), '#!/bin/sh\nsh "$(dirname "$0")/entry.sh"\n', { mode: 0o755 });
  await writeFile(join(cwd, "entry.sh"), "#!/bin/sh\nprintf ready\n");
  await writeFile(join(invocation, "entry.sh"), "#!/bin/sh\nprintf blocked\n");
  await symlink(join(cwd, "run.sh"), join(invocation, "run.sh"));
  const call = (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
  assert.equal(await call("./run.sh"), undefined);

  const command = "../invocation/run.sh";
  const denied = await call(command);
  assert.equal(denied?.block, true);
  assert.match(denied.reason, /invocation directory/);
  assert.deepEqual(await call(command), denied);
  assert.equal(prompt.mock.callCount(), 0);
});

test("path-identity: a later directory change retains the verified logical spelling", async (t) => {
  const { cwd, ctx } = await createGuardContext();
  t.after(() => stopGuardMeSession(ctx));
  const prompt = pathIdentityPromptSpy(t, ctx);
  const scope = join(cwd, "scope");
  const physical = join(cwd, "physical", "child");
  await mkdir(scope);
  await mkdir(physical, { recursive: true });
  await symlink(physical, join(scope, "linked"));
  await writeFile(join(cwd, "run.sh"), "#!/bin/sh\ncd scope/linked\nsh entry.sh\n");
  await writeFile(join(physical, "entry.sh"), "#!/bin/sh\ncd ..\n");
  const event = { toolName: "bash", input: { command: "sh run.sh" } };

  const first = await evaluateGuardedToolCall(event, ctx);
  assert.equal(first?.block, true);
  assert.match(first.reason, /could not safely resolve one or more tool paths/i);
  assert.deepEqual(await evaluateGuardedToolCall(event, ctx), first);
  assert.equal(prompt.mock.callCount(), 0);
});

test("path-identity: nested-only derived path errors block rather than skip", async (t) => {
  const { cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\nallowCommands:\n  - pattern: "bash check-path.sh"\n  - pattern: "cat *"\n',
  });
  t.after(() => stopGuardMeSession(ctx));
  const prompt = pathIdentityPromptSpy(t, ctx);
  await mkdir(join(cwd, "scope"));
  await mkdir(join(cwd, "documents"));
  await writeFile(join(cwd, "documents", "note.txt"), "ordinary text\n");
  await writeFile(join(cwd, "scope", "documents"), "not a directory\n");
  // The whole-file inventory can resolve the project-relative name. The existing nested inspection base cannot.
  await writeFile(join(cwd, "check-path.sh"), "#!/bin/sh\ncd scope\ncat documents/note.txt\n");
  const event = { toolName: "bash", input: { command: "bash check-path.sh" } };
  const first = await evaluateGuardedToolCall(event, ctx);
  const retry = await evaluateGuardedToolCall(event, ctx);
  assert.equal(prompt.mock.callCount(), 0);
  assert.equal(first?.block, true, "nested-only inspection must not skip the failed derivation");
  assert.match(first.reason, /could not safely resolve one or more tool paths/i);
  assert.deepEqual(retry, first, "retry stays a final resolution block");
});

test("path-identity: nested-only inspection still checks a mapped process read", async (t) => {
  const { cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\nallowCommands:\n  - pattern: "bash check-path.sh"\n  - pattern: "cat *"\n',
  });
  t.after(() => stopGuardMeSession(ctx));
  const prompt = pathIdentityPromptSpy(t, ctx);
  const scope = join(cwd, "scope");
  const localFile = join(cwd, "note.txt");
  const alias = join(scope, "note.txt");
  const virtualIdentity = "/proc/987654321/environ";
  await mkdir(scope);
  await writeFile(localFile, "ordinary text\n");
  await writeFile(join(cwd, "check-path.sh"), "#!/bin/sh\ncd scope\ncat note.txt\n");

  const directory = await fs.stat(scope);
  const file = await fs.stat(localFile);
  const { lstat, readdir, stat } = fs;
  const isVirtual = (path) => typeof path === "string" && (path === "/proc" || path.startsWith("/proc/"));
  const virtualEntries = new Map([["/proc", ["987654321"]], ["/proc/987654321", ["environ"]]]);
  t.mock.method(fs, "readdir", async (path) => {
    if (isVirtual(path)) return virtualEntries.get(path) ?? [];
    const entries = await readdir(path);
    if (path === scope) entries.push("note.txt");
    return entries;
  });
  t.mock.method(fs, "lstat", (path, ...args) => {
    if (path === alias) return Promise.resolve({ isSymbolicLink: () => true });
    if (!isVirtual(path)) return lstat(path, ...args);
    return Promise.resolve(path === virtualIdentity ? file : directory);
  });
  t.mock.method(fs, "stat", (path, ...args) => {
    if (path === alias || path === virtualIdentity) return Promise.resolve(file);
    return isVirtual(path) ? Promise.resolve(directory) : stat(path, ...args);
  });
  const { readlink } = fs;
  t.mock.method(fs, "readlink", (path, ...args) => {
    if (path === alias) return Promise.resolve(virtualIdentity);
    if (isVirtual(path)) return Promise.reject(new TypeError("Unexpected readlink in virtual procfs"));
    return readlink(path, ...args);
  });
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });

  const result = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "bash check-path.sh" } }, ctx);
  assert.equal(result?.block, true);
  assert.match(result.reason, /blocks reads of process and thread environment files/);
  assert.equal(prompt.mock.callCount(), 0);
});

test("bash package script execution inspects package.json scripts before running", async () => {
  const { cwd, ctx } = await createGuardContext();
  await writeFile(
    join(cwd, "package.json"),
    JSON.stringify({ scripts: { pretest: "echo preparing", test: "aws sts get-caller-identity", posttest: "echo done" } }, null, 2),
    "utf8",
  );

  const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "npm test -- --watch" } }, ctx);

  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /local script|package\.json|Cloud CLI|aws/i);

  await writeFile(
    join(cwd, "package.json"),
    JSON.stringify({ scripts: { test: "node --test test/*.test.mjs" } }, null, 2),
    "utf8",
  );
  const safe = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "npm test" } }, ctx);
  assert.equal(safe, undefined);
  stopGuardMeSession(ctx);
});

test("bash package script inspection respects path policy before reading package.json", async () => {
  const { cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\ndenyPaths:\n  - pattern: "package.json"\n    actions: [read]\n',
  });
  await writeFile(join(cwd, "package.json"), JSON.stringify({ scripts: { test: "echo ok" } }), "utf8");

  const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "npm test" } }, ctx);

  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /package script inspection|Path denied|denied by local policy/i);
  stopGuardMeSession(ctx);
});

test("bash package script inspection follows package manager cwd options", async () => {
  const { root, cwd, ctx } = await createGuardContext();
  await mkdir(join(cwd, "packages", "app"), { recursive: true });
  await writeFile(
    join(cwd, "packages", "app", "package.json"),
    JSON.stringify({ scripts: { test: "aws sts get-caller-identity" } }),
    "utf8",
  );

  const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "npm --prefix packages/app test" } }, ctx);

  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /local script|package\.json|Cloud CLI|aws/i);

  const outside = join(root, "outside-package");
  await mkdir(outside, { recursive: true });
  await writeFile(join(outside, "package.json"), JSON.stringify({ scripts: { test: "echo ok" } }), "utf8");

  const outsideBlocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: `npm --prefix ${outside} test` } }, ctx);

  assert.equal(outsideBlocked?.block, true);
  assert.match(outsideBlocked?.reason ?? "", /package script inspection|Outside-project read requires/i);

  const outsideTrailingOptionBlocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: `npm test --prefix ${outside}` } }, ctx);

  assert.equal(outsideTrailingOptionBlocked?.block, true);
  assert.match(outsideTrailingOptionBlocked?.reason ?? "", /package script inspection|Outside-project read requires/i);
  stopGuardMeSession(ctx);
});

test("concurrent coaching warnings merge into session state", async () => {
  const { ctx } = await createGuardContext();

  const [first, second] = await Promise.all([
    evaluateGuardedToolCall({ toolName: "bash", input: { command: "brave https://example.com" } }, ctx),
    evaluateGuardedToolCall({ toolName: "bash", input: { command: "open -a Brave https://example.com" } }, ctx),
  ]);

  assert.equal(first?.block, true);
  assert.equal(second?.block, true);
  assert.equal(getGuardMeSessionState()?.warnings.warnedFingerprints.size, 2);
  stopGuardMeSession(ctx);
});

test("generic browser launch commands default-deny and repeat fails closed without UI", async () => {
  const { home, cwd, ctx } = await createGuardContext();
  const statePaths = resolveStatePaths(cwd, home);

  const first = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "brave https://example.com" } }, ctx);
  const second = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "brave https://example.com" } }, ctx);
  const open = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "open -a Brave https://example.com" } }, ctx);
  const jsonl = await readFile(statePaths.localStatePath, "utf8");

  assert.equal(first?.block, true);
  assert.match(first?.reason ?? "", /No allowCommands rule matches|unclassified shell commands/);
  assert.equal(second?.block, true);
  assert.match(second?.reason ?? "", /requires user approval|no UI/i);
  assert.equal(open?.block, true);
  assert.match(open?.reason ?? "", /No allowCommands rule matches|unclassified shell commands/);
  assert.equal(JSON.parse(jsonl.trim().split("\n")[0]).reasonCode, "policy-missing-command");
  stopGuardMeSession(ctx);
});

test("custom runs preserve pending guidance for exactly one subsequent user run", async () => {
  const { cwd, ctx } = await createGuardContext();
  const handlers = new Map();
  registerGuidance({
    on: (name, handler) => handlers.set(name, handler),
  });
  const beforeAgentStart = handlers.get("before_agent_start");
  assert.equal(typeof beforeAgentStart, "function");

  try {
    const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "brave https://example.com" } }, ctx);
    assert.equal(blocked?.block, true);
    const pending = getGuardMeSessionState()?.lastGuidance;
    assert.ok(pending);

    const customResult = await beforeAgentStart(createBeforeAgentStartEvent(cwd, "custom"), ctx);
    assert.equal(customResult, undefined);
    assert.strictEqual(getGuardMeSessionState()?.lastGuidance, pending);

    const userResult = await beforeAgentStart(createBeforeAgentStartEvent(cwd, "user"), ctx);
    assert.equal(userResult.message.customType, "guardme-guidance");
    assert.equal(userResult.message.display, true);
    assert.match(userResult.message.content, /WARNINGS & DECISIONS/);
    assert.match(userResult.message.content, /GuardMe blocked the previous bash:shell request/);
    assert.match(userResult.message.content, /allowCommands/);
    assert.equal(getGuardMeSessionState()?.lastGuidance, undefined);

    assert.equal(await beforeAgentStart(createBeforeAgentStartEvent(cwd, "user"), ctx), undefined);
  } finally {
    stopGuardMeSession(ctx);
  }
});

test("guidance is absent without pending state for custom, user, legacy, and empty events", async () => {
  const { cwd, ctx } = await createGuardContext();
  const handlers = new Map();
  registerGuidance({
    on: (name, handler) => handlers.set(name, handler),
  });
  const beforeAgentStart = handlers.get("before_agent_start");
  assert.equal(typeof beforeAgentStart, "function");

  try {
    for (const event of [createBeforeAgentStartEvent(cwd, "custom"), createBeforeAgentStartEvent(cwd, "user"), createBeforeAgentStartEvent(cwd), {}]) {
      assert.equal(await beforeAgentStart(event, ctx), undefined);
      assert.equal(getGuardMeSessionState()?.lastGuidance, undefined);
    }
  } finally {
    stopGuardMeSession(ctx);
  }
});

test("legacy Pi 1.1.0 user events without messageType receive pending guidance once", async () => {
  const { cwd, ctx } = await createGuardContext();
  const handlers = new Map();
  registerGuidance({
    on: (name, handler) => handlers.set(name, handler),
  });
  const beforeAgentStart = handlers.get("before_agent_start");
  assert.equal(typeof beforeAgentStart, "function");

  try {
    const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "brave https://example.com" } }, ctx);
    assert.equal(blocked?.block, true);
    const result = await beforeAgentStart(createBeforeAgentStartEvent(cwd), ctx);

    assert.equal(result.message.customType, "guardme-guidance");
    assert.match(result.message.content, /GuardMe blocked the previous bash:shell request/);
    assert.equal(result.message.display, true);
    assert.equal(getGuardMeSessionState()?.lastGuidance, undefined);
    assert.equal(await beforeAgentStart(createBeforeAgentStartEvent(cwd), ctx), undefined);
  } finally {
    stopGuardMeSession(ctx);
  }
});

test("blocked policy-missing attempts inject concise follow-up guidance", async () => {
  const { ctx } = await createGuardContext();
  const handlers = new Map();
  registerGuidance({
    on: (name, handler) => handlers.set(name, handler),
  });

  await evaluateGuardedToolCall({ toolName: "bash", input: { command: "brave https://example.com" } }, ctx);
  const result = await handlers.get("before_agent_start")?.({}, ctx);

  assert.equal(result.message.customType, "guardme-guidance");
  assert.match(result.message.content, /GuardMe blocked the previous bash:shell request/);
  assert.match(result.message.content, /allowCommands/);
  assert.equal(result.message.display, true);
  stopGuardMeSession(ctx);
});

test("blocked follow-up guidance stays redacted and sanitized across repeated custom runs", async () => {
  const { cwd, ctx } = await createGuardContext();
  const handlers = new Map();
  registerGuidance({
    on: (name, handler) => handlers.set(name, handler),
  });
  const beforeAgentStart = handlers.get("before_agent_start");
  assert.equal(typeof beforeAgentStart, "function");

  try {
    const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "brave --token supersecret \u001B[31mhttps://example.com" } }, ctx);
    assert.equal(blocked?.block, true);

    for (const display of [false, true]) {
      const customEvent = createBeforeAgentStartEvent(cwd, "custom");
      customEvent.message.display = display;
      assert.equal(await beforeAgentStart(customEvent, ctx), undefined);
    }
    const result = await beforeAgentStart(createBeforeAgentStartEvent(cwd, "user"), ctx);

    assert.equal(result.message.customType, "guardme-guidance");
    assert.equal(result.message.display, true);
    assert.doesNotMatch(result.message.content, /supersecret/);
    assert.equal(result.message.content.includes("\u001B"), false);
    assert.match(result.message.content, /--token <redacted>/);
  } finally {
    stopGuardMeSession(ctx);
  }
});

test("blocked follow-up guidance includes the relevant matched rule without dumping policy files", async () => {
  const { ctx } = await createGuardContext({
    globalPolicy: 'version: 1\ndenyCommands:\n  - pattern: "blocked-tool --token supersecret"\n    reason: "Global test denial."\n',
    localPolicy: 'version: 1\nallowCommands:\n  - pattern: "npm test*"\n    reason: "Local test allow."\n',
  });
  const handlers = new Map();
  registerGuidance({
    on: (name, handler) => handlers.set(name, handler),
  });

  await evaluateGuardedToolCall({ toolName: "bash", input: { command: "blocked-tool --token supersecret" } }, ctx);
  const result = await handlers.get("before_agent_start")?.({}, ctx);
  const content = result.message.content;

  assert.match(content, /WARNINGS & DECISIONS/);
  assert.match(content, /Matched rules:/);
  assert.match(content, /denyCommands blocked-tool --token <redacted>/);
  assert.match(content, /Global test denial/);
  assert.doesNotMatch(content, /GuardMe policy files/);
  assert.doesNotMatch(content, /Local test allow/);
  assert.doesNotMatch(content, /supersecret/);
  stopGuardMeSession(ctx);
});

test("bash tool calls are classified and blocked or allowed by policy", async () => {
  const { root, cwd, ctx } = await createGuardContext();
  const outside = join(root, "outside.txt");
  await writeFile(outside, "outside\n", "utf8");
  await writeFile(join(cwd, "README.md"), "readme\n", "utf8");
  await writeFile(join(cwd, ".env"), "SECRET=redacted\n", "utf8");

  const allowed = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "npm test -- --help" } }, ctx);
  const cloud = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "aws sts get-caller-identity" } }, ctx);
  const copyCredential = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "cp .env copied.env" } }, ctx);
  const globCredential = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "cat .env*" } }, ctx);
  const outsideRead = await evaluateGuardedToolCall({ toolName: "bash", input: { command: `grep outside < ${outside}` } }, ctx);
  const broadShellGrep = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "grep -R SECRET ." } }, ctx);
  const absoluteBroadShellGrep = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "/usr/bin/grep -R SECRET ." } }, ctx);
  const compoundBroadShellGrep = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "chmod 600 README.md && grep -R SECRET ." } }, ctx);
  const broadShellFind = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find -name '*'" } }, ctx);
  const safeShellFind = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find -name '*.ts'" } }, ctx);
  const discardedFindErrors = await evaluateGuardedToolCall({
    toolName: "bash",
    input: { command: "find .github -maxdepth 3 -type f -print 2>/dev/null" },
  }, ctx);
  const wildcardAllowCompound = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "npm test && find build -delete" } }, ctx);
  const dangerousWithOutsideRead = await evaluateGuardedToolCall({ toolName: "bash", input: { command: `find build -delete && cat ${outside}` } }, ctx);
  const dangerous = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find build -delete" } }, ctx);

  assert.equal(allowed, undefined);
  assert.equal(cloud?.block, true);
  assert.match(cloud?.reason ?? "", /Cloud CLI/);
  assert.equal(copyCredential?.block, true);
  assert.match(copyCredential?.reason ?? "", /Environment files|Credential/i);
  assert.equal(globCredential?.block, true);
  assert.match(globCredential?.reason ?? "", /Credential|Environment files/i);
  // Reads are open across the system; only credential files stay unreadable.
  assert.equal(outsideRead, undefined);
  assert.equal(broadShellGrep, undefined);
  assert.equal(absoluteBroadShellGrep, undefined);
  assert.equal(compoundBroadShellGrep, undefined);
  assert.equal(broadShellFind, undefined);
  assert.equal(safeShellFind, undefined);
  assert.equal(discardedFindErrors, undefined);
  assert.equal(wildcardAllowCompound?.block, true);
  assert.match(wildcardAllowCompound?.reason ?? "", /GuardMe coaching|Recursive force deletion/);
  assert.equal(dangerousWithOutsideRead?.block, true);
  assert.match(dangerousWithOutsideRead?.reason ?? "", /GuardMe coaching|find -delete/);
  assert.equal(dangerous?.block, true);
  assert.match(dangerous?.reason ?? "", /GuardMe coaching|Recursive force deletion/);
  stopGuardMeSession(ctx);
});

test("find -L keeps its explicit root and reports conservative symlink traversal", async () => {
  const { cwd, ctx } = await createGuardContext();
  await writeFile(join(cwd, ".env"), "SECRET=redacted\n", "utf8");
  await mkdir(join(cwd, "node_modules", "pkg"), { recursive: true });

  const blocked = await evaluateGuardedToolCall({
    toolName: "bash",
    input: { command: "find -L node_modules/pkg -maxdepth 2 -type f" },
  }, ctx);
  const mapped = await mapToolCallToPolicyRequest(
    { toolName: "bash", input: { command: "find -L node_modules/pkg -maxdepth 2 -type f" } },
    cwd,
  );

  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /symbolic links|symlink/i);
  assert.doesNotMatch(blocked?.reason ?? "", /Environment files|\.env/);
  assert.equal("request" in mapped ? mapped.request.targets.some((target) => target.raw === ".") : true, false);
  assert.equal("request" in mapped ? mapped.request.targets.some((target) => target.raw === "node_modules/pkg") : false, true);
  stopGuardMeSession(ctx);
});

test("compound discovery segments inspect only their own roots", async () => {
  const { cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\nallowCommands:\n  - pattern: "readlink *"\n',
  });
  await writeFile(join(cwd, ".env"), "SECRET=redacted\n", "utf8");
  await mkdir(join(cwd, "scoped", "find-root"), { recursive: true });
  await mkdir(join(cwd, "scoped", "grep-root"), { recursive: true });
  await writeFile(join(cwd, "scoped", "find-root", "index.ts"), "export {};\n", "utf8");
  await writeFile(join(cwd, "scoped", "grep-root", "index.ts"), "const needle = true;\n", "utf8");

  const findResult = await evaluateGuardedToolCall({
    toolName: "bash",
    input: { command: "ls . && find scoped/find-root -type f" },
  }, ctx);
  const grepResult = await evaluateGuardedToolCall({
    toolName: "bash",
    input: { command: "readlink . && grep -R needle scoped/grep-root" },
  }, ctx);
  const rgResult = await evaluateGuardedToolCall({
    toolName: "bash",
    input: { command: "ls . && rg needle scoped/grep-root" },
  }, ctx);

  assert.equal(findResult, undefined);
  assert.equal(grepResult, undefined);
  assert.equal(rgResult, undefined);
  stopGuardMeSession(ctx);
});

test("broad content searches are allowed while credential-seeking discovery patterns are approval-gated", async () => {
  const { cwd, ctx } = await createGuardContext();
  await writeFile(join(cwd, ".env"), "SECRET=redacted\n", "utf8");
  await writeFile(join(cwd, "notes.txt"), "TODO\n", "utf8");

  const broadSearch = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "rg TODO" } }, ctx);
  const scopedSearch = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "rg TODO notes.txt" } }, ctx);
  const directRead = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "cat .env" } }, ctx);
  const envNameHunt = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find . -name '.env*'" } }, ctx);
  const credentialHuntFirst = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find . -name '*secret*'" } }, ctx);
  const credentialHuntRepeat = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find . -name '*secret*'" } }, ctx);
  const credentialGlobTool = await evaluateGuardedToolCall({ toolName: "grep", input: { pattern: "SECRET", glob: "*secret*" } }, ctx);

  assert.equal(broadSearch, undefined);
  assert.equal(scopedSearch, undefined);
  assert.equal(directRead?.block, true);
  assert.match(directRead?.reason ?? "", /Credential-like file read/);
  assert.equal(envNameHunt?.block, true);
  assert.match(envNameHunt?.reason ?? "", /Credential-like file reference/);
  assert.equal(credentialHuntFirst?.block, true);
  assert.match(credentialHuntFirst?.reason ?? "", /traverse protected path/);
  assert.match(credentialHuntFirst?.reason ?? "", /GuardMe coaching/);
  assert.equal(credentialHuntRepeat?.block, true);
  assert.match(credentialHuntRepeat?.reason ?? "", /requires user approval|WARNINGS & DECISIONS/);
  assert.equal(credentialGlobTool?.block, true);
  assert.match(credentialGlobTool?.reason ?? "", /traverse protected path/);
  stopGuardMeSession(ctx);
});

test("destructive shell commands cannot target directories containing protected metadata", async () => {
  const { cwd, ctx } = await createGuardContext();
  await mkdir(join(cwd, ".git"), { recursive: true });
  await mkdir(join(cwd, "vendor", "module", ".git"), { recursive: true });
  await mkdir(join(cwd, "config"), { recursive: true });
  await writeFile(join(cwd, "config", ".env.local"), "TOKEN=redacted\n", "utf8");

  const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find . -delete" } }, ctx);
  const nestedBlocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "rm -rf vendor" } }, ctx);
  const envTemplateBlocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "rm -rf config" } }, ctx);

  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /Repository metadata|deleted|renamed|moved/i);
  assert.equal(nestedBlocked?.block, true);
  assert.match(nestedBlocked?.reason ?? "", /Repository metadata|deleted|renamed|moved/i);
  assert.equal(envTemplateBlocked?.block, true);
  assert.match(envTemplateBlocked?.reason ?? "", /Env file variants|credential classifier/i);
  stopGuardMeSession(ctx);
});

test("compound shell scripts protect each path under its own segment's action", async () => {
  const { cwd, ctx } = await createGuardContext();
  await mkdir(join(cwd, ".git"), { recursive: true });
  await writeFile(join(cwd, ".git", "HEAD"), "ref: refs/heads/main\n", "utf8");
  await mkdir(join(cwd, "infra", "modules", "x"), { recursive: true });
  await writeFile(join(cwd, "infra", "main.tf"), "", "utf8");
  await writeFile(join(cwd, "infra", "modules", "x", "main.tf"), "", "utf8");
  await mkdir(join(cwd, "vendor", "module", ".git"), { recursive: true });
  await writeFile(join(cwd, "src.txt"), "", "utf8");

  const cleanupScript = (deleteLines) => [
    "set -eu",
    "printf '%s\\n' 'Created paths before cleanup:'",
    "find infra -print | sort",
    deleteLines,
    "printf '%s\\n' 'Cleanup verification:'",
    "test ! -e infra",
    "printf '%s\\n' 'PASS: infra removed'",
    "printf '%s\\n' 'Top-level entries after cleanup:'",
    "find . -maxdepth 1 -mindepth 1 -print | sort",
  ].join("\n");

  // Deletes of plain project paths pass whatever list/read/test segments surround them.
  for (const command of [
    cleanupScript("rm -rf infra"),
    cleanupScript("rm infra/main.tf\nrmdir infra"),
    "rm -rf infra",
    "rm infra/main.tf",
    "rmdir infra/modules/x",
    "find . -maxdepth 1 -print | sort\nrm -rf infra\nfind . -maxdepth 1 -print | sort",
    "ls . && rm infra/main.tf && ls .",
    "rm infra/modules/x/main.tf && rmdir infra/modules/x && find . -type d | sort",
    "rm ./infra/main.tf; rmdir ./infra/modules/x; ls -la .",
    "rm infra/main.tf; ls .git",
    "rm infra/main.tf; cat .git/HEAD",
    "set -eu\ntest -e infra && rm -rf infra\necho done",
    "echo hi > infra/notes.txt && rm infra/notes.txt",
  ]) {
    assert.equal(await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx), undefined, command);
  }

  // Anything that really deletes, moves or renames .git stays refused, alone or next to a legal delete.
  for (const command of [
    "rm -rf .git",
    "rm -rf infra/.git",
    "rm -rf .",
    "rm -rf ./",
    "mv .git x",
    "rm infra/main.tf && rm -rf .git",
    "rm infra/main.tf; mv .git backup",
    "find . -maxdepth 1 -print | sort; rm -rf .",
    "ls . && rm -rf vendor",
    "echo hi > infra/notes.txt && mv .git x",
    "echo hi > infra/notes.txt && rm -rf vendor",
  ]) {
    const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
    assert.equal(blocked?.block, true, command);
    assert.match(blocked?.reason ?? "", /Repository metadata|\.git metadata/, command);
  }
  const glob = { toolName: "bash", input: { command: "rm -rf *" } };
  const blockedGlob = await evaluateGuardedToolCall(glob, ctx);
  assert.equal(blockedGlob?.block, true);
  assert.match(blockedGlob?.reason ?? "", /could not verify the objects matched by a shell path pattern/);
  assert.deepEqual(await evaluateGuardedToolCall(glob, ctx), blockedGlob);
  stopGuardMeSession(ctx);
});

test("shell output redirections cannot hide behind reads of the same protected path", async () => {
  const { cwd, ctx } = await createGuardContext();
  await mkdir(join(cwd, ".git"), { recursive: true });
  await writeFile(join(cwd, ".git", "HEAD"), "ref: refs/heads/main\n", "utf8");

  for (const command of [
    "sh -c 'cat .git/HEAD' > .git/HEAD",
    "cat .git/HEAD; sh -c 'echo hi' >> .git/HEAD",
    "cat .git/HEAD; { echo hi; } > .git/HEAD",
    "cat .git/HEAD; (echo hi) >| .git/HEAD",
    "cat .git/HEAD; while false; do echo hi; done 2> .git/HEAD",
    "env -S 'cat .git/HEAD' > .git/HEAD",
    "trap 'cat .git/HEAD' EXIT > .git/HEAD",
  ]) {
    const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
    assert.equal(blocked?.block, true, command);
    assert.match(blocked?.reason ?? "", /Repository metadata is read-only/, command);
  }

  for (const command of [
    "sh -c 'cat .git/HEAD' > output.txt",
    "cat .git/HEAD; { echo hi; } > output.txt",
    "cat .git/HEAD > output.txt",
  ]) {
    assert.equal(await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx), undefined, command);
  }
  stopGuardMeSession(ctx);
});

test("input redirections retain read actions under action-scoped path policy", async () => {
  const { cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\ndenyPaths:\n  - pattern: "private-data.txt"\n    actions: [read]\n    reason: "Private data cannot be read."\nnoDeletePaths:\n  - pattern: "keep.txt"\n    reason: "Keep this file."\n',
  });
  await writeFile(join(cwd, "private-data.txt"), "private\n", "utf8");
  await writeFile(join(cwd, "readable.txt"), "public\n", "utf8");
  await writeFile(join(cwd, "keep.txt"), "keep\n", "utf8");

  for (const command of [
    "sort < private-data.txt",
    "cat readable.txt; sort < private-data.txt",
    "cat readable.txt; jq . < private-data.txt",
    "cat readable.txt; read line 0< private-data.txt",
    "cat readable.txt; { sort; } < private-data.txt",
    "sh -c 'sort' < private-data.txt",
    "cat private-data.txt > private-data.txt",
    "sort < private-data.txt > output.txt",
    "read line <> private-data.txt",
    "read line 0<> private-data.txt",
  ]) {
    const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
    assert.equal(blocked?.block, true, command);
    assert.match(blocked?.reason ?? "", /Private data cannot be read/, command);
  }

  for (const command of ["cat keep.txt; rm keep.txt", "rm keep.txt < keep.txt"]) {
    const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
    assert.equal(blocked?.block, true, command);
    assert.match(blocked?.reason ?? "", /Keep this file/, command);
  }

  for (const command of ["sort < readable.txt", "sh -c 'sort' < readable.txt", "echo hi > private-data.txt"]) {
    assert.equal(await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx), undefined, command);
  }
  stopGuardMeSession(ctx);
});

test("read-only outside allows cannot authorize output redirections", async () => {
  const { cwd, ctx } = await createGuardContext({
    localPolicy: 'version: 1\nallowPaths:\n  - pattern: "../shared.txt"\n    actions: [read]\n',
  });
  await writeFile(join(cwd, "..", "shared.txt"), "shared\n", "utf8");

  for (const command of ["sort < ../shared.txt", "sh -c 'cat ../shared.txt'"]) {
    assert.equal(await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx), undefined, command);
  }
  for (const command of ["sh -c 'cat ../shared.txt' > ../shared.txt", "sort < ../shared.txt > ../shared.txt"]) {
    const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
    assert.equal(blocked?.block, true, command);
    assert.match(blocked?.reason ?? "", /Outside-project write requires an explicit allowPaths/, command);
  }
  stopGuardMeSession(ctx);
});

test("script inspection preserves shell redirection path actions", async () => {
  const { cwd, ctx } = await createGuardContext({
    insecureEdits: false,
    localPolicy: `version: 1\nallowCommands:\n  - pattern: "sh -c 'cat .git/HEAD' > .git/HEAD"\n`,
  });
  await mkdir(join(cwd, ".git"), { recursive: true });
  await writeFile(join(cwd, ".git", "HEAD"), "ref: refs/heads/main\n", "utf8");
  const content = "#!/bin/sh\nsh -c 'cat .git/HEAD' > .git/HEAD\n";
  await writeFile(join(cwd, "clobber.sh"), content, "utf8");

  const execution = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "bash clobber.sh" } }, ctx);
  const proposed = await evaluateGuardedToolCall({ toolName: "write", input: { path: "new-script.sh", content } }, ctx);
  for (const blocked of [execution, proposed]) {
    assert.equal(blocked?.block, true);
    assert.match(blocked?.reason ?? "", /Repository metadata is read-only/);
  }
  stopGuardMeSession(ctx);
});

test("bash evasions for cloud CLIs and credential literals are hard blocked", async () => {
  const { ctx } = await createGuardContext();

  const dynamicCloud = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "aw${empty}s sts get-caller-identity" } }, ctx);
  const inlineCloud = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "python -c \"import os; os.system('aws sts get-caller-identity')\"" } }, ctx);
  const inlineCredential = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "node -e \"require('fs').readFileSync('.env','utf8')\"" } }, ctx);

  assert.equal(dynamicCloud?.block, true);
  assert.match(dynamicCloud?.reason ?? "", /Shell-expanded command names/);
  assert.equal(inlineCloud?.block, true);
  assert.match(inlineCloud?.reason ?? "", /cloud CLI/i);
  assert.equal(inlineCredential?.block, true);
  assert.match(inlineCredential?.reason ?? "", /Credential-like file reference/);
  stopGuardMeSession(ctx);
});

test("first dangerous attempt records coaching state and repeated attempt asks for user decision", async () => {
  const { home, cwd, ctx } = await createGuardContext();
  const statePaths = resolveStatePaths(cwd, home);

  const first = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find build -delete" } }, ctx);
  const second = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find build -delete" } }, ctx);
  const jsonl = await readFile(statePaths.localStatePath, "utf8");

  assert.equal(first?.block, true);
  assert.match(first?.reason ?? "", /GuardMe coaching/);
  assert.equal(second?.block, true);
  assert.match(second?.reason ?? "", /requires user approval/);
  assert.doesNotMatch(second?.reason ?? "", /GuardMe coaching/);
  assert.equal(jsonl.trim().split("\n").length, 1);
  assert.equal(JSON.parse(jsonl).type, "warning");
  stopGuardMeSession(ctx);
});

test("agent mode allows one identical retry only in a later agent turn and consumes it", async () => {
  const { home, cwd, ctx } = await createGuardContext({ environment: { GUARDME_APPROVAL_MODE: "agent" } });
  const statePaths = resolveStatePaths(cwd, home);
  const call = { toolName: "bash", input: { command: "find build -delete" } };

  const first = await evaluateGuardedToolCall(call, ctx);
  const duplicate = await evaluateGuardedToolCall(call, ctx);
  beginGuardMeAgentTurn();
  const automatic = await evaluateGuardedToolCall(call, ctx);
  const afterConsumption = await evaluateGuardedToolCall(call, ctx);
  beginGuardMeAgentTurn();
  const nextAutomatic = await evaluateGuardedToolCall(call, ctx);

  assert.equal(first?.block, true);
  assert.match(first?.reason ?? "", /GuardMe coaching|later agent turn/i);
  assert.equal(duplicate?.block, true);
  assert.match(duplicate?.reason ?? "", /first attempt in this process|same agent turn/i);
  assert.equal(automatic, undefined);
  assert.equal(afterConsumption?.block, true);
  assert.equal(nextAutomatic, undefined);

  const records = (await readFile(statePaths.localStatePath, "utf8")).trim().split("\n").map((line) => JSON.parse(line));
  const automaticRecords = records.filter((record) => record.type === "automatic-decision");
  assert.equal(automaticRecords.length, 2);
  assert.ok(automaticRecords.every((record) => record.decision === "allow-once" && record.approvalMode === "agent" && record.persistedTo === "none"));
  assert.equal(records.some((record) => record.type === "decision"), false);
  await assert.rejects(access(join(cwd, ".pi", "guardme.yaml")));
  stopGuardMeSession(ctx);
});

test("agent mode audit-write failure blocks same-turn retries and defers approval", async () => {
  const { root, home, cwd, ctx } = await createGuardContext({ environment: { GUARDME_APPROVAL_MODE: "agent" } });
  const statePaths = resolveStatePaths(cwd, home);
  const call = { toolName: "bash", input: { command: "find build -delete" } };

  assert.equal((await evaluateGuardedToolCall(call, ctx))?.block, true);
  const warningState = await readFile(statePaths.localStatePath, "utf8");
  const outsideStatePath = join(root, "outside-state.jsonl");
  await writeFile(outsideStatePath, "outside state must remain unchanged\n", "utf8");
  await rm(statePaths.localStatePath);
  try {
    await symlink(outsideStatePath, statePaths.localStatePath);
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && ["EACCES", "EPERM"].includes(String(error.code))) {
      stopGuardMeSession(ctx);
      return;
    }
    throw error;
  }

  beginGuardMeAgentTurn();
  const failedAudit = await evaluateGuardedToolCall(call, ctx);
  await rm(statePaths.localStatePath);
  await writeFile(statePaths.localStatePath, warningState, "utf8");
  const sameTurnRetry = await evaluateGuardedToolCall(call, ctx);

  assert.equal(failedAudit?.block, true);
  assert.equal(sameTurnRetry?.block, true);
  assert.match(sameTurnRetry?.reason ?? "", /same agent turn|later agent turn/i);
  assert.equal(await readFile(outsideStatePath, "utf8"), "outside state must remain unchanged\n");
  assert.equal(getGuardMeSessionState()?.degraded, true);
  assert.ok(getGuardMeSessionState()?.diagnostics.some((diagnostic) => diagnostic.code === "state.writeFailed"));
  assert.equal(getGuardMeSessionState()?.warnings.records.some((record) => record.type === "automatic-decision"), false);

  beginGuardMeAgentTurn();
  const laterTurnRetry = await evaluateGuardedToolCall(call, ctx);
  const records = (await readFile(statePaths.localStatePath, "utf8")).trim().split("\n").map((line) => JSON.parse(line));

  assert.equal(laterTurnRetry, undefined);
  assert.equal(records.filter((record) => record.type === "automatic-decision").length, 1);
  stopGuardMeSession(ctx);
});

test("agent mode ignores persisted warnings until the first attempt in the new process is blocked", async () => {
  const { home, ctx } = await createGuardContext();
  const call = { toolName: "bash", input: { command: "find build -delete" } };

  assert.equal((await evaluateGuardedToolCall(call, ctx))?.block, true);
  stopGuardMeSession(ctx);
  await startGuardMeSession(ctx, { homeDir: home, environment: { GUARDME_APPROVAL_MODE: "agent" } });

  const firstInNewProcess = await evaluateGuardedToolCall(call, ctx);
  beginGuardMeAgentTurn();
  const laterTurnRetry = await evaluateGuardedToolCall(call, ctx);

  assert.equal(firstInNewProcess?.block, true);
  assert.match(firstInNewProcess?.reason ?? "", /first attempt in this process/i);
  assert.equal(laterTurnRetry, undefined);
  stopGuardMeSession(ctx);
});

test("agent mode never auto-allows hard denials, explicit denies, protected paths, or outside-project denials", async () => {
  const { root, cwd, ctx } = await createGuardContext({
    environment: { GUARDME_APPROVAL_MODE: "agent" },
    localPolicy: 'version: 1\ndenyCommands:\n  - pattern: "blocked-agent *"\n',
  });
  const outsidePath = join(root, "outside.txt");
  await writeFile(join(cwd, ".env"), "SECRET=redacted\n", "utf8");
  await writeFile(outsidePath, "outside\n", "utf8");
  const calls = [
    { toolName: "bash", input: { command: "aws sts get-caller-identity" } },
    { toolName: "bash", input: { command: "blocked-agent run" } },
    { toolName: "read", input: { path: ".env" } },
    { toolName: "write", input: { path: outsidePath, content: "x\n" } },
  ];

  for (const call of calls) {
    const first = await evaluateGuardedToolCall(call, ctx);
    beginGuardMeAgentTurn();
    const retried = await evaluateGuardedToolCall(call, ctx);
    assert.equal(first?.block, true);
    assert.equal(retried?.block, true);
    // No user exists in agent mode: the text says the refusal is final and never sends the agent to one.
    assert.match(first?.reason ?? "", /this refusal is final/);
    assert.doesNotMatch(first?.reason ?? "", /ask the user|retry it once/);
  }

  assert.equal(getGuardMeSessionState()?.agentApprovals.blockedTurnByFingerprint.size, 0);
  assert.equal(getGuardMeSessionState()?.warnings.records.some((record) => record.type === "automatic-decision"), false);
  stopGuardMeSession(ctx);
});

test("scratch under $TMPDIR and the project's Gradle wrapper pass the full guard", async () => {
  const { root, cwd, ctx } = await createGuardContext({ environment: { GUARDME_APPROVAL_MODE: "agent" } });
  const scratch = join(tmpdir(), "guardme-scratch-test");
  const previous = process.env.TMPDIR;
  process.env.TMPDIR = scratch;
  await writeFile(join(cwd, "gradlew"), '#!/bin/sh\nwhile [ -h "$PRG" ] ; do ls -ld "$PRG"; done\nexec java -jar gradle/wrapper/gradle-wrapper.jar "$@"\n', "utf8");
  await writeFile(join(root, "gradlew"), "#!/bin/sh\nexit 0\n", "utf8");
  // Interpreter scripts are inspected before they run, so the probe file must exist.
  await writeFile(join(cwd, "x.test.js"), "import test from 'node:test';\ntest('probe', () => {});\n", "utf8");
  try {
    for (const command of [
      'mkdir -p "$TMPDIR/x" && rm -f "$TMPDIR/x/a.txt"',
      "./gradlew assembleDebug",
      // A Mission tester's mutation probe: the comparison's `$result` is no path.
      `node --test x.test.js > ${scratch}/probe.log 2>&1; result=$?; tail -n 5 ${scratch}/probe.log; test "$result" -eq 1`,
    ]) {
      assert.equal(await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx), undefined, command);
    }
    assert.equal((await evaluateGuardedToolCall({ toolName: "bash", input: { command: "../gradlew build" } }, ctx))?.block, true);
  } finally {
    if (previous === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = previous;
    stopGuardMeSession(ctx);
  }
});

test("loop-dependent write paths stay unresolved in the full guard", async (t) => {
  const { ctx } = await createGuardContext();
  t.after(() => stopGuardMeSession(ctx));
  const call = (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
  assert.equal(await call("echo x > run-1.log"), undefined);
  const decision = await call('for i in 1 2 3; do echo x > "run-$i.log"; done');
  assert.equal(decision?.block, true);
  assert.match(decision.reason, /write the path literally/);
});

test("null output does not skip script inspection or allow input redirections", async (t) => {
  const { cwd, ctx } = await createGuardContext();
  t.after(() => stopGuardMeSession(ctx));
  const call = (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
  await writeFile(join(cwd, "check.sh"), "#!/bin/sh\necho ok\n", { mode: 0o755 });
  await writeFile(join(cwd, "env-check.sh"), "#!/bin/sh\nprintenv\n", { mode: 0o755 });
  assert.equal(await call("./check.sh > /dev/null"), undefined);
  assert.equal(await call("./check.sh 2>>/dev/null"), undefined);
  assert.equal((await call("./check.sh < /dev/null"))?.block, true);
  assert.equal((await call("./check.sh > .env"))?.block, true);
  assert.equal((await call("./env-check.sh > /dev/null"))?.block, true);
});

test("an explicit path deny still blocks output to the null device", async (t) => {
  const { ctx } = await createGuardContext({
    globalPolicy: 'version: 1\ndenyPaths:\n  - pattern: /dev/null\n    actions: [write]\n',
  });
  t.after(() => stopGuardMeSession(ctx));
  for (const command of ["echo ok > /dev/null", "sh -c 'echo ok' 2>/dev/null", "pdftotext -v > /dev/null"]) {
    const result = await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
    assert.equal(result?.block, true, command);
    assert.match(result.reason, /Path denied/, command);
  }
});

test("persisted warnings fail closed with bounded guidance in auto RPC mode without calling UI", async () => {
  const { home, cwd, ctx } = await createGuardContext({ environment: {} });
  const statePaths = resolveStatePaths(cwd, home);

  const first = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find build -delete" } }, ctx);
  assert.equal(first?.block, true);
  stopGuardMeSession(ctx);

  let interactiveCalls = 0;
  ctx.hasUI = true;
  ctx.mode = "rpc";
  ctx.ui.custom = async () => {
    interactiveCalls += 1;
  };
  ctx.ui.select = async () => {
    interactiveCalls += 1;
    return "Allow once";
  };
  await startGuardMeSession(ctx, { homeDir: home, environment: {} });

  const repeated = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find build -delete" } }, ctx);
  const allowed = await evaluateGuardedToolCall({ toolName: "write", input: { path: "safe.txt", content: "safe\n" } }, ctx);
  const stateText = await readFile(statePaths.localStatePath, "utf8");

  assert.equal(repeated?.block, true);
  assert.match(repeated?.reason ?? "", /WARNINGS & DECISIONS/);
  assert.match(repeated?.reason ?? "", /Risk classification: dangerous/);
  assert.match(repeated?.reason ?? "", /Guarded tool and action: bash:delete/);
  assert.match(repeated?.reason ?? "", /Target or command: find build -delete/);
  assert.match(repeated?.reason ?? "", /Matched rules:/);
  assert.match(repeated?.reason ?? "", /Interactive approval: .*unavailable/i);
  assert.match(repeated?.reason ?? "", /safe built-in tool/);
  assert.match(repeated?.reason ?? "", /Do not retry the identical request unchanged/);
  assert.ok((repeated?.reason.length ?? Number.MAX_SAFE_INTEGER) <= 6144);
  assert.equal(interactiveCalls, 0);
  assert.equal(allowed, undefined);
  assert.equal(stateText.trim().split("\n").length, 1);
  assert.doesNotMatch(stateText, /"type":"decision"/);
  await assert.rejects(access(join(cwd, ".pi", "guardme.yaml")));
  stopGuardMeSession(ctx);
});

test("untrusted project coaching state is written globally instead of into the project", async () => {
  const { home, cwd, ctx } = await createGuardContext({ trusted: false });
  const statePaths = resolveStatePaths(cwd, home);

  const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find build -delete" } }, ctx);
  const globalJsonl = await readFile(statePaths.globalStatePath, "utf8");

  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /GuardMe coaching/);
  const globalRecord = JSON.parse(globalJsonl);
  assert.equal(globalRecord.scope, "global");
  await assert.rejects(access(statePaths.localStatePath));

  stopGuardMeSession(ctx);
  await startGuardMeSession(ctx, { homeDir: home });
  assert.equal(getGuardMeSessionState()?.warnings.warnedFingerprints.has(globalRecord.fingerprint), true);
  stopGuardMeSession(ctx);
});

test("state write failures degrade status while preserving fail-closed coaching", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-tool-state-failure-"));
  const home = join(root, "home");
  const cwd = join(root, "project");
  const outside = join(root, "outside");
  await mkdir(cwd, { recursive: true });
  await mkdir(outside, { recursive: true });
  try {
    await symlink(outside, join(cwd, ".pi"), "dir");
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && ["EACCES", "EPERM"].includes(String(error.code))) {
      return;
    }
    throw error;
  }
  const ctx = {
    cwd,
    hasUI: false,
    mode: "print",
    isProjectTrusted: () => true,
    ui: {
      setStatus: () => {},
      notify: () => {},
    },
  };
  await startGuardMeSession(ctx, { homeDir: home });

  const blocked = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "find build -delete" } }, ctx);
  const state = getGuardMeSessionState();

  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /GuardMe coaching/);
  assert.equal(state?.degraded, true);
  assert.ok(state?.diagnostics.some((diagnostic) => diagnostic.code === "state.writeFailed"));
  stopGuardMeSession(ctx);
});

test("grep find and ls are mapped as read/list discovery actions", async () => {
  const { root, cwd, ctx } = await createGuardContext();
  const outside = join(root, "outside");
  await mkdir(outside, { recursive: true });
  await mkdir(join(cwd, "src"), { recursive: true });
  await writeFile(join(cwd, ".env"), "SECRET=redacted\n", "utf8");
  await writeFile(join(cwd, ".env.example"), "TEST=example\n", "utf8");
  await writeFile(join(cwd, "src", "index.ts"), "const value = 1;\n", "utf8");

  const grep = await evaluateGuardedToolCall({ toolName: "grep", input: { path: ".env", pattern: "SECRET" } }, ctx);
  const envExampleGrep = await evaluateGuardedToolCall({ toolName: "grep", input: { path: ".env.example", pattern: "TEST" } }, ctx);
  const broadGrep = await evaluateGuardedToolCall({ toolName: "grep", input: { pattern: "SECRET" } }, ctx);
  const broadShellGgrep = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "ggrep -R SECRET ." } }, ctx);
  const scopedGrep = await evaluateGuardedToolCall({ toolName: "grep", input: { path: "src", glob: "*.ts", pattern: "value" } }, ctx);
  const credentialGlobGrep = await evaluateGuardedToolCall({ toolName: "grep", input: { path: "src", glob: "**/.aws/**", pattern: "key" } }, ctx);
  const broadFind = await evaluateGuardedToolCall({ toolName: "find", input: { path: ".", pattern: "*" } }, ctx);
  const scopedFind = await evaluateGuardedToolCall({ toolName: "find", input: { path: ".", pattern: "*.ts" } }, ctx);
  const find = await evaluateGuardedToolCall({ toolName: "find", input: { path: outside, pattern: "*" } }, ctx);
  const ls = await evaluateGuardedToolCall({ toolName: "ls", input: { path: outside } }, ctx);

  assert.equal(grep?.block, true);
  assert.equal(envExampleGrep, undefined);
  assert.equal(broadGrep, undefined);
  assert.equal(broadShellGgrep, undefined);
  assert.equal(scopedGrep, undefined);
  assert.equal(credentialGlobGrep?.block, true);
  assert.match(credentialGlobGrep?.reason ?? "", /traverse protected path.*Credential|Credential-like/i);
  assert.equal(broadFind, undefined);
  assert.equal(scopedFind, undefined);
  // Listing outside the project is a system read.
  assert.equal(find, undefined);
  assert.equal(ls, undefined);
  stopGuardMeSession(ctx);
});

test("path resolution errors fail closed with an actionable block", async () => {
  const { ctx } = await createGuardContext();

  const blocked = await evaluateGuardedToolCall({ toolName: "read", input: { path: "bad\0path" } }, ctx);

  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /could not safely resolve/);
  stopGuardMeSession(ctx);
});

test("mapper resolves home-relative paths with the session home override", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-tool-home-map-"));
  const home = join(root, "home");
  const cwd = join(root, "project");
  await mkdir(cwd, { recursive: true });

  const mapped = await mapToolCallToPolicyRequest({ toolName: "read", input: { path: "~/notes.txt" } }, cwd, home);

  assert.equal("request" in mapped, true);
  assert.equal("request" in mapped ? mapped.request.targets[0]?.absolutePath : undefined, join(home, "notes.txt"));
});

test("mapper covers every guarded built-in tool and ignores non-guarded shell escapes", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-tool-map-"));
  const mapped = await Promise.all([
    mapToolCallToPolicyRequest({ toolName: "bash", input: { command: "ls" } }, cwd),
    mapToolCallToPolicyRequest({ toolName: "read", input: { path: "README.md" } }, cwd),
    mapToolCallToPolicyRequest({ toolName: "write", input: { path: "README.md" } }, cwd),
    mapToolCallToPolicyRequest({ toolName: "edit", input: { path: "README.md" } }, cwd),
    mapToolCallToPolicyRequest({ toolName: "grep", input: { path: "README.md" } }, cwd),
    mapToolCallToPolicyRequest({ toolName: "find", input: { path: "." } }, cwd),
    mapToolCallToPolicyRequest({ toolName: "ls", input: { path: "." } }, cwd),
  ]);

  assert.deepEqual(
    mapped.map((result) => ("request" in result ? result.request.action : "error")),
    ["list", "read", "write", "edit", "read", "list", "list"],
  );

  const ignored = await evaluateGuardedToolCall({ toolName: "user_shell_escape", input: { command: "!ls" } }, { cwd, hasUI: false });
  assert.equal(ignored, undefined);
});

test("registerGuard wires a tool_call handler", () => {
  const handlers = new Map();
  registerGuard({ on: (name, handler) => handlers.set(name, handler) });
  assert.equal(typeof handlers.get("turn_start"), "function");
  assert.equal(typeof handlers.get("tool_call"), "function");
});

test("an interactive approval reports the agent blocked to Herdr while the dialog is open", async () => {
  const emitted = [];
  registerGuard({ on: () => {}, events: { emit: (name, data) => emitted.push([name, data]) } });
  const root = await mkdtemp(join(tmpdir(), "guardme-herdr-blocked-"));
  const cwd = join(root, "project");
  await mkdir(cwd, { recursive: true });
  let seenDuringDialog;
  const ctx = {
    cwd,
    hasUI: true,
    mode: "tui",
    isProjectTrusted: () => true,
    ui: {
      setStatus: () => {},
      notify: () => {},
      custom: async () => {
        seenDuringDialog = emitted.slice();
        return undefined;
      },
    },
  };
  await startGuardMeSession(ctx, { homeDir: join(root, "home"), environment: {} });
  const call = { toolName: "bash", input: { command: "find build -delete" } };

  // The first attempt is coached; the later-turn retry opens the dialog.
  await evaluateGuardedToolCall(call, ctx);
  assert.deepEqual(emitted, []);
  beginGuardMeAgentTurn();
  const result = await evaluateGuardedToolCall(call, ctx);

  assert.match(result?.reason ?? "", /deny-once/);
  const [name, opened] = seenDuringDialog[0];
  assert.equal(seenDuringDialog.length, 1);
  assert.equal(name, "herdr:blocked");
  assert.deepEqual({ ...opened, id: 0 }, {
    active: true,
    id: 0,
    label: "GuardMe approval: bash",
    guard: {
      name: "guardme",
      kind: "command",
      title: "Command needs approval",
      risk: "dangerous",
      tool: "bash",
      command: "find build -delete",
      subject: "find build -delete",
      reason: opened.guard.reason,
      rule: { pattern: "find build -delete", covers: "this exact command", exact: true, scopes: ["once", "session", "project", "global"] },
      options: ["Deny once", "Deny for session", "Deny for project", "Deny globally", "Allow once", "Allow for session", "Allow for project", "Allow globally"],
    },
  });
  assert.match(opened.guard.reason, /find build -delete/);
  assert.deepEqual(emitted.at(-1), ["herdr:blocked", { active: false, id: opened.id }]);
  stopGuardMeSession(ctx);
});

test("concurrent identical later-turn retries consume only one automatic approval", async () => {
  const { ctx } = await createGuardContext({ environment: { GUARDME_APPROVAL_MODE: "agent" } });
  const call = { toolName: "bash", input: { command: "find build -delete" } };

  assert.equal((await evaluateGuardedToolCall(call, ctx))?.block, true);
  beginGuardMeAgentTurn();
  const results = await Promise.all([evaluateGuardedToolCall(call, ctx), evaluateGuardedToolCall(call, ctx)]);

  const allowed = results.filter((result) => result === undefined);
  assert.equal(allowed.length, 1);
  stopGuardMeSession(ctx);
});

test("alias-guarded tools fail closed when session state is missing", async () => {
  const { ctx } = await createGuardContext({ globalPolicy: "version: 1\nguardedTools:\n  pwsh: bash\n" });
  stopGuardMeSession(ctx);

  const result = await evaluateGuardedToolCall({ toolName: "pwsh", input: { command: "find build -delete" } }, ctx);

  assert.equal(result?.block, true);
  assert.match(result?.reason ?? "", /not initialized/i);
});

test("agent mode in TUI blocks without prompting and allows the later-turn retry", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-agent-tui-"));
  const home = join(root, "home");
  const cwd = join(root, "project");
  await mkdir(cwd, { recursive: true });
  let interactiveCalls = 0;
  const ctx = {
    cwd,
    hasUI: true,
    mode: "tui",
    isProjectTrusted: () => true,
    ui: {
      setStatus: () => {},
      notify: () => {},
      custom: async () => {
        interactiveCalls += 1;
        return undefined;
      },
      select: async () => {
        interactiveCalls += 1;
        return undefined;
      },
    },
  };
  await startGuardMeSession(ctx, { homeDir: home, environment: { GUARDME_APPROVAL_MODE: "agent" } });
  const call = { toolName: "bash", input: { command: "find build -delete" } };

  const first = await evaluateGuardedToolCall(call, ctx);
  const sameTurn = await evaluateGuardedToolCall(call, ctx);
  beginGuardMeAgentTurn();
  const laterTurn = await evaluateGuardedToolCall(call, ctx);

  assert.equal(first?.block, true);
  assert.match(first?.reason ?? "", /GuardMe blocked .*delete/i);
  assert.match(first?.reason ?? "", /Next step: .*later agent turn/i);
  assert.equal(sameTurn?.block, true);
  assert.match(sameTurn?.reason ?? "", /same agent turn|first attempt in this process/i);
  assert.equal(laterTurn, undefined);
  assert.equal(interactiveCalls, 0);
  stopGuardMeSession(ctx);
});

test("quoted interpreter heredocs are inspected consistently in bash, local scripts and proposed content", async () => {
  const safe = "node --input-type=module <<'JS'\nconst commands = [`curl --head https://example.com`];\nconsole.log(commands.map((command) => ({command})));\nJS\n";
  // Local/proposed scripts retain their existing exact-command approval requirement.
  const { cwd, ctx } = await createGuardContext({ insecureEdits: false, globalPolicy: `version: 1\nallowCommands:\n  - pattern: ${JSON.stringify(safe)}\n` });
  const unsafe = "node <<'JS'\nconsole.log(process.env);\nJS\n";
  try {
    assert.equal(await evaluateGuardedToolCall({ toolName: "bash", input: { command: safe } }, ctx), undefined);
    assert.equal(await evaluateGuardedToolCall({ toolName: "write", input: { path: "verify.sh", content: safe } }, ctx), undefined);
    await writeFile(join(cwd, "verify.sh"), safe);
    assert.equal(await evaluateGuardedToolCall({ toolName: "bash", input: { command: "bash verify.sh" } }, ctx), undefined);
    assert.equal((await evaluateGuardedToolCall({ toolName: "write", input: { path: "bad.sh", content: unsafe } }, ctx))?.block, true);
    await writeFile(join(cwd, "bad.sh"), unsafe);
    assert.equal((await evaluateGuardedToolCall({ toolName: "bash", input: { command: "bash bad.sh" } }, ctx))?.block, true);
    assert.equal((await evaluateGuardedToolCall({ toolName: "bash", input: { command: `${safe}cat .env` } }, ctx))?.block, true);
  } finally {
    stopGuardMeSession(ctx);
  }
});

test("agent mode grants a session allowance for approved policy-missing commands", async () => {
  const { home, cwd, ctx } = await createGuardContext({ environment: { GUARDME_APPROVAL_MODE: "agent" } });
  const statePaths = resolveStatePaths(cwd, home);
  const call = { toolName: "bash", input: { command: "unknown-tool run" } };

  const first = await evaluateGuardedToolCall(call, ctx);
  beginGuardMeAgentTurn();
  const laterTurn = await evaluateGuardedToolCall(call, ctx);
  const sameTurnRepeat = await evaluateGuardedToolCall(call, ctx);
  beginGuardMeAgentTurn();
  const nextTurnRepeat = await evaluateGuardedToolCall(call, ctx);

  assert.equal(first?.block, true);
  assert.equal(laterTurn, undefined);
  assert.equal(sameTurnRepeat, undefined);
  assert.equal(nextTurnRepeat, undefined);

  const records = (await readFile(statePaths.localStatePath, "utf8")).trim().split("\n").map((line) => JSON.parse(line));
  const automaticRecords = records.filter((record) => record.type === "automatic-decision");
  assert.equal(automaticRecords.length, 3);
  stopGuardMeSession(ctx);
});
