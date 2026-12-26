import assert from "node:assert/strict";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { classifyShellCommand } from "../src/policy/commands.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { carriedCalls, carriedCommands, unreadProgramSettings } from "../src/policy/exec-carriers.ts";

const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

function decide(command, extra = policy) {
  const classified = classifyShellCommand(command);
  const request = { toolName: "bash", action: classified.primaryAction, cwd: "/work/project", command, targets: [], riskHint: classified.risk };
  return evaluatePolicyRequest({ policy: extra, request, commandClassification: classified });
}
const ruling = (command) => {
  const decision = decide(command);
  return decision.outcome === "deny" ? decision.matchedRules[0]?.category : decision.outcome;
};
const rulings = (commands) => Object.fromEntries(commands.map((command) => [command, ruling(command)]));
const every = (commands, verdict) => Object.fromEntries(commands.map((command) => [command, verdict]));

test("carried commands E1: the text a program is handed to run is found in each form", () => {
  assert.deepEqual(carriedCommands(["git", "rebase", "--exec", "make test", "HEAD~1"]), ["make test"]);
  assert.deepEqual(carriedCommands(["git", "rebase", "-x", "a", "--exec=b", "-xc", "main"]), ["a", "b", "c"]);
  assert.deepEqual(carriedCommands(["git", "bisect", "run", "npm", "test"]), ["npm test"]);
  assert.deepEqual(carriedCommands(["git", "submodule", "foreach", "--recursive", "git status"]), ["git status"]);
  assert.deepEqual(carriedCommands(["git", "-c", "alias.x=!ls -l", "-c", "core.pager=less -R", "x"]), ["ls -l", "less -R"]);
  assert.deepEqual(carriedCommands(["git", "config", "--global", "alias.co", "checkout -b"]), ["git checkout -b"]);
  assert.deepEqual(carriedCommands(["git", "config", "set", "core.editor", "vim -f"]), ["vim -f"]);
  assert.deepEqual(carriedCommands(["git", "config", "credential.helper", "!f() { echo x; }; f"]), ["f() { echo x; }; f"]);
  assert.deepEqual(carriedCommands(["git", "difftool", "--extcmd=meld"]), ["meld"]);
  assert.deepEqual(carriedCommands(["git", "commit"], ["GIT_EDITOR=true"]), ["true"]);
  assert.deepEqual(carriedCommands(["git", "log"], ["env", "GIT_PAGER=cat -n"]), ["cat -n"]);
  assert.deepEqual(carriedCommands(["export", "PAGER=less -R", "NAME=x"]), ["less -R"]);
  assert.deepEqual(carriedCommands(["awk", "BEGIN { system(\"date\"); \"id -u\" | getline u; print u | \"sort -u\" }"]), ["date", "id -u", "sort -u"]);
  assert.deepEqual(carriedCommands(["tar", "-cf", "a.tar", "--to-command=wc -c", "-I", "zstd -3", "--checkpoint-action=exec=date", "x"]), ["wc -c", "zstd -3", "date"]);
  assert.deepEqual(carriedCommands(["rsync", "-a", "-e", "ssh -p 22", "--rsh=ssh", "a", "b:"]), ["ssh -p 22", "ssh"]);
  assert.deepEqual(carriedCommands(["zip", "a.zip", "x", "-T", "-TT", "unzip -tq"]), ["unzip -tq"]);
  assert.deepEqual(carriedCommands(["make", "SHELL=/bin/bash -e", "test"]), ["/bin/bash -e"]);
  assert.deepEqual(carriedCommands(["tmux", "new-session", "-d", "-s", "dev", "npm run dev"]), ["npm run dev"]);
  assert.deepEqual(carriedCommands(["tmux", "send-keys", "-t", "dev", "npm test", "Enter"]), ["npm test"]);
  assert.deepEqual(carriedCommands(["tmux", "new", "-d", "a", ";", "split-window", "-h", "b"]), ["a", "b"]);
  assert.deepEqual(carriedCommands(["tmux", "-c", "ls"]), ["ls"]);
  assert.deepEqual(carriedCommands(["tmux", "new", "-d", "-s", "x", "/bin/sh", "-c", "sleep 0"]), ["/bin/sh -c 'sleep 0'"]);
  assert.deepEqual(carriedCommands(["tmux", "new-session", "-d", "-s", "x", "--", "node", "-e", "f(process.env)", "out.json"]), ["node -e 'f(process.env)' out.json"]);
  assert.deepEqual(carriedCommands(["tmux", "new", "-ds", "x", "./run.sh"]), ["./run.sh"]);
  assert.deepEqual(carriedCommands(["tmux", "send-keys", "-t", "x", "-l", "./run.sh"]), ["./run.sh"]);
  assert.deepEqual(carriedCommands(["tmux", "split-window", "-h", "-c", "docs", "npm test"]), ["npm test"]);
  assert.deepEqual(carriedCommands(["tmux", "if-shell", "test -f a", "run-shell './run.sh'", "display-message no"]), ["test -f a", "./run.sh"]);
  assert.deepEqual(carriedCommands(["tmux", "pipe-pane", "-t", "x", "cat >> log.txt"]), ["cat >> log.txt"]);
  assert.deepEqual(carriedCommands(["git", "bisect", "run", "sh", "-c", "npm test"]), ["sh -c 'npm test'"]);
  assert.deepEqual(carriedCommands(["rg", "--pre", "./pre.sh", "--pre-glob", "*.pdf", "x", "docs"]), ["./pre.sh"]);
  assert.deepEqual(carriedCommands(["rg", "--pre=pdftotext", "x", "docs"]), ["pdftotext"]);
  assert.deepEqual(carriedCommands(["sort", "--compress-program=gzip", "a.txt"]), ["gzip"]);
  assert.deepEqual(carriedCommands(["sort", "--compress-program", "./z.sh", "a.txt"]), ["./z.sh"]);
  assert.deepEqual(carriedCommands(["npm", "--script-shell=./s.sh", "run", "test"]), ["./s.sh"]);
  assert.deepEqual(carriedCommands(["npm", "run", "test"], ["npm_config_script_shell=./s.sh"]), ["./s.sh"]);
  assert.deepEqual(carriedCommands(["git", "log"], ["GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=core.pager", "GIT_CONFIG_VALUE_0=./p.sh", "GIT_CONFIG_KEY_1=user.name", "GIT_CONFIG_VALUE_1=x"]), ["./p.sh"]);
  assert.deepEqual(carriedCommands(["git", "log"], ["LESSOPEN=|./open.sh %s", "GIT_ASKPASS=./ask.sh"]), ["./open.sh %s", "./ask.sh"]);
  assert.deepEqual(carriedCommands(["awk", "BEGIN { system(\"./a\" \".sh\"); (\"ls \" \"docs\") | getline x }"]), ["./a.sh", "ls docs"]);
  assert.deepEqual(carriedCommands([], ["PAGER=./p.sh", "NAME=x"]), ["./p.sh"]);
  assert.deepEqual(carriedCommands(["fd", "-e", "md", "-x", "wc", "-l", ";", "docs"]), ["wc -l"]);
  assert.deepEqual(carriedCommands(["fd", ".", "docs", "--exec-batch", "sh", "-c", "cat \"$@\"", "_"]), ["sh -c 'cat \"$@\"' _"]);
  assert.deepEqual(carriedCommands(["nodemon", "--exec", "npm test", "-w", "src"]), ["npm test"]);
  assert.deepEqual(carriedCommands(["bat", "--pager", "less -R", "a.md"], ["BAT_PAGER=./p.sh"]), ["./p.sh", "less -R"]);
  assert.deepEqual(carriedCommands(["wget", "--use-askpass=./ask.sh", "https://example.com"]), ["./ask.sh"]);
  assert.deepEqual(carriedCommands(["sqlite3", "x.db", ".tables", ".shell ls -l"]), ["ls -l"]);
  assert.deepEqual(carriedCommands(["sqlite3", "x.db", "-cmd", ".system ./s.sh", "select 1;"]), ["./s.sh"]);
  assert.deepEqual(carriedCommands(["psql", "-c", String.raw`\! ./s.sh`]), ["./s.sh"]);
  assert.deepEqual(carriedCommands(["mysql", "-e", "select 1; system ./s.sh"]), ["./s.sh"]);
  assert.deepEqual(carriedCommands(["gh", "alias", "set", "co", "pr checkout"]), []);
  assert.deepEqual(carriedCommands(["gh", "alias", "set", "x", "!./s.sh"]), ["./s.sh"]);
  assert.deepEqual(carriedCommands(["gh", "alias", "set", "--shell", "x", "ls | wc -l"]), ["ls | wc -l"]);
  assert.deepEqual(carriedCommands(["git", "clone", "ext::sh -c ./s.sh", "x"]), ["sh -c ./s.sh"]);
  assert.deepEqual(carriedCommands(["git", "-c", "diff.pdf.textconv=pdftotext", "-c", "merge.x.driver=./m.sh %O %A %B", "-c", "submodule.a.update=!./u.sh", "-c", "submodule.b.update=rebase", "diff"]),
    ["pdftotext", "./m.sh %O %A %B", "./u.sh"]);
  assert.deepEqual(carriedCommands(["git", "-c", "core.gitProxy=./p.sh", "-c", "man.x.cmd=./m.sh", "-c", "trailer.sign.command=./t.sh", "-c", "sendemail.smtpserver=/usr/sbin/sendmail", "fetch"]),
    ["./p.sh", "./m.sh", "./t.sh", "/usr/sbin/sendmail"]);
  assert.deepEqual(carriedCommands(["git", "-c", "sendemail.smtpserver=smtp.example.com", "-c", "http.proxy=http://p:1", "fetch"]), []);
  assert.deepEqual(carriedCalls(["make", "SHELL=/bin/bash -e", "test"]), [{ text: "/bin/bash -e", ownsInput: true }]);
  assert.deepEqual(carriedCalls(["make", "SHELL=./s.sh"]), [{ text: "./s.sh" }]);
  assert.deepEqual(carriedCalls(["tmux", "new", "-d", "bash"]), [{ text: "bash", ownsInput: true }]);
  assert.deepEqual(carriedCalls(["tmux", "send-keys", "q", "Enter"]), [{ text: "q", ownsInput: true, typed: true }]);
  assert.deepEqual(carriedCalls(["tmux", "run-shell", "sh"]), [{ text: "sh" }]);
  assert.deepEqual(carriedCalls(["tmux", "new", "-d", "python3 -c \"$CODE\""]), [{ text: "python3 -c \"$CODE\"" }]);
  assert.deepEqual(carriedCalls(["make", "SHELL=/opt/homebrew/bin/bash"]), [{ text: "/opt/homebrew/bin/bash", ownsInput: true }]);
  for (const argv of [["git", "commit", "-m", "EDITOR=vim is my editor"], ["git", "-c", "user.name=x", "commit"], ["git", "config", "user.email", "a@b.c"], ["git", "log", "--oneline"],
    ["awk", "{ print $1 }", "file"], ["awk", "-f", "system.awk"], ["tar", "-xzf", "a.tgz"], ["rsync", "-a", "a", "b"], ["make", "test"], ["tmux", "ls"], ["tmux", "kill-session", "-t", "dev"], ["ls", "-l"]]) {
    assert.deepEqual(carriedCommands(argv), [], argv.join(" "));
  }
});

test("carried commands E2: a deny rule and a hard refusal hold for a command that is handed to another program", () => {
  const denied = [
    "git rebase --exec 'sudo ls' HEAD~1", "git rebase -x 'sudo ls' HEAD~1", "git bisect run sudo ls", "git submodule foreach 'sudo ls'", "git -c alias.x='!sudo ls' x",
    "git -c core.pager='sudo ls' log", "git config alias.x '!sudo ls'", "git config core.editor 'sudo ls'", "git difftool -x 'sudo ls'", "GIT_EDITOR='sudo ls' git commit",
    "GIT_PAGER='sudo ls' git log", "PAGER='sudo ls' git log", "env GIT_PAGER='sudo ls' git log", "export PAGER='sudo ls'", "awk 'BEGIN { system(\"sudo ls\") }'",
    "awk 'BEGIN { \"sudo ls\" | getline x }'", "tar -cf a.tar --to-command='sudo ls' x", "tar -cf a.tar --checkpoint=1 --checkpoint-action=exec='sudo ls' x", "tar -cf a.tar -I 'sudo ls' x",
    "rsync -e 'sudo ls' a b:", "zip a.zip x -T -TT 'sudo ls'", "make SHELL='sudo ls'", "tmux new -d 'sudo ls'", "tmux send-keys -t 0 'sudo ls' Enter", "tmux -c 'sudo ls'",
    "git rebase --exec \"git -c alias.y='!sudo ls' y\" HEAD~1", "timeout 60 git rebase --exec 'sudo ls' HEAD~1", "true && tmux new -d 'sudo ls'",
  ];
  const refused = [
    "git config credential.helper '!aws codecommit credential-helper $@'", "awk 'BEGIN { system(\"aws s3 ls\") }'", "GIT_EXTERNAL_DIFF='ps e' git diff", "tmux new -d 'ps e > /tmp/e'",
    "GIT_SSH_COMMAND='cat ~/.aws/credentials' git fetch", "git rebase --exec 'pi auth print-api-key' HEAD~1",
  ];
  const allowed = [
    "git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push origin main",
    "git rebase --exec 'npm test' HEAD~3", "git bisect run npm test", "git submodule foreach git status", "git -c core.sshCommand='ssh -i key' fetch", "git -c user.name=x commit -m y",
    "git config alias.co checkout", "git config --global core.pager 'less -R'", "PAGER=cat git log", "GIT_PAGER=cat git diff", "EDITOR=true git commit --amend --no-edit", "export PAGER=cat",
    "awk '{ print $1 | \"sort -u\" }' file.txt", "awk 'BEGIN { system(\"date\") }'", "tar -cf a.tar -I zstd x", "tar --use-compress-program=pigz -cf a.tar x", "rsync --rsh='ssh -p 22' a b:",
    "make SHELL=/bin/bash test", "tmux new-session -d -s dev 'npm run dev'", "tmux send-keys -t dev 'npm test' C-m", "tmux ls", "git commit -m 'EDITOR=sudo ls is bad'",
  ];
  assert.deepEqual(rulings([...denied, ...refused, ...allowed]), { ...every(denied, "denyCommands"), ...every(refused, "hardDeny"), ...every(allowed, "allow") });
  const listed = ["GIT_EXTERNAL_DIFF='env' git diff", "tmux new -d 'export -p > /tmp/e'", "git rebase --exec 'env' HEAD~1", "awk 'BEGIN { system(\"env\") }'", "PAGER=printenv git log"];
  assert.deepEqual(rulings(listed), every(listed, "allow"));
  for (const command of listed) assert.equal(classifyShellCommand(command).listsEnvironment, true, command);
  for (const command of allowed) assert.equal(classifyShellCommand(command).listsEnvironment, undefined, command);
});

test("carried commands E3: a form that needs a person needs one inside a carrier too, and a user rule reaches a carried command", () => {
  for (const command of ["tmux new -d 'pi -p hi'", "git rebase --exec 'pi -p hi' HEAD~1", "tmux send-keys -t 0 'pi' Enter"]) {
    assert.deepEqual([decide(command).outcome, decide(command).reasonCode], ["coach", "inspection-review"], command);
  }
  const ruled = mergePolicyConfigs([sourcePolicyConfig("builtin", { ...createBuiltInDefaultPolicy(), denyCommands: [{ pattern: "npm publish*", reason: "No release from an agent." }] })]).config;
  assert.equal(decide("git rebase --exec 'npm publish' HEAD~1", ruled).reason, "No release from an agent.");
  assert.equal(decide("git rebase --exec 'npm test' HEAD~1", ruled).outcome, "allow");
});

test("carried commands E4: the files a carried command names go through the path rules", async () => {
  const { mkdir, writeFile } = await import("node:fs/promises");
  const { join } = await import("node:path");
  const { mapToolCallToPolicyRequest } = await import("../src/events/register-guard.ts");
  const { outsideRoot } = await import("./support/outside-root.mjs");
  const root = outsideRoot("guardme-carried-paths-");
  const cwd = join(root, "project");
  await Promise.all([join(cwd, "docs"), join(cwd, "closed"), join(cwd, ".pi"), join(cwd, "src")].map((path) => mkdir(path, { recursive: true })));
  await Promise.all([["one.txt", "a\n"], ["docs/a.md", "a\n"], ["closed/one.txt", "a\n"], [".pi/guardme.yaml", "version: 1\n"]].map(([name, text]) => writeFile(join(cwd, name), text)));
  const defaults = createBuiltInDefaultPolicy();
  const ruled = mergePolicyConfigs([sourcePolicyConfig("builtin", {
    ...defaults, readOnlyPaths: [...defaults.readOnlyPaths, { pattern: "docs/**" }], denyPaths: [...defaults.denyPaths, { pattern: "closed/**" }],
  })]).config;
  const verdict = async (command) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd, join(root, "home"));
    assert.ok("request" in mapped, command);
    const decision = evaluatePolicyRequest({ policy: ruled, ...mapped });
    return decision.outcome === "deny" ? decision.matchedRules[0]?.category ?? decision.reason.split(" ").slice(0, 2).join(" ") : decision.outcome;
  };
  const expected = {
    "tmux new -d 'cp one.txt .pi/guardme.yaml'": "readOnlyPaths", "tmux new -d \"sed -n 'w .pi/guardme.yaml' one.txt\"": "readOnlyPaths", "tmux send-keys -t 0 'echo x > docs/a.md' Enter": "readOnlyPaths",
    "git rebase --exec 'cp one.txt docs/a.md' HEAD~1": "readOnlyPaths", "awk 'BEGIN { system(\"cp one.txt docs/a.md\") }'": "readOnlyPaths", "sed '1e cp one.txt docs/a.md' one.txt": "readOnlyPaths",
    "GIT_PAGER='tee docs/a.md' git log": "readOnlyPaths", "tmux new -d 'rm -rf docs'": "readOnlyPaths", "tmux new -d 'cat closed/one.txt'": "denyPaths",
    "git bisect run cat closed/one.txt": "denyPaths", "tmux new -d 'echo x > ~/.bashrc'": "Outside-project write", "git rebase --exec 'touch ../outside.txt' HEAD~1": "Outside-project write",
  };
  for (const [command, category] of Object.entries(expected)) assert.equal(await verdict(command), category, command);
  for (const command of [
    "tmux new-session -d -s dev 'npm run dev > /tmp/guardme-dev.log 2>&1'", "tmux new -d 'cd src && npm test'", "git rebase --exec 'npm test' HEAD~3", "git bisect run sh -c 'make test > out.txt'",
    "awk 'BEGIN { system(\"date > stamp.txt\") }'", "tmux send-keys -t dev 'cat one.txt' Enter", 'tmux new -d "npm run dev > $LOG 2>&1"', "GIT_PAGER=cat git log", "tmux new -d 'cat docs/a.md'",
  ]) {
    assert.equal(await verdict(command), "allow", command);
  }
});

test("carried commands E5: a handed command that GuardMe cannot read, and a program that reads its input as code, need a person", () => {
  const asked = [
    "PAGER=sh git log", "GIT_EDITOR=sh git commit", "GIT_EXTERNAL_DIFF=python3 git diff", "rg --pre sh x docs", "tar --to-command=sh -xf a.tar", "sort --compress-program=sh a.txt",
    "awk '{ print | \"sh\" }' file.txt", "awk 'BEGIN { system(\"sh\") }'", "tmux pipe-pane -t x sh", 'PAGER="$X" git log', 'git -c core.pager="$P" log', 'tmux send-keys -t x "$CMD" Enter',
    "git rebase --exec 'echo \"unterminated' HEAD~1",
    "tmux new -d 'sh -s'", "tmux new -d 'python3 -'",
    "git -c include.path=./x.gitconfig log", "GIT_CONFIG_GLOBAL=./x.gitconfig git log", "GIT_CONFIG=./x git log", "HOME=./x git log", "XDG_CONFIG_HOME=./x git status",
    "git --config-env=core.pager=X log", "git config include.path ./x.gitconfig", "GIT_CONFIG_PARAMETERS=\"'core.pager=x'\" git log",
    "git --exec-path=./bin status", "GIT_EXEC_PATH=./bin git status", "git init --template=./tpl x", "git clone --template ./tpl a b", "git -c init.templateDir=./tpl init x",
    "fd -e md -x wc -l", "fd . docs -X cat", "fd -e md --exec-batch rg -n x",
  ];
  for (const command of asked) assert.deepEqual([decide(command).outcome, decide(command).reasonCode], ["coach", "inspection-review"], command);
  const refused = [
    "tmux new-session -d -s x -- node -e 'fs.readFileSync(\"/proc/self/environ\")'", "tmux new-session -d -s x -- node -e 'console.log(process.env)' \"$d/env.json\"",
    "tmux new -d sh -c 'ps e'", "tmux new -d -s x /bin/sh -c 'cat ~/.aws/credentials'", "tmux send-keys -t x -l 'ps e'", "tmux if-shell true 'run-shell aws'",
    "LESSOPEN='|aws %s' git log", "rg --pre aws x docs", "npm --script-shell='aws' run test",
  ];
  const listed = [
    "tmux new-session -d -s x -- node -e 'console.log(process.env)'", "tmux new -d sh -c 'printenv'", "tmux send-keys -t x -l 'printenv'", "tmux if-shell true 'run-shell printenv'",
    "LESSOPEN='|printenv' git log", "rg --pre printenv x docs", "npm --script-shell='env' run test",
  ];
  assert.deepEqual(rulings(listed), every(listed, "allow"));
  for (const command of listed) assert.equal(classifyShellCommand(command).listsEnvironment, true, command);
  assert.equal(classifyShellCommand("LESSOPEN='|printenv %s' git log").listsEnvironment, undefined);
  const denied = ["tmux new -ds x 'sudo ls'", "tmux split-window -h -c docs 'sudo ls'", "sort --compress-program='sudo gzip' a.txt", "GIT_ASKPASS='sudo ask' git fetch"];
  const allowed = [
    "tmux new -d bash", "tmux new -d python3", "tmux send-keys -t x python3 Enter", "make SHELL=/opt/homebrew/bin/bash test", "tmux new-session -d -s dev", "tmux new-session -d -s \"$name\" /bin/sh -c 'sleep 0'", "tmux -S /tmp/guardme-sock new-session -d -s x -- /usr/bin/true",
    "tmux send-keys -t dev \"it's\" Enter", "tmux send-keys -t dev q", "make SHELL=sh", "make SHELL='/bin/bash -e' test", "GIT_CONFIG_GLOBAL=/dev/null git log", "GIT_CONFIG_NOSYSTEM=1 git log",
    "HOME=~ git status", "rg --pre cat x docs", "rg --pre-glob '*.pdf' --pre pdftotext x docs", "sort --compress-program=gzip a.txt", 'GIT_SSH_COMMAND="ssh -i $KEY" git fetch',
    "PAGER=cat; git -p log", "git bisect run sh -c 'npm test'", "git config user.name x", "git -c user.name=x -c core.pager=cat log",
    "fd -e md", "fd -e ts . src", "git --exec-path", "git init x", "gh alias set co 'pr checkout'", "nodemon --exec 'npm test' -w src", "bat --pager 'less -R' a.md",
    "sqlite3 x.db '.tables'", "psql -c 'select 1'", "git -c diff.pdf.textconv=pdftotext diff", "git clone https://example.com/a.git",
  ];
  assert.deepEqual(rulings([...refused, ...denied, ...allowed]), { ...every(refused, "hardDeny"), ...every(denied, "denyCommands"), ...every(allowed, "allow") });
  assert.equal(unreadProgramSettings(["git", "log"], ["GIT_CONFIG_GLOBAL="]), undefined);
  assert.match(unreadProgramSettings(["git", "-c", "includeIf.gitdir:x.path=y", "log"]) ?? "", /GuardMe does not read/u);
});

test("carried commands E6: a script or code that a handed command runs is inspected like a typed one", { skip: process.platform === "win32" }, async () => {
  const { mkdir, writeFile } = await import("node:fs/promises");
  const { join } = await import("node:path");
  const { evaluateGuardedToolCall } = await import("../src/events/register-guard.ts");
  const { startGuardMeSession, stopGuardMeSession } = await import("../src/events/register-lifecycle.ts");
  const { outsideRoot } = await import("./support/outside-root.mjs");
  const root = outsideRoot("guardme-carried-scripts-");
  const cwd = join(root, "project");
  const home = join(root, "home");
  await Promise.all([join(cwd, "closed"), join(cwd, ".pi"), join(cwd, "docs"), home].map((path) => mkdir(path, { recursive: true })));
  const files = {
    ".pi/guardme.yaml": 'version: 1\ndenyPaths:\n  - pattern: "closed/**"\n    reason: "Synthetic closed folder"\n',
    "closed/one.txt": "a\n", "docs/a.md": "a\n",
    "reads.sh": "#!/bin/sh\ncat closed/one.txt\n", "plain.sh": "#!/bin/sh\necho plain\n", "reads.py": "print(open('.env').read())\n",
    "reads.js": "console.log(require('fs').readFileSync('.env', 'utf8'))\n",
    "hands.sh": "#!/bin/sh\ngit rebase --exec ./reads.sh HEAD~1\n", "loops.sh": "#!/bin/sh\ngit rebase --exec ./loops.sh HEAD~1\n",
    "package.json": JSON.stringify({ scripts: { reads: "cat closed/one.txt", plain: "echo plain" } }),
  };
  await Promise.all(Object.entries(files).map(([name, text]) => writeFile(join(cwd, name), text, { mode: name.endsWith(".sh") ? 0o755 : 0o644 })));
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: home, environment: {} });
  const call = (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
  try {
    const refused = [
      "PAGER=./reads.sh git log", "export PAGER=./reads.sh; git log", "PAGER=./reads.sh; git -p log", "GIT_PAGER='sh reads.sh' git log", "PAGER='python3 reads.py' git log",
      "GIT_EXTERNAL_DIFF='node reads.js' git diff", "PAGER='npm run reads' git log", "git -c core.pager=./reads.sh log", "git -c core.fsmonitor=./reads.sh status",
      "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0=./reads.sh git log", "git -c alias.x='!./reads.sh' x", "git rebase --exec ./reads.sh HEAD~1",
      "git bisect run ./reads.sh", "git bisect run sh -c './reads.sh'", "git difftool -x ./reads.sh", "tar -cf /dev/null --use-compress-program=./reads.sh docs",
      "tar --to-command=./reads.sh -xf a.tar", "rsync -e ./reads.sh a b:c", "make SHELL=./reads.sh", "tmux new -d ./reads.sh", "tmux new -ds x ./reads.sh", "tmux send-keys -t x -l ./reads.sh",
      "tmux run-shell ./reads.sh", "tmux if-shell true 'run-shell ./reads.sh'", "sort --compress-program=./reads.sh docs/a.md", "rg --pre ./reads.sh x docs/a.md", "rg --pre=./reads.sh x docs",
      "npm --script-shell=./reads.sh run plain", "npm_config_script_shell=./reads.sh npm run plain", "LESSOPEN='|./reads.sh %s' git log",
      "awk 'BEGIN { system(\"./reads.sh\") }'", "awk 'BEGIN { \"./reads.sh\" | getline x; print x }'", "awk '{ print | \"./reads.sh\" }' docs/a.md", "awk 'BEGIN { system(\"./rea\" \"ds.sh\") }'",
      "cd docs && PAGER=../reads.sh git log", "nodemon --exec ./reads.sh", "BAT_PAGER=./reads.sh bat docs/a.md", "wget --use-askpass=./reads.sh https://example.com/x",
      "sqlite3 x.db '.shell ./reads.sh'", "psql -c '\\! ./reads.sh'", "mysql -e 'system ./reads.sh'", "gh alias set x '!./reads.sh'", "git clone 'ext::./reads.sh' x",
      "git -c diff.x.textconv=./reads.sh diff", "git -c merge.x.driver=./reads.sh merge y", "git -c submodule.x.update='!./reads.sh' submodule update",
      "sh hands.sh", "./hands.sh", "bash -c 'PAGER=./reads.sh git log'", "bash <<'EOF'\nPAGER=./reads.sh git log\nEOF",
      "node -e \"require('child_process').execSync('PAGER=./reads.sh git log')\"",
    ];
    for (const command of refused) assert.match((await call(command))?.reason ?? "", /closed\/one\.txt|Synthetic closed folder|protected \.env file/u, command);
    const allowed = [
      "PAGER=./plain.sh git log", "PAGER=cat git log", "GIT_PAGER='less -R' git log", "git rebase --exec ./plain.sh HEAD~1", "git rebase --exec 'npm run plain' HEAD~1", "tmux new -d ./plain.sh",
      "rg --pre ./plain.sh x docs/a.md", "awk 'BEGIN { system(\"./plain.sh\") }'", "tmux -S /tmp/guardme-sock new-session -d -s x -- /usr/bin/true", "make SHELL=/bin/sh",
      "sh loops.sh",
    ];
    for (const command of allowed) assert.equal((await call(command))?.reason, undefined, command);
  } finally {
    stopGuardMeSession(ctx);
  }
});
