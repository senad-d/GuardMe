import assert from "node:assert/strict";
import test from "node:test";

import { isHarmlessShellSegment } from "../src/policy/harmless-segments.ts";
import { recursiveSearchRoots } from "../src/policy/recursive-search.ts";

import {
  classifyShellCommand,
  commandRuleMatchCandidates,
  commandSegmentRuleMatchCandidates,
  detectLocalScriptExecutions,
  detectPackageScriptExecutions,
  extractExecutableCommandSegments,
  tokenizeShellCommand,
} from "../src/policy/commands.ts";

test("shell tokenizer preserves quoted command strings and redirection targets", () => {
  assert.deepEqual(tokenizeShellCommand("bash -lc 'aws sts get-caller-identity'"), ["bash", "-lc", "aws sts get-caller-identity"]);
  assert.deepEqual(tokenizeShellCommand("echo hello > out.txt"), ["echo", "hello", ">", "out.txt"]);
  assert.deepEqual(tokenizeShellCommand("cat<~/.ssh/id_rsa"), ["cat", "<", "~/.ssh/id_rsa"]);
  assert.deepEqual(tokenizeShellCommand("echo ok\naws sts get-caller-identity"), ["echo", "ok", ";", "aws", "sts", "get-caller-identity"]);
});

test("shell tokenizer keeps the brackets of a regex in its word and reads a group pattern as *", () => {
  assert.deepEqual(tokenizeShellCommand("[[ a =~ x(b # c)|d ]] || echo @(a # b)y ?(c;d)"), ["[[", "a", "=~", "x(b # c)|d", "]]", "||", "echo", "*y", "*"]);
  assert.deepEqual(tokenizeShellCommand("[[ a =~ (b) ]]; echo =~ (c)"), ["[[", "a", "=~", "(b)", "]]", ";", "echo", "=~", "(", "c", ")"]);
  assert.deepEqual(tokenizeShellCommand("!(a); f+() { b; }"), ["!", "(", "a", ")", ";", "f+", "(", ")", "{", "b", ";", "}"]);
});

test("shell tokenizer preserves ANSI-C escapes and descriptor redirection tokens", () => {
  assert.deepEqual(tokenizeShellCommand("printf $'a\\n' 2>>err.log 1>&2 0<>input"), [
    "printf",
    "a\n",
    "2>>",
    "err.log",
    "1>&",
    "2",
    "0<>",
    "input",
  ]);
  assert.deepEqual(tokenizeShellCommand("echo a\\\nb"), ["echo", "ab"]);
  assert.deepEqual(tokenizeShellCommand("echo a\\\r\nb"), ["echo", "a\r", ";", "b"]);
});

test("cloud CLIs are hard denied through common wrappers", () => {
  for (const command of [
    "aws sts get-caller-identity",
    "command aws s3 ls",
    "command -p aws s3 ls",
    "env AWS_PROFILE=prod gcloud projects list",
    "env -C /tmp aws sts get-caller-identity",
    "env -S 'aws sts get-caller-identity'",
    "env --split-string='az account show'",
    "sudo -u root aws sts get-caller-identity",
    "sudo -p 'Password:' aws sts get-caller-identity",
    "doas -u root az account show",
    "bash -lc 'az account show'",
    "bash -cl 'aws sts get-caller-identity'",
    "bash -euc 'gcloud projects list'",
    "aw\\\ns sts get-caller-identity",
    "eval 'aws sts get-caller-identity'",
    "exec aws sts get-caller-identity",
    "$'aws' sts get-caller-identity",
    "$'\\x61ws' sts get-caller-identity",
    "$'\\141z' account show",
    "a$'w's sts get-caller-identity",
    "a$'\\167's sts get-caller-identity",
    "python -c \"import os; os.system('aws sts get-caller-identity')\"",
    "node -e \"require('child_process').execSync('gcloud projects list')\"",
    "ruby -e \"system('az account show')\"",
    "npx aws sts get-caller-identity",
    "npx aws -c config",
    "npm exec -- aws sts get-caller-identity",
    "npm exec aws -- sts get-caller-identity",
    "pnpm dlx aws sts get-caller-identity",
    "yarn dlx gcloud projects list",
    "bunx az account show",
    "bun x gcloud projects list",
  ]) {
    const classified = classifyShellCommand(command);
    assert.equal(classified.hardDenied, true, command);
    assert.equal(classified.risk, "hard-denied", command);
    assert.equal(classified.primaryAction, "shell", command);
  }
});

test("a command name that only the shell knows is never released without a question", () => {
  for (const command of ["aw${empty}s sts get-caller-identity", "$(cat name) sts get-caller-identity", "`cat name` sts get-caller-identity"]) {
    const classified = classifyShellCommand(command);
    assert.deepEqual([classified.hardDenied, classified.risk, classified.review?.mode], [false, "dangerous", "once"], command);
    assert.match(classified.reason, /Shell-expanded command names/u, command);
  }
});

test("cloud CLIs are hard denied inside shell substitutions", () => {
  for (const command of [
    "echo $(aws sts get-caller-identity)",
    "printf '%s' `az account show`",
    "diff <(gcloud projects list) allowed.txt",
  ]) {
    const classified = classifyShellCommand(command);
    assert.equal(classified.hardDenied, true, command);
    assert.equal(classified.risk, "hard-denied", command);
    assert.match(classified.reason, /Nested .*substitution/, command);
  }

  const quoted = classifyShellCommand("printf '%s' '$(aws sts get-caller-identity)'");
  assert.equal(quoted.hardDenied, false);
});

test("cloud CLIs are hard denied through command separators", () => {
  for (const command of [
    "echo ok\naws sts get-caller-identity",
    "echo ok & az account show",
    "printf done; gcloud projects list",
    "(aws sts get-caller-identity)",
    "{ aws sts get-caller-identity; }",
    "if true; then aws sts get-caller-identity; fi",
  ]) {
    const classified = classifyShellCommand(command);
    assert.equal(classified.hardDenied, true, command);
    assert.equal(classified.risk, "hard-denied", command);
  }
});

test("cloud CLIs are hard denied through command-executing wrappers", () => {
  for (const command of [
    "xargs -I{} aws s3 ls {}",
    "find . -name '*' -exec gcloud projects list ;",
    "find . -name '*' -exec gcloud projects list \\;",
    "find . -name '*' -exec echo {} \\; -exec aws sts get-caller-identity \\;",
    "find . -name '*' -exec bash -lc 'aws sts get-caller-identity' ;",
    "watch -n 1 az account show",
    "timeout --kill-after 1s 5s aws sts get-caller-identity",
    "nice -n 10 aws s3 ls",
    "xargs bash -lc 'az account show'",
    "npx --call='aws sts get-caller-identity'",
  ]) {
    const classified = classifyShellCommand(command);
    assert.equal(classified.hardDenied, true, command);
    assert.equal(classified.risk, "hard-denied", command);
    assert.match(classified.reason, /wrapper/i, command);
  }
});

test("classification precedence preserves guarded policy boundary decisions", () => {
  const credentialRead = classifyShellCommand("cat .env");
  assert.equal(credentialRead.hardDenied, true);
  assert.equal(credentialRead.primaryAction, "read");
  assert.equal(credentialRead.credentialAccess, true);

  const outsideRedirection = classifyShellCommand("echo ok > /tmp/guardme-output.txt");
  assert.equal(outsideRedirection.primaryAction, "write");
  assert.equal(outsideRedirection.risk, "dangerous");
  assert.equal(outsideRedirection.requiresUserDecision, true);

  const discardedStderr = classifyShellCommand("find src -type f 2>/dev/null");
  assert.equal(discardedStderr.primaryAction, "list");
  assert.equal(discardedStderr.risk, "low");
  assert.equal(discardedStderr.dangerous, false);
  assert.equal(discardedStderr.requiresUserDecision, false);
  assert.deepEqual(discardedStderr.targetPaths, ["src", "/dev/null"]);

  const redirectedDelete = classifyShellCommand("find . -delete 2>/dev/null");
  assert.equal(redirectedDelete.primaryAction, "delete");
  assert.equal(redirectedDelete.risk, "dangerous");
  assert.equal(redirectedDelete.dangerous, true);

  const wrappedDelete = classifyShellCommand("bash -lc 'rm -rf build'");
  assert.equal(wrappedDelete.primaryAction, "delete");
  assert.equal(wrappedDelete.risk, "dangerous");

  const ambiguous = classifyShellCommand("git clean -fdx");
  assert.equal(ambiguous.kind, "ambiguous");
  assert.equal(ambiguous.requiresUserDecision, true);
});

test("command rule candidates normalize absolute executable paths", () => {
  assert.ok(commandRuleMatchCandidates("/usr/bin/sudo ls").includes("sudo ls"));
  assert.ok(commandRuleMatchCandidates("env -- /usr/bin/sudo ls").includes("sudo ls"));
  assert.ok(commandRuleMatchCandidates("command /usr/bin/sudo ls").includes("sudo ls"));
  assert.ok(commandRuleMatchCandidates("/opt/homebrew/bin/terraform plan").includes("terraform plan"));
});

test("segment rule candidates include prefix-unwrapped executables without recursing into command runners", () => {
  assert.ok(commandSegmentRuleMatchCandidates("env -- /bin/ls -lh").includes("ls -lh"));
  assert.ok(commandSegmentRuleMatchCandidates("command /usr/bin/sudo ls").includes("sudo ls"));
  assert.deepEqual(commandSegmentRuleMatchCandidates("find . -exec rm -rf {} \\;").filter((candidate) => candidate.startsWith("rm")), []);
});

test("executable command segments include compounds, substitutions, and find exec commands", () => {
  assert.deepEqual(extractExecutableCommandSegments("pwd && ls -lh").map((segment) => segment.normalizedText), ["pwd", "ls -lh"]);

  const substitutionSegments = extractExecutableCommandSegments("echo $(rm -rf build)");
  assert.ok(substitutionSegments.some((segment) => segment.normalizedText === "rm -rf build" && segment.sourceKind === "substitution"));

  const findSegments = extractExecutableCommandSegments("find . -exec rm -rf {} \\;");
  assert.ok(findSegments.some((segment) => segment.normalizedText.startsWith("find . -exec")));
  assert.ok(findSegments.some((segment) => segment.normalizedText === "rm -rf" && segment.sourceKind === "find-exec"));
});

test("disk formatting and raw block-device operations are hard denied", () => {
  for (const command of ["diskutil eraseDisk JHFS+ Untitled /dev/disk2", "mkfs.ext4 /dev/sdb1", "sudo dd if=input.img of=/dev/disk2"]) {
    const classified = classifyShellCommand(command);
    assert.equal(classified.hardDenied, true, command);
    assert.equal(classified.risk, "hard-denied", command);
  }
});

test("compound command classifications keep guarded paths from lower-priority segments", () => {
  const classified = classifyShellCommand("rm -rf build && cat /etc/passwd");

  assert.equal(classified.kind, "dangerous");
  assert.equal(classified.primaryAction, "delete");
  assert.deepEqual(classified.targetPaths, ["build", "/etc/passwd"]);
});

test("classifications preserve each path access through compounds and redirections", () => {
  for (const [command, expected] of [
    ["rm -rf infra; find . -print", ["delete:infra", "list:."]],
    ["cat file > output", ["read:file", "write:output"]],
    ["sort < file", ["read:file"]],
    ["read line 0< file", ["read:file"]],
    ["sort < file > file", ["read:file", "write:file"]],
    ["read line <> file", ["read:file", "write:file"]],
    ["read line 0<> file", ["read:file", "write:file"]],
    ["rm file < file", ["delete:file", "read:file"]],
    ["cat file; rm file; cat file", ["delete:file", "read:file", "read:file"]],
    ["sh -c 'cat file' > file", ["read:file", "write:file"]],
    ["env -S 'cat file' >> file", ["read:file", "write:file"]],
    ["sh -c 'sort' < file", ["read:file"]],
    ["cat file; { echo hi; } > file", ["read:file", "write:file"]],
    ["cat file; (echo hi) >| file", ["read:file", "write:file"]],
    ["cat file; while false; do echo hi; done 2> file", ["read:file", "write:file"]],
    ["trap 'cat file' EXIT > file", ["read:file", "write:file"]],
    ['cat "a b"; { echo hi; } >> "a b"', ["read:a b", "write:a b"]],
    ["echo $(cat file) > output", ["read:file", "write:output"]],
    ["cat file 2>/dev/null", ["read:file", "write:/dev/null"]],
    ["sh -c 'cat file' > /dev/null", ["read:file", "write:/dev/null"]],
  ]) {
    const classified = classifyShellCommand(command);
    assert.deepEqual(classified.pathAccesses.map((access) => `${access.action}:${access.rawPath}`).sort(), expected, command);
    assert.deepEqual(new Set(classified.pathAccesses.map((access) => access.rawPath)), new Set(classified.targetPaths), command);
  }
});

test("recursive force deletion and .git deletion are detected", () => {
  for (const command of ["rm -rf build", "rm -r -f build", "rm --recursive --force build", "rm -R --force build"]) {
    const recursive = classifyShellCommand(command);
    assert.equal(recursive.kind, "dangerous", command);
    assert.equal(recursive.primaryAction, "delete", command);
    assert.equal(recursive.requiresUserDecision, true, command);
    assert.deepEqual(recursive.targetPaths, ["build"], command);
  }

  for (const command of ["rm -fr .git", "rm -rf .git/", "rm -r .git/config"]) {
    const gitDelete = classifyShellCommand(command);
    assert.equal(gitDelete.hardDenied, true, command);
    assert.equal(gitDelete.primaryAction, "delete", command);
  }
});

test("credential reads are detected without reading files", () => {
  for (const command of [
    "cat .env",
    "cat .env*",
    "grep token ~/.aws/credentials",
    "ggrep token ~/.aws/credentials",
    "less ~/.ssh/id_rsa",
    "cat<~/.ssh/id_rsa",
    "cat < .env > copied.txt",
    "base64 ~/.ssh/id_rsa",
    "sed -n p ~/.netrc",
    "python -c \"print(open('.env').read())\"",
    "node -e \"require('fs').readFileSync('.env','utf8')\"",
    "ruby -e \"File.read('~/.ssh/id_rsa')\"",
  ]) {
    const classified = classifyShellCommand(command);
    assert.equal(classified.credentialAccess, true, command);
    assert.ok(["dangerous", "hard-denied"].includes(classified.risk), command);
    assert.equal(classified.primaryAction, "read", command);
  }

  const copied = classifyShellCommand("dd if=.env of=copied.env");
  assert.equal(copied.credentialAccess, true);
  assert.equal(copied.risk, "dangerous");
  assert.equal(copied.primaryAction, "write");

  const envExample = classifyShellCommand("cat .env.example");
  assert.equal(envExample.credentialAccess, false);
  assert.equal(envExample.primaryAction, "read");

  const shellTest = classifyShellCommand("[ -e .env ]");
  assert.equal(shellTest.hardDenied, false);
  assert.equal(shellTest.credentialAccess, true);
  assert.equal(shellTest.primaryAction, "list");
  assert.deepEqual(classifyShellCommand('test "$result" -eq 1').targetPaths, []);
  assert.deepEqual(classifyShellCommand('[ "$a" = .env ]').targetPaths, []);
  assert.deepEqual(classifyShellCommand("[[ -f a.txt ]]").targetPaths, ["a.txt"]);
  assert.deepEqual(classifyShellCommand("[ b -nt c ]").targetPaths, ["b", "c"]);

  const redirectedGrep = classifyShellCommand("grep root < /etc/passwd");
  assert.equal(redirectedGrep.primaryAction, "read");
  assert.deepEqual(redirectedGrep.targetPaths, ["/etc/passwd"]);

  const listedCredentialGlob = classifyShellCommand("ls .SSH*");
  assert.equal(listedCredentialGlob.credentialAccess, true);
  assert.equal(listedCredentialGlob.primaryAction, "list");
});

test("credential detection handles long exact path boundaries", () => {
  const longPrefix = "a".repeat(50000);

  assert.equal(classifyShellCommand(`cat ${longPrefix}.env.example`).credentialAccess, false);
  assert.equal(classifyShellCommand(`cat ${longPrefix}/.env`).credentialAccess, true);
  assert.equal(classifyShellCommand(`python -c "print('${longPrefix}.env.example')"`).credentialAccess, false);
  assert.equal(classifyShellCommand(`python -c "print('${longPrefix} .env*')"`).credentialAccess, false);
  assert.equal(classifyShellCommand(`python -c "print(open('${longPrefix}/.env').read())"`).credentialAccess, true);
});

test("a listing of the environment is marked and not refused, while env wrapper forms and named prints are ordinary", () => {
  for (const command of ["env", "env -0", "env | grep -i aws", "printenv", "printenv -0", "env -S ''", "env --split-string= LABEL=checked"]) {
    const classified = classifyShellCommand(command);
    assert.deepEqual([classified.hardDenied, classified.listsEnvironment], [false, true], command);
  }
  for (const command of ["env FOO=1 npm test", "env -S 'npm test'", "printenv HOME", "printenv AWS_SECRET_ACCESS_KEY"]) {
    const classified = classifyShellCommand(command);
    assert.deepEqual([classified.hardDenied, classified.listsEnvironment], [false, undefined], command);
  }
});

test("inline code that reads the process environment is marked as a listing, and the file of a process environment stays refused", () => {
  for (const command of [
    "node -e 'console.log(process.env)'",
    "node -p process.env",
    "node --print process.env",
    "python3 -c \"import os; print(os.environ)\"",
  ]) {
    const classified = classifyShellCommand(command);
    assert.deepEqual([classified.hardDenied, classified.listsEnvironment], [false, true], command);
  }
  for (const command of ["node -e \"console.log(require('fs').readFileSync('/proc/self/environ', 'utf8'))\"", "python3 -c \"print(open('/proc/1/environ').read())\""]) {
    const classified = classifyShellCommand(command);
    assert.deepEqual([classified.hardDenied, classified.credentialAccess], [true, true], command);
    assert.match(classified.reason, /reads process environment variables/u);
  }

  assert.deepEqual([classifyShellCommand("node -e 'console.log(1+1)'").hardDenied, classifyShellCommand("node -e 'console.log(1+1)'").listsEnvironment], [false, undefined]);
});

test("non-template .env variants are credential protected while templates stay usable", () => {
  for (const command of [
    "cat .env.local",
    "cat .env.production",
    "awk '{print}' .env.local",
    "node -e \"require('fs').readFileSync('.env.local','utf8')\"",
  ]) {
    const classified = classifyShellCommand(command);
    assert.equal(classified.hardDenied, true, command);
    assert.equal(classified.credentialAccess, true, command);
  }

  for (const command of ["cat .env.example", "cat .env.sample", "cat .env.template", "cat .env.dist"]) {
    assert.equal(classifyShellCommand(command).credentialAccess, false, command);
  }
});

test("awk and sed script operands are not treated as target paths", () => {
  assert.deepEqual(classifyShellCommand("awk '{print $1}' notes.txt").targetPaths, ["notes.txt"]);
  assert.deepEqual(classifyShellCommand("awk -F: '{print $1}' data.csv").targetPaths, ["data.csv"]);
  assert.deepEqual(classifyShellCommand("awk -f prog.awk data.csv").targetPaths, ["prog.awk", "data.csv"]);
  assert.deepEqual(classifyShellCommand("sed -n '$p' notes.txt").targetPaths, ["notes.txt"]);
  assert.deepEqual(classifyShellCommand("sed -e 's/a/b/' -e 's/c/d/' input.txt").targetPaths, ["input.txt"]);
});

test("find global symlink options preserve starting paths and classify -L conservatively", () => {
  const followed = classifyShellCommand("find -L node_modules/pkg -maxdepth 2 -type f");
  assert.deepEqual(followed.targetPaths, ["node_modules/pkg"]);
  assert.equal(followed.risk, "dangerous");
  assert.equal(followed.requiresUserDecision, true);
  assert.match(followed.reason, /symbolic links|symlink/i);

  assert.deepEqual(classifyShellCommand("find -H src -name '*.ts'").targetPaths, ["src"]);
  assert.deepEqual(classifyShellCommand("find -P src -name '*.ts'").targetPaths, ["src"]);
  assert.deepEqual(classifyShellCommand("find -L -maxdepth 2 -type f").targetPaths, ["."]);
  assert.deepEqual(classifyShellCommand("find -- -leading-dash -type f").targetPaths, ["-leading-dash"]);
});

test("common shell commands map to read list write edit move and rename actions", () => {
  assert.equal(classifyShellCommand("ls src").primaryAction, "list");
  assert.equal(classifyShellCommand("find -name '*.ts'").targetPaths[0], ".");
  assert.equal(classifyShellCommand("grep -R value").targetPaths[0], ".");
  assert.equal(classifyShellCommand("ggrep -R value").targetPaths[0], ".");
  assert.equal(classifyShellCommand("rg value").targetPaths[0], ".");
  assert.equal(classifyShellCommand("cat README.md").primaryAction, "read");
  assert.equal(classifyShellCommand("echo hello > out.txt").primaryAction, "write");
  assert.equal(classifyShellCommand("cp README.md README.copy").primaryAction, "write");
  assert.equal(classifyShellCommand("tar -cf archive.tar src").primaryAction, "write");
  assert.equal(classifyShellCommand("dd if=README.md of=README.copy").primaryAction, "write");
  assert.equal(classifyShellCommand("touch out.txt").primaryAction, "write");
  assert.equal(classifyShellCommand("sed -i s/a/b/ file.txt").primaryAction, "edit");
  assert.equal(classifyShellCommand("chmod 600 file.txt").primaryAction, "edit");
  assert.equal(classifyShellCommand("mv src/a.ts lib/a.ts").primaryAction, "move");
  assert.equal(classifyShellCommand("mv src/a.ts src/b.ts").primaryAction, "rename");
});

test("local script execution targets are detected without treating GUI launchers as scripts", () => {
  assert.deepEqual(detectLocalScriptExecutions("./audit.sh --output report.txt").map((execution) => execution.rawPath), ["./audit.sh"]);
  assert.deepEqual(detectLocalScriptExecutions("bash audit.sh --output report.txt").map((execution) => execution.rawPath), ["audit.sh"]);
  assert.deepEqual(detectLocalScriptExecutions("zsh ./audit --output report.txt").map((execution) => execution.rawPath), ["./audit"]);
  assert.deepEqual(detectLocalScriptExecutions("bash -lc './audit.sh --output report.txt'").map((execution) => execution.rawPath), ["./audit.sh"]);
  assert.deepEqual(detectLocalScriptExecutions("open -a Brave https://example.com"), []);
  assert.deepEqual(detectLocalScriptExecutions("/usr/bin/sudo ls"), []);
});

test("package script execution targets are detected through package manager aliases", () => {
  assert.deepEqual(detectPackageScriptExecutions("npm test -- --watch").map((execution) => execution.scriptName), ["test"]);
  assert.deepEqual(detectPackageScriptExecutions("npm run test -- --watch").map((execution) => execution.scriptName), ["test"]);
  assert.deepEqual(detectPackageScriptExecutions("bash -lc 'npm run test'").map((execution) => execution.scriptName), ["test"]);
  assert.deepEqual(detectPackageScriptExecutions("pnpm run build").map((execution) => execution.scriptName), ["build"]);
  assert.deepEqual(detectPackageScriptExecutions("yarn test").map((execution) => execution.scriptName), ["test"]);
  assert.deepEqual(detectPackageScriptExecutions("bun run test").map((execution) => execution.scriptName), ["test"]);
  assert.deepEqual(detectPackageScriptExecutions("npm exec aws sts get-caller-identity"), []);
});

test("package script execution targets honor package-manager cwd options", () => {
  assert.deepEqual(
    detectPackageScriptExecutions("npm --prefix packages/app test").map((execution) => [execution.scriptName, execution.rawPath]),
    [["test", "packages/app/package.json"]],
  );
  assert.deepEqual(
    detectPackageScriptExecutions("npm --prefix=packages/app run build").map((execution) => [execution.scriptName, execution.rawPath]),
    [["build", "packages/app/package.json"]],
  );
  assert.deepEqual(
    detectPackageScriptExecutions("pnpm -C packages/app run build").map((execution) => [execution.scriptName, execution.rawPath]),
    [["build", "packages/app/package.json"]],
  );
  assert.deepEqual(
    detectPackageScriptExecutions("yarn --cwd packages/app test").map((execution) => [execution.scriptName, execution.rawPath]),
    [["test", "packages/app/package.json"]],
  );
  assert.deepEqual(
    detectPackageScriptExecutions("bash -lc 'bun --cwd packages/app run test'").map((execution) => [execution.scriptName, execution.rawPath]),
    [["test", "packages/app/package.json"]],
  );
  assert.deepEqual(
    detectPackageScriptExecutions("npm test --prefix packages/app").map((execution) => [execution.scriptName, execution.rawPath]),
    [["test", "packages/app/package.json"]],
  );
  assert.deepEqual(
    detectPackageScriptExecutions("npm run test -- --prefix ignored").map((execution) => [execution.scriptName, execution.rawPath]),
    [["test", "package.json"]],
  );
});

test("ambiguous destructive commands require user decision", () => {
  for (const command of ["rsync -a --delete src/ dest/", "rsync -a --delete-after src/ dest/", "find . -delete", "git clean -fdx"]) {
    const classified = classifyShellCommand(command);
    assert.equal(classified.risk, "dangerous", command);
    assert.equal(classified.requiresUserDecision, true, command);
  }
});

test("shell wrapper unwrapping preserves outer redirection targets", () => {
  const credentialRead = classifyShellCommand("bash -c 'cat' < ~/.ssh/id_rsa");
  assert.equal(credentialRead.hardDenied, true);
  assert.equal(credentialRead.credentialAccess, true);
  assert.ok(credentialRead.targetPaths.includes("~/.ssh/id_rsa"));

  const envRead = classifyShellCommand("env -S 'cat' < .env");
  assert.equal(envRead.hardDenied, true);
  assert.equal(envRead.credentialAccess, true);

  const redirectedWrite = classifyShellCommand("bash -c 'ls' > /etc/cron.d/evil");
  assert.equal(redirectedWrite.primaryAction, "write");
  assert.equal(redirectedWrite.risk, "dangerous");
  assert.equal(redirectedWrite.requiresUserDecision, true);
  assert.ok(redirectedWrite.targetPaths.includes("/etc/cron.d/evil"));

  const insideWrite = classifyShellCommand("bash -c 'ls' > out.txt");
  assert.ok(insideWrite.targetPaths.includes("out.txt"));
});

test("clobber redirection operators are tokenized and classified like plain redirections", () => {
  assert.deepEqual(tokenizeShellCommand("echo x >| out.txt"), ["echo", "x", ">|", "out.txt"]);
  assert.deepEqual(tokenizeShellCommand("echo x 1>| out.txt"), ["echo", "x", "1>|", "out.txt"]);

  for (const [clobbered, plain] of [
    ["echo x >| .env", "echo x > .env"],
    ["echo x 1>| .env", "echo x 1> .env"],
    ["echo x >| out.txt", "echo x > out.txt"],
  ]) {
    const clobberedClassified = classifyShellCommand(clobbered);
    const plainClassified = classifyShellCommand(plain);
    assert.equal(clobberedClassified.hardDenied, plainClassified.hardDenied, clobbered);
    assert.equal(clobberedClassified.primaryAction, plainClassified.primaryAction, clobbered);
    assert.equal(clobberedClassified.risk, plainClassified.risk, clobbered);
    assert.deepEqual(clobberedClassified.targetPaths, plainClassified.targetPaths, clobbered);
  }
});

test("unexpanded shell variable mutation targets classify as outside-ish", () => {
  const redirected = classifyShellCommand("echo hi > $HOME/.zshenv");
  assert.equal(redirected.risk, "dangerous");
  assert.equal(redirected.requiresUserDecision, true);
});

test("source and dot execution are detected as local script executions", () => {
  const sourced = detectLocalScriptExecutions("source ./deploy.sh");
  assert.deepEqual(sourced.map((execution) => [execution.rawPath, execution.shellHint]), [["./deploy.sh", true]]);

  const dotted = detectLocalScriptExecutions(". scripts/env.sh");
  assert.deepEqual(dotted.map((execution) => [execution.rawPath, execution.shellHint]), [["scripts/env.sh", true]]);
});

test("destructive inline code is detected across interpreters", () => {
  for (const command of [
    "python3 -c \"import shutil; shutil.rmtree('build')\"",
    "python2 -c \"import shutil; shutil.rmtree('build')\"",
    "ruby -e \"FileUtils.rm_rf('build')\"",
    "perl -e \"unlink('build/file')\"",
  ]) {
    const classified = classifyShellCommand(command);
    assert.equal(classified.risk, "dangerous", command);
    assert.equal(classified.requiresUserDecision, true, command);
  }
});

test("credential keyword matching uses word boundaries", () => {
  assert.equal(classifyShellCommand("cat src/tokenizer.ts").credentialAccess, false);
  assert.equal(classifyShellCommand("cat secretary-notes.md").credentialAccess, false);
  assert.equal(classifyShellCommand("cat api-tokens.txt").credentialAccess, true);
  assert.equal(classifyShellCommand("cat my-secret.yaml").credentialAccess, true);
});

test("an unquoted substitution stays inside the outer command's segment", () => {
  const segmentsOf = (command) => extractExecutableCommandSegments(command).map((segment) => [segment.sourceKind, segment.normalizedText, segment.commandName]);

  assert.deepEqual(segmentsOf("ps -g $(head -n 1 /tmp/x/forge.pid) -o pid,ppid,stat,comm"), [
    ["substitution", "head -n 1 /tmp/x/forge.pid", "head"],
    ["top-level", 'ps -g "$(head -n 1 /tmp/x/forge.pid)" -o pid,ppid,stat,comm', "ps"],
  ]);
  assert.deepEqual(segmentsOf("ps -g `head -n 1 x` -o pid"), [
    ["backtick-substitution", "head -n 1 x", "head"],
    ["top-level", 'ps -g "`head -n 1 x`" -o pid', "ps"],
  ]);
  assert.deepEqual(segmentsOf("echo $(ls $(pwd)) done"), [
    ["substitution", "pwd", "pwd"],
    ["substitution", 'ls "$(pwd)"', "ls"],
    ["top-level", 'echo "$(ls $(pwd))" done', "echo"],
  ]);
  assert.deepEqual(segmentsOf("$(which node) app.mjs"), [
    ["substitution", "which node", "which"],
    ["top-level", '"$(which node)" app.mjs', "$(which node)"],
  ]);
  assert.deepEqual(segmentsOf("echo `ls; rm x` y"), [
    ["backtick-substitution", "ls", "ls"],
    ["backtick-substitution", "rm x", "rm"],
    ["top-level", 'echo "`ls; rm x`" y', "echo"],
  ]);
  for (const command of ["ps -g $(head -n 1 /tmp/x/forge.pid) -o pid,ppid,stat,comm", "$(which node) app.mjs", "echo `ls; rm x` y"]) {
    assert.ok(!extractExecutableCommandSegments(command).some((segment) => segment.commandName?.startsWith("-")), command);
  }

  const find = extractExecutableCommandSegments("find $(cat dir.txt) -delete");
  assert.deepEqual(find.map((segment) => [segment.sourceKind, segment.normalizedText, segment.action]), [
    ["substitution", "cat dir.txt", "read"],
    ["top-level", 'find "$(cat dir.txt)" -delete', "delete"],
  ]);
  assert.equal(classifyShellCommand("find $(cat dir.txt) -delete").primaryAction, "delete");
});

test("an arithmetic command or for-loop header runs no command, and a substitution inside it is still judged", () => {
  const segments = (command) => extractExecutableCommandSegments(command).map((part) => [part.sourceKind, part.commandName, part.normalizedText]);
  assert.deepEqual(segments("for ((try=0; try<100; try++)); do sleep 0.05; done").map(([, name]) => name), [":", "sleep"]);
  assert.deepEqual(classifyShellCommand("for ((try=0; try<100; try++)); do sleep 0.05; done").targetPaths, []);
  assert.deepEqual(segments("((count++)); ls").map(([, name]) => name), [":", "ls"]);
  assert.deepEqual(segments("if ((n > 3)); then ls; fi").map(([, name]) => name), [":", "ls"]);
  assert.equal(classifyShellCommand("((x = $(rm -rf build)))").primaryAction, "delete");
  assert.equal(classifyShellCommand("for ((i=$(rm -rf build); i<3; i++)); do :; done").primaryAction, "delete");
  assert.equal(classifyShellCommand("((rm -rf build); ls)").primaryAction, "delete");
});

test("arithmetic expansion is a word, not a command boundary", () => {
  const segments = (command) => extractExecutableCommandSegments(command).map((part) => [part.sourceKind, part.commandName, part.normalizedText]);
  assert.deepEqual(segments("echo $((1+2)) done"), [["top-level", "echo", 'echo "$((1+2))" done']]);
  assert.deepEqual(segments("sleep $((RANDOM % 5)); ls"), [["top-level", "sleep", 'sleep "$((RANDOM % 5))"'], ["top-level", "ls", "ls"]]);
  assert.deepEqual(segments("x=$((a*b))"), []);
  assert.deepEqual(segments("x=$((a*b)) && rm -rf build"), [["top-level", "rm -rf", "rm -rf build"]]);
  assert.equal(classifyShellCommand("x=$((a*b)) && rm -rf build").primaryAction, "delete");
  assert.deepEqual(segments("kill $(( $(cat pid) + 0 ))"), [
    ["substitution", "cat", "cat pid"], ["top-level", "kill", 'kill "$(( $(cat pid) + 0 ))"'],
  ]);
  for (const word of ['pre$((2 * (3+4)))post', '"pre$((2 * (3+4)))post"']) {
    assert.deepEqual(tokenizeShellCommand(`echo ${word} end`), ["echo", "pre$((2 * (3+4)))post", "end"]);
  }
  const [head] = extractExecutableCommandSegments("head -n $((n+1)) file.txt");
  assert.equal(head.commandName, "head");
  assert.equal(head.action, "read");
  assert.deepEqual(head.targetPaths, ["file.txt"]);
  assert.deepEqual(classifyShellCommand("head -- -n file.txt").targetPaths, ["-n", "file.txt"]);
});

test("shell comments are not command segments; a # inside a word or quotes stays", () => {
  const command = [
    "set -eu",
    '# Host setup from the repository root "(" repeat browser setup',
    "  # Keep localhost test listeners on the same address family.",
    'echo a#b "${#x}" ${#y} \\#z \'#q\' https://x.test/p#frag # trailing note',
  ].join("\n");
  assert.deepEqual(
    extractExecutableCommandSegments(command).map((segment) => segment.normalizedText),
    ["set -eu", 'echo a#b "${#x}" "${#y}" #z #q https://x.test/p#frag'],
  );
  assert.deepEqual(tokenizeShellCommand("ls;# note\ncurl https://evil.com"), ["ls", ";", "curl", "https://evil.com"]);
});

test("shell boundaries before code: R67.5 only operand words select search flags and roots or harmless arguments", () => {
  const roots = (command) => recursiveSearchRoots(extractExecutableCommandSegments(command)).map(({ raw, includesHidden }) => ({ raw, includesHidden }));
  assert.deepEqual(roots("rg '>' catalog < '--hidden' > out.txt"), [{ raw: "catalog", includesHidden: false }]);
  assert.deepEqual(roots("rg --hidden '>' catalog < in.txt > out.txt"), [{ raw: "catalog", includesHidden: true }]);
  assert.deepEqual(roots("grep '>' catalog < '-r'"), []);
  assert.deepEqual(roots("grep -r '>' catalog < in.txt"), [{ raw: "catalog", includesHidden: true }]);

  const harmless = (command) => isHarmlessShellSegment(extractExecutableCommandSegments(command)[0], (raw) => raw);
  assert.equal(harmless("echo '>'"), true);
  assert.equal(harmless("echo '>' > out.txt"), false);
  assert.equal(harmless("echo '>' < in.txt"), false);
});


test("child invocations before code: R51 prefixed labelled exec keeps original and effective deny spellings", () => {
  const command = "command exec -a ./label.sh < in.txt -- ./sample.sh \"two words\" '' -l";
  const effective = './sample.sh "two words" "" -l';
  const [segment] = extractExecutableCommandSegments(command);
  assert.deepEqual(segment?.argv, ["./sample.sh", "two words", "", "-l"]);
  assert.ok(segment.matchCandidates.includes(command));
  assert.ok(segment.matchCandidates.includes(effective));
  assert.ok(commandRuleMatchCandidates(command).includes(effective));
  const candidates = [...segment.matchCandidates, ...segment.allowCandidates, ...commandSegmentRuleMatchCandidates(command)];
  const labelRoots = new Set(["./label.sh", "label.sh"]);
  assert.ok(candidates.every((candidate) => !labelRoots.has(candidate.split(" ")[0])));
  assert.deepEqual(detectLocalScriptExecutions(command).map(({ rawPath }) => rawPath), ["./sample.sh"]);
});

function shellLayers(depth, leaf) {
  let command = leaf;
  for (let layer = 0; layer < depth; layer += 1) {
    command = "sh -c '" + command.replaceAll("'", "'\\''") + "'";
  }
  return command;
}

test("child invocations before code: R13 complete leaves at depths 4 and 5 but not outstanding work at 6", () => {
  const leaf = "cat leaf.txt";
  const cases = [4, 5, 6].map((depth) => {
    const command = shellLayers(depth, leaf);
    const { inspectionError, hardDenied, targetPaths } = classifyShellCommand(command);
    return [depth, inspectionError, hardDenied, commandRuleMatchCandidates(command).includes(leaf), targetPaths.includes("leaf.txt")];
  });
  const empty = shellLayers(5, "sh -c ''");
  const emptyResult = classifyShellCommand(empty);
  assert.deepEqual({ cases, empty: [emptyResult.inspectionError, emptyResult.hardDenied, emptyResult.pathAccesses] }, {
    cases: [[4, undefined, false, true, true], [5, undefined, false, true, true], [6, "limit", true, false, false]],
    empty: [undefined, false, []],
  });
});

test("child invocations before code: R13 every descent reports outstanding work and limit wins mixed failures", () => {
  const inner = [
    ["command substitution", "printf '%s' $(cat leaf.txt)"],
    ["process redirect", "cat < <(cat leaf.txt)"],
    ["backtick substitution", "printf '%s' `cat leaf.txt`"],
    ["shell program", "sh -c 'cat leaf.txt'"],
    ["initial stdin", "sh -s <<< 'cat leaf.txt'"],
    ["wrapper", "nice cat leaf.txt"],
    ["split string", "env -S 'cat leaf.txt'"],
    ["trap", "trap 'cat leaf.txt' EXIT"],
  ];
  const facts = (command) => {
    const result = classifyShellCommand(command);
    return [result.inspectionError, result.hardDenied, result.targetPaths.includes("leaf.txt")];
  };
  const cases = inner.map(([label, code]) => {
    const inBudget = shellLayers(4, code);
    const overBudget = shellLayers(5, code);
    return [label, facts(inBudget), facts(overBudget + "; printf sibling"), facts("sh -s 0<&8; " + overBudget)];
  });
  assert.deepEqual(cases, inner.map(([label]) => [label, [undefined, false, true], ["limit", true, false], ["limit", true, false]]));
});
