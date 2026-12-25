import assert from "node:assert/strict";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { classifyShellCommand } from "../src/policy/commands.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { expandTreeAccess, walkTree } from "../src/policy/recursive-search.ts";
import { makeTar, makeTarGz, makeZip } from "./support/archives.mjs";
import { outsideRoot } from "./support/outside-root.mjs";

const POLICY_MEMBER = { name: ".pi/guardme.yaml", content: "version: 1\n" };

async function fixture() {
  const root = outsideRoot("guardme-archive-reach-");
  const cwd = join(root, "project");
  const home = join(root, "home");
  const folders = [".pi", ".git/hooks", "docs", "closed", "empty", "src/private", "src/generated", "src/keep", "other/generated", "plain/deep", "stage/.pi", "linked"];
  await Promise.all([home, ...folders.map((folder) => join(cwd, folder))].map((path) => mkdir(path, { recursive: true })));
  const files = {
    ".env": "A=1\n", "one.txt": "a\n", "settings.json": "{}\n", "settings.json.gz": "x", "settings.json.xz": "x", "notes.txt.gz": "x",
    "docs/a.md": "x", "closed/one.txt": "x", "src/a.ts": "x", "src/private/key.txt": "k", "src/generated/api.ts": "g", "src/keep/x.txt": "k",
    "other/generated/api.ts": "o", "plain/deep/f.txt": "p", "plain/top.txt": "p", "stage/.pi/guardme.yaml": "version: 1\n", "linked/plain.txt": "p",
    "evil.tar": makeTar([POLICY_MEMBER]), "evil.tgz": makeTarGz([POLICY_MEMBER]), "evil.zip": makeZip([POLICY_MEMBER]),
    "envs.tar": makeTar([{ name: ".env", content: "A=2\n" }]), "docs.tar": makeTar([{ name: "docs/a.md", content: "y" }]),
    "hooks.tar": makeTar([{ name: ".git/hooks/pre-commit", content: "#!/bin/sh\n" }]),
    "nested.tar": makeTar([{ name: "pkg/docs/a.md", content: "y" }]),
    "good.tar": makeTar([{ name: "lib/", type: "5" }, { name: "lib/x.js", content: "1" }, { name: "lib/y.js", content: "2" }]),
    "good.zip": makeZip([{ name: "lib/x.js", content: "1" }]),
    "up.tar": makeTar([{ name: "../outside.txt", content: "1" }]),
    "abs.tar": makeTar([{ name: join(home, ".bashrc"), content: "1" }]),
    "link.tar": makeTar([{ name: "sub", type: "2", link: ".pi" }, { name: "sub/guardme.yaml", content: "version: 1\n" }]),
    "hard.tar": makeTar([{ name: "copy", type: "1", link: ".env" }]),
    "weird.tar.xz": Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 1, 2, 3]),
  };
  await Promise.all(Object.entries(files).map(([name, data]) => writeFile(join(cwd, name), data)));
  await symlink(join(cwd, "src", "private", "key.txt"), join(cwd, "linked", "key"));
  const defaults = createBuiltInDefaultPolicy();
  const rules = (patterns) => patterns.map((pattern) => ({ pattern }));
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", {
    ...defaults,
    denyPaths: [...defaults.denyPaths, ...rules(["closed/**", "src/private/**"])],
    readOnlyPaths: [...defaults.readOnlyPaths, ...rules(["docs/**", "src/generated/**", "settings.json"])],
    noDeletePaths: [...defaults.noDeletePaths, ...rules(["src/keep/**"])],
  })]).config;
  const decide = async (command) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd, home, "bash");
    assert.ok("request" in mapped, command);
    return evaluatePolicyRequest({ policy, ...mapped });
  };
  const outcome = async (command) => {
    const decision = await decide(command);
    return decision.reasonCode === "inspection-review" ? "review" : decision.outcome;
  };
  const each = async (expected, commands) => {
    for (const command of commands) assert.equal(await outcome(command), expected, command);
  };
  return { root, cwd, home, policy, decide, outcome, each };
}

test("archive reach R1: each member of an archive is judged at the place it is unpacked to", async () => {
  const { each, decide } = await fixture();
  await each("deny", [
    "tar -xf evil.tar", "tar xf evil.tar", "tar -xzf evil.tgz", "tar -xf evil.zip", "unzip evil.zip", "unzip -o -q evil.zip",
    "tar -xf envs.tar", "tar -xf docs.tar", "tar -xf hooks.tar", "tar -xf nested.tar --strip-components=1",
    "python3 -m zipfile -e evil.zip .", "python3 -m tarfile -e evil.tar", "cd src && tar -xf ../docs.tar -C ..", "tar -xf good.tar -C docs",
    "tar -xOf envs.tar .env", "tar -xf closed/one.txt",
  ]);
  await each("allow", [
    "tar -xf good.tar", "tar -xzf good.tar -C src", "unzip good.zip", "unzip good.zip -d fresh", "tar -xf nested.tar",
    "tar -xf docs.tar -C empty", "tar -xf docs.tar -C /tmp", "tar -tf evil.tar", "tar -xOf good.tar lib/x.js", "unzip -l evil.zip",
    "tar -xf docs.tar lib/x.js", "cd src && tar -xf ../docs.tar",
  ]);
  const { reason } = await decide("tar -xf evil.tar");
  assert.match(reason, /The command reaches '\.pi\/guardme\.yaml'/u);
});

test("archive reach R2: a member that leaves the folder, or goes through a link, is judged where it ends", async () => {
  const { each } = await fixture();
  await each("deny", ["tar -xPf abs.tar", "tar -xPf up.tar", "tar -xf link.tar", "tar -xf hard.tar"]);
  await each("allow", ["tar -xf up.tar", "tar -xf abs.tar"]);
});

test("archive reach R3: an archive GuardMe cannot read needs a person when it lands among files of the project", async () => {
  const { each, decide } = await fixture();
  await each("review", [
    "curl -sL https://example.com/a.tgz | tar xz", "cat evil.tar | tar x", "tar -x < evil.tar", "gunzip -c evil.tgz | tar x",
    "tar -xf weird.tar.xz", "cp evil.tar a.tar && tar -xf a.tar", "curl -sL https://example.com/a.tgz | tar xz -C src",
    "tar -xf good.tar --transform=s/lib/docs/", "curl -sL https://example.com/a.tgz | tar xz 'lib/*'",
  ]);
  await each("allow", [
    "curl -sL https://example.com/a.tgz | tar xz -C fresh", "mkdir -p fresh && curl -sL https://example.com/a.tgz | tar xz -C fresh",
    "curl -sL https://example.com/a.tgz | tar xz -C empty", "curl -sL https://example.com/a.tgz | tar xz -C /tmp",
    "curl -sL https://example.com/a.tgz | tar xzO > out.txt", "curl -sL https://example.com/a.tgz | tar xz lib/x.js",
    "tar -xf weird.tar.xz -C empty",
  ]);
  await each("deny", ["curl -sL https://example.com/a.tgz | tar xz .env", "curl -sL https://example.com/a.tgz | tar xz -C docs"]);
  const { reason } = await decide("cat evil.tar | tar x");
  assert.match(reason, /GuardMe cannot see what/u);
});

test("archive reach R4: a folder that is copied, moved, removed or packed is judged file by file", async () => {
  const { each, decide } = await fixture();
  await each("deny", [
    "cp -r src out", "cp -R src/ out/", "cp -a src /tmp/guardme-out", "rsync -a src/ out/", "tar -cf a.tar src", "tar -czf a.tgz -C src .", "zip -r a.zip src",
    "cp -r other/generated src", "cp -r other/. src/", "rsync -a other/ src/", "mv other/generated src/",
    "mv src src2", "rm -r src", "cp -r stage/.pi .", "cp -a stage/. .", "cp -r . ../copy", "cd src && cp -r private ../out",
  ]);
  await each("allow", [
    "cp -r plain out", "cp -r plain/. out/", "rsync -a plain/ out/", "tar -cf a.tar plain", "zip -r a.zip plain", "mv plain plain2", "rm -r plain",
    "cp -r docs out", "tar -cf a.tar docs", "zip -r a.zip docs", "cp one.txt out.txt", "cp src/a.ts out.ts", "cp -r src/keep out",
  ]);
  assert.match((await decide("cp -r src out")).reason, /The command reaches 'src\/private\/key\.txt'/u);
  assert.match((await decide("cp -r other/generated src")).reason, /The command reaches 'src\/generated\/api\.ts'/u);
});

test("archive reach R5: a name the call leaves out is not judged, and a link is followed when the tool follows it", async () => {
  const { each } = await fixture();
  await each("allow", [
    "rsync -a --exclude private src/ out/", "rsync -a --exclude=private --exclude keep src/ out/", "rsync -a --exclude 'priv*' src/ out/",
    "tar -cf a.tar --exclude=private src", "tar -cf a.tar --exclude private src",
    "cp -R linked out", "tar -cf a.tar linked", "zip -ry a.zip linked", "rsync -a linked/ out/",
  ]);
  await each("deny", [
    "rsync -a --exclude private --include '*' src/ out/", "rsync -a --exclude keep src/ out/", "tar -cf a.tar --exclude=keep src", "tar -cf a.tar src --exclude=private",
    "cp -rL linked out", "tar -chf a.tar linked", "zip -r a.zip linked", "rsync -aL linked/ out/",
  ]);
});

test("archive reach R6: a folder GuardMe cannot see yet needs a person when it is copied among files of the project", async () => {
  const { each } = await fixture();
  await each("review", ["npm run build && cp -r build/. .", "echo x > plain/new.txt && cp -r plain/. src/"]);
  await each("allow", ["npm run build && cp -r build fresh", "echo x > plain/new.txt && cp -r plain fresh", "cp -r missing empty"]);
});

test("archive reach R7: a packed file is judged under the name it is unpacked to", async () => {
  const { each } = await fixture();
  await each("deny", ["gunzip settings.json.gz", "gzip -d settings.json.gz", "gunzip -k settings.json.gz", "unxz settings.json.xz", "xz -d settings.json.xz"]);
  await each("allow", ["gunzip notes.txt.gz", "gunzip -c settings.json.gz", "gzip -dc settings.json.gz", "gzip one.txt"]);
});

test("archive reach R8: the classifier marks the folders a call takes whole", () => {
  const trees = (command) => classifyShellCommand(command).pathAccesses.map(({ rawPath, action, tree }) => [rawPath, action, tree?.kind, tree?.kind === "copy" ? tree.destination : undefined]);
  const whole = (command) => classifyShellCommand(command).pathAccesses.map(({ tree }) => tree?.kind === "copy" ? tree.wholeFolders : undefined);
  assert.deepEqual(trees("cp -r a b"), [["a", "read", "copy", "b"], ["b", "write", undefined, undefined]]);
  assert.deepEqual(trees("cp a b"), [["a", "read", "copy", "b"], ["b", "write", undefined, undefined]]);
  assert.deepEqual([whole("cp -r a b"), whole("cp a b"), whole("rsync a b"), whole("rsync -a a b"), whole("mv a b")], [[true, undefined], [false, undefined], [false, undefined], [true, undefined], [true, undefined]]);
  assert.deepEqual(trees("cp -t out a b"), [["out", "write", undefined, undefined], ["a", "read", "copy", "out"], ["b", "read", "copy", "out"]]);
  assert.deepEqual(trees("rsync -a --exclude x a/ b/"), [["a/", "read", "copy", "b/"], ["b/", "write", undefined, undefined]]);
  assert.deepEqual(trees("mv a b"), [["a", "rename", "copy", "b"], ["b", "rename", undefined, undefined]]);
  assert.deepEqual(trees("tar -cf out.tar a b"), [["out.tar", "write", undefined, undefined], ["a", "read", "archive", undefined], ["b", "read", "archive", undefined]]);
  assert.deepEqual(trees("zip -r out.zip a"), [["out.zip", "write", undefined, undefined], ["a", "read", "archive", undefined]]);
  assert.deepEqual(trees("tar -xf a.tar -C out"), [["a.tar", "read", undefined, undefined], ["out", "write", undefined, undefined]]);
  assert.deepEqual(trees("unzip a.zip -d out"), [["a.zip", "read", undefined, undefined], ["out", "write", undefined, undefined]]);
});

test("archive reach R9: a folder is walked up to a limit, and a walk that stops early is told apart", async () => {
  const { cwd, policy } = await fixture();
  const whole = await walkTree(join(cwd, "src"), { left: 100 });
  assert.equal(whole.complete, true);
  assert.deepEqual(whole.entries.map(({ path }) => path.slice(cwd.length + 1)).sort(), ["src/a.ts", "src/generated", "src/generated/api.ts", "src/keep", "src/keep/x.txt", "src/private", "src/private/key.txt"]);
  assert.equal((await walkTree(join(cwd, "src"), { left: 3 })).complete, false);
  const source = { kind: "path", raw: "src", absolutePath: join(cwd, "src"), canonicalPath: join(cwd, "src"), exists: true, projectRoot: cwd, isInsideProject: true, action: "read" };
  await assert.rejects(expandTreeAccess({ kind: "archive" }, source, cwd, undefined, { budget: { left: 3 } }), /more than/u);
  const found = await expandTreeAccess({ kind: "copy", destination: "out", mode: "auto", followsLinks: false }, source, cwd, undefined, { budget: { left: 100 } });
  assert.ok(found.some(({ raw, action }) => raw === "src/private/key.txt" && action === "read"));
  assert.ok(found.some(({ raw, action }) => raw === "out/private/key.txt" && action === "write"));
  const request = { toolName: "bash", action: "delete", cwd, command: "rm -r src", targets: [{ ...source, action: "delete" }], partialTrees: [{ ...source, action: "delete" }] };
  const decision = evaluatePolicyRequest({ policy, request });
  assert.equal(decision.outcome, "deny");
  assert.match(decision.reason, /'src' holds what 'src\/(?:generated|keep)\/\*\*' protects/u);
  const plain = { ...source, raw: "plain", absolutePath: join(cwd, "plain"), canonicalPath: join(cwd, "plain"), action: "delete" };
  assert.equal(evaluatePolicyRequest({ policy, request: { ...request, command: "rm -r plain", targets: [plain], partialTrees: [plain] } }).outcome, "allow");
});

test("archive reach R10: a new or empty folder takes files of any name, and a folder that holds files does not", async () => {
  const { cwd, each, decide } = await fixture();
  await writeFile(join(cwd, "esc.tar"), makeTar([{ name: "../.npmrc", content: "registry=http://example.invalid\n" }]));
  await writeFile(join(cwd, "top.tar"), makeTar([{ name: "newtop/.npmrc", content: "a=1\n" }, { name: "newtop/.git/hooks/pre-commit", content: "#!/bin/sh\n" }, { name: "newtop/x.js", content: "1" }]));
  await writeFile(join(cwd, "inplain.tar"), makeTar([{ name: "plain/.npmrc", content: "a=1\n" }]));
  await writeFile(join(cwd, "rc.tar"), makeTar([{ name: ".npmrc", content: "a=1\n" }]));
  await writeFile(join(cwd, "newdocs.tar"), makeTar([{ name: "newtop/x.js", content: "1" }, { name: "docs/new/b.md", content: "1" }]));
  await each("allow", [
    "tar -xf evil.tar -C fresh", "mkdir -p fresh && tar -xf evil.tar -C fresh", "tar -xf envs.tar -C empty", "tar -xf hooks.tar -C fresh", "unzip evil.zip -d fresh",
    "cp -R stage fresh", "cp -R stage plain", "rsync -a stage/ fresh/", "tar -xf esc.tar -C fresh", "cp -R plain /tmp/guardme-plain-copy",
    "tar -xf top.tar", "tar -xf top.tar -C plain", "cp -R stage/. fresh/",
  ]);
  await each("deny", [
    "tar -xf evil.tar -C plain", "tar -xf envs.tar -C plain", "unzip evil.zip -d plain", "cp -R stage/. plain/", "rsync -a stage/ plain/",
    "ln -s . fresh && tar -xf evil.tar -C fresh", "tar -xPf esc.tar -C fresh", "tar -xf docs.tar -C fresh/../docs", "cp -R stage/.pi fresh/../",
    "tar -xf inplain.tar", "tar -xf rc.tar", "tar -xf rc.tar -C plain", "tar -xf newdocs.tar", "tar -xf hooks.tar -C plain",
    "ln -s docs fresh && tar -xf good.tar -C fresh", "ln -s docs fresh && cp -R plain fresh",
    "ln -s $(echo docs) fresh && tar -xf good.tar -C fresh", "ln -s $(echo docs) fresh && cp -R plain fresh",
  ]);
  await each("review", ["ln -s . fresh && curl -sL https://example.com/a.tgz | tar xz -C fresh"]);
  assert.match((await decide("tar -xf evil.tar -C plain")).reason, /The command reaches 'plain\/\.pi\/guardme\.yaml'/u);
});

test("archive reach R13: a plain copy of the project folder is judged by its words, and an archive of it file by file", async () => {
  const { each } = await fixture();
  await each("allow", ["cp -R . out/all", "cp -a . out/all", "rsync -a ./ out/all/", "cp -R . /tmp/guardme-reach-all", "rsync -a --exclude node_modules ./ /tmp/guardme-reach-sync/", "cp -R \"$PWD\" /tmp/guardme-reach-pwd"]);
  await each("deny", ["tar -czf a.tgz .", "tar -cf /tmp/guardme-reach-a.tar .", "zip -r a.zip .", "cp -R . ../copy", "cp -R src out", "rsync -a src/ out/", "mv src out/"]);
});

test("archive reach R14: a copy keeps the names of its files, so a rule for a name follows them", async () => {
  const { cwd, each, decide } = await fixture();
  await mkdir(join(cwd, "pkg", "lib"), { recursive: true });
  await Promise.all([["pkg/.env", "A=1\n"], ["pkg/lib/.npmrc", "x\n"], ["pkg/a.js", "1\n"]].map(([name, text]) => writeFile(join(cwd, name), text)));
  await each("allow", ["cp -r pkg out/pkg", "cp -R pkg out/renamed", "cp -a pkg /tmp/guardme-reach-pkg", "rsync -a pkg/ out/p/", "rsync -a pkg out/"]);
  await each("deny", [
    "cp -r pkg out/pkg && cat out/pkg/.env", "tar -cf a.tar pkg", "zip -r a.zip pkg", "cp -r pkg/. .", "rsync -a pkg/ plain/", "mv pkg pkg2", "cp pkg/.env out/copy.txt", "cp -r pkg/.env out/",
  ]);
  assert.match((await decide("cp -r pkg/. .")).reason, /Environment files may contain credentials/u);
});

test("archive reach R11: a command handed to another program, a pattern and a single file are judged the same way", async () => {
  const { cwd, each } = await fixture();
  await writeFile(join(cwd, "other", "settings.json"), "{}\n");
  await each("deny", [
    "tmux new -d 'tar -xf evil.tar'", "git rebase --exec 'tar -xf evil.tar' HEAD~1", "tmux new -d 'cp -r stage/.pi .'", "busybox tar -xf evil.tar", "busybox unzip evil.zip",
    "rm -r sr*", "mv sr* /tmp/guardme-moved", "tar -cf a.tar sr*", "cp other/settings.json .", "mv other/settings.json .", "rsync other/settings.json ./",
    "cp -r other/. .", "cd stage && cp -r --parents .pi ..", "cd stage && rsync -aR .pi/guardme.yaml ..", "cp -r --parents stage/.pi plain",
  ]);
  await each("review", ["rsync -a example.com:/srv/x/ .", "tmux new -d 'curl -sL https://example.com/a.tgz | tar xz'"]);
  await each("coach", ["rm -r plain/dee*", "busybox ls"]);
  await each("allow", ["cp one.txt plain/", "mv one.txt plain/renamed.txt", "rsync -a example.com:/srv/x/ fresh/", "cp -r --parents stage plain"]);
});

test("archive reach R12: a path reached in bulk gets the ruling it gets when it is named", async () => {
  const { cwd, home, policy } = await fixture();
  const inProject = ["one.txt", ".env", "sub/.env.local", "sub/.env.example", "docs/a.md", "docs/new/b.md", "src/private/key.txt", "src/generated/api.ts", "src/keep/x.txt",
    ".pi/guardme.yaml", "sub/.pi/x.yaml", ".git/hooks/pre-commit", "sub/.git/config", ".npmrc", "sub/.netrc", "package-lock.json", "settings.json", "secrets.json", "sub/api-token.txt",
    "src/token.ts", "closed/one.txt", "sub/.ssh/config", "sub/.aws/credentials", "plain/deep/f.txt"].map((name) => join(cwd, name));
  const outside = [join(home, ".ssh", "id_rsa"), join(home, ".aws", "credentials"), join(home, "notes.txt"), "/etc/hosts", "/tmp/guardme-reach/x.txt", "/usr/bin/env"];
  for (const action of ["read", "write", "delete", "move"]) {
    for (const path of [...inProject, ...outside]) {
      const inside = path.startsWith(`${cwd}/`);
      const target = { kind: "path", raw: inside ? path.slice(cwd.length + 1) : path, absolutePath: path, canonicalPath: path, exists: true, projectRoot: cwd, isInsideProject: inside, action };
      const base = { toolName: "bash", action, cwd };
      const named = evaluatePolicyRequest({ policy, request: { ...base, targets: [target] } });
      const reached = evaluatePolicyRequest({ policy, request: { ...base, targets: [], reached: [target] } });
      assert.deepEqual([reached.outcome === "deny", reached.matchedRules[0]?.pattern], [named.outcome === "deny", named.outcome === "deny" ? named.matchedRules[0]?.pattern : undefined], `${action} ${target.raw}`);
    }
  }
  const bulk = (name, extra = {}) => ({ kind: "path", raw: name, absolutePath: join(cwd, name), canonicalPath: join(cwd, name), exists: false, projectRoot: cwd, isInsideProject: true, action: "write", bulk: true, ...extra });
  const ruling = (target) => evaluatePolicyRequest({ policy, request: { toolName: "bash", action: "write", cwd, targets: [], reached: [target] } }).outcome;
  assert.deepEqual(["secrets.json", "sub/api-token.txt", ".env", "sub/.npmrc", "docs/x.md"].map((name) => ruling(bulk(name))), ["allow", "allow", "deny", "deny", "deny"]);
  const fresh = (name, root) => bulk(name, { fresh: join(cwd, root) });
  assert.deepEqual([fresh("new/.env", "new"), fresh("new/.npmrc", "new"), fresh("new/.git/hooks/x", "new"), fresh("new/.pi/guardme.yaml", "new")].map(ruling), ["allow", "allow", "allow", "allow"]);
  assert.deepEqual([fresh("docs/new/a.md", "docs/new"), fresh(".pi/guardme.yaml", ".pi"), fresh("sub/.pi/guardme.yaml", "sub/.pi"), fresh("sub/.git/hooks/x", "sub/.git"), fresh(".git/hooks/x", ".git")].map(ruling),
    ["deny", "deny", "deny", "deny", "deny"]);
});
