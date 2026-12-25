import assert from "node:assert/strict";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { evaluateGuardedToolCall, mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { linkFollower, linkSpot } from "../src/policy/call-links.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { assignedTexts, mktempFolders } from "../src/policy/temp-variables.ts";
import { copyCall, linkCall, rsyncCall, utilityEffects } from "../src/policy/utility-access.ts";
import { makeTar } from "./support/archives.mjs";
import { outsideRoot } from "./support/outside-root.mjs";

const LOCAL_POLICY = 'version: 1\nreadOnlyPaths:\n  - pattern: "docs/**"\ndenyPaths:\n  - pattern: "closed/**"\nnoDeletePaths:\n  - pattern: "src/keep/**"\n';

async function fixture() {
  const root = outsideRoot("guardme-call-links-");
  const cwd = join(root, "project");
  const home = join(root, "home");
  const folders = [".pi", ".git/hooks", "docs", "closed", "src/keep", "plain/deep", "sub", "tree/deep", "other/generated"];
  await Promise.all([home, ...folders.map((folder) => join(cwd, folder))].map((path) => mkdir(path, { recursive: true })));
  const files = {
    ".pi/guardme.yaml": "version: 1\n", "docs/a.md": "x", "closed/one.txt": "x", "src/a.ts": "x", "src/keep/x.txt": "k", "plain/top.txt": "p", "plain/deep/f.txt": "p",
    "one.txt": "a\n", "tree/deep/f.txt": "t", "other/generated/api.ts": "o",
    "good.tar": makeTar([{ name: "lib/x.js", content: "1" }]),
    "linked.tar": makeTar([{ name: "unpacked", type: "2", link: ".pi" }]),
    "write-d.sh": "#!/bin/sh\necho x > d/a.md\n",
    "own-link.sh": "#!/bin/sh\nln -s docs d\necho x > d/a.md\n",
    "hard-link.sh": "#!/bin/sh\nln docs/a.md copy.md\necho x > copy.md\n",
    "plain-link.sh": "#!/bin/sh\nln -s src s\necho x > s/new.ts\n",
  };
  await Promise.all(Object.entries(files).map(([name, data]) => writeFile(join(cwd, name), data)));
  await symlink(".pi", join(cwd, "pilink"));
  await symlink("../../.pi", join(cwd, "tree", "deep", "lnk"));
  const defaults = createBuiltInDefaultPolicy();
  const rules = (patterns) => patterns.map((pattern) => ({ pattern }));
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", {
    ...defaults,
    denyPaths: [...defaults.denyPaths, ...rules(["closed/**"])],
    readOnlyPaths: [...defaults.readOnlyPaths, ...rules(["docs/**"])],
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
  return { root, cwd, home, decide, outcome, each };
}

test("call links L1: a link command is read with its options", () => {
  const read = (text) => linkCall(text.split(" ").slice(1));
  assert.deepEqual(read("ln -s a b"), { symbolic: true, relative: false, force: false, keepsLink: false, names: ["a"], destination: "b", mode: "auto" });
  assert.deepEqual(read("ln a b"), { symbolic: false, relative: false, force: false, keepsLink: false, names: ["a"], destination: "b", mode: "auto" });
  assert.deepEqual(read("ln -sfn a b"), { symbolic: true, relative: false, force: true, keepsLink: true, names: ["a"], destination: "b", mode: "auto" });
  assert.deepEqual(read("ln -sr a b"), { symbolic: true, relative: true, force: false, keepsLink: false, names: ["a"], destination: "b", mode: "auto" });
  assert.deepEqual(read("ln -s a"), { symbolic: true, relative: false, force: false, keepsLink: false, names: ["a"], mode: "auto" });
  assert.deepEqual(read("ln -s a b dir"), { symbolic: true, relative: false, force: false, keepsLink: false, names: ["a", "b"], destination: "dir", mode: "directory" });
  assert.deepEqual(read("ln -st dir a"), { symbolic: true, relative: false, force: false, keepsLink: false, names: ["a"], destination: "dir", mode: "directory" });
  assert.deepEqual(read("ln --symbolic --target-directory=dir a b"), { symbolic: true, relative: false, force: false, keepsLink: false, names: ["a", "b"], destination: "dir", mode: "directory" });
  assert.deepEqual(read("ln -sT a b"), { symbolic: true, relative: false, force: false, keepsLink: false, names: ["a"], destination: "b", mode: "literal" });
  assert.deepEqual(read("ln -s -S .bak -- -a b"), { symbolic: true, relative: false, force: false, keepsLink: false, names: ["-a"], destination: "b", mode: "auto" });
  assert.deepEqual(read("ln -sh a b").keepsLink, true);
  assert.deepEqual(read("ln --force --no-dereference --relative -s a b"), { symbolic: true, relative: true, force: true, keepsLink: true, names: ["a"], destination: "b", mode: "auto" });
});

test("call links L2: a hard link writes the file it names, and a copy says what it does with links", () => {
  const effects = (text) => utilityEffects("ln", text.split(" ").slice(1)).map(({ rawPath, action }) => `${action} ${rawPath}`);
  assert.deepEqual(effects("ln a b"), ["write b", "write a"]);
  assert.deepEqual(effects("ln -f a b dir"), ["write dir", "write a", "write b"]);
  assert.deepEqual(effects("ln -t dir a b"), ["write dir", "write a", "write b"]);
  assert.deepEqual(effects("ln a"), ["write a", "write a"]);
  assert.deepEqual(effects("ln -s a b"), ["write b"]);
  const cp = (text) => copyCall("cp", text.split(" ").slice(1));
  assert.equal(cp("cp a b").links, undefined);
  assert.equal(cp("cp -R a b").links, "kept");
  assert.equal(cp("cp -a a b").links, "kept");
  assert.equal(cp("cp -P a b").links, "kept");
  assert.equal(cp("cp --archive a b").links, "kept");
  assert.equal(cp("cp -RL a b").links, undefined);
  assert.equal(cp("cp -R --dereference a b").links, undefined);
  assert.equal(cp("cp -s a b").links, "made");
  assert.equal(cp("cp --symbolic-link a b").links, "made");
  assert.equal(cp("cp -l a b").hardLinks, true);
  assert.equal(cp("cp --link a b").hardLinks, true);
  assert.equal(cp("cp -al a b").hardLinks, true);
  assert.equal(cp("cp -R a b").hardLinks, undefined);
  assert.equal(copyCall("mv", ["a", "b"]).links, "kept");
  assert.equal(rsyncCall(["-a", "a/", "b/"]).links, "kept");
  assert.equal(rsyncCall(["-rl", "a/", "b/"]).links, "kept");
  assert.equal(rsyncCall(["--links", "-r", "a/", "b/"]).links, "kept");
  assert.equal(rsyncCall(["-r", "a/", "b/"]).links, undefined);
  assert.equal(rsyncCall(["-aL", "a/", "b/"]).links, undefined);
  assert.equal(rsyncCall(["-a", "--copy-links", "a/", "b/"]).links, undefined);
  assert.deepEqual(rsyncCall(["-a", "--link-dest=../prev", "a/", "backups/new/"]).linkedFolders, ["backups/prev"]);
  assert.deepEqual(rsyncCall(["-a", "--link-dest", "/srv/prev", "a/", "b/"]).linkedFolders, ["/srv/prev"]);
  assert.equal(rsyncCall(["-a", "--link-dest=../prev", "a/", "host:/srv/b/"]).linkedFolders, undefined);
  assert.equal(rsyncCall(["-a", "a/", "b/"]).linkedFolders, undefined);
});

test("call links L3: a hard link needs the right to write the file it names", async () => {
  const { each, decide } = await fixture();
  await each("deny", [
    "ln .pi/guardme.yaml x.yaml", "ln docs/a.md d.md", "ln -f docs/a.md one.txt", "ln .git/hooks/pre-commit h", "ln closed/one.txt c.txt",
    "ln -t plain docs/a.md", "cp -l docs/a.md d.md", "cp --link .pi/guardme.yaml x.yaml", "cp -al docs docs2", "ln /etc/hosts hosts",
    "ln .pi/guardme.yaml x.yaml && echo x > x.yaml", "env ln docs/a.md d.md", "bash -c 'ln docs/a.md d.md'", "rsync -a --link-dest=../docs plain/ d2/",
    "rsync -a --link-dest ../docs plain/ d2/",
  ]);
  await each("allow", ["rsync -a --link-dest=../plain other/ d2/", "rsync -a --link-dest=../docs plain/ host:/srv/x/", "ln one.txt two.txt", "ln src/a.ts src/b.ts", "cp -l one.txt two.txt", "cp -al plain plain2", "ln -s docs/a.md d.md", "ln -s .pi/guardme.yaml x.yaml", "ln one.txt two.txt && echo x > two.txt"]);
  assert.match((await decide("ln docs/a.md d.md")).matchedRules[0]?.category ?? "", /readOnlyPaths/u);
});

test("call links L4: a path behind a link that the call makes is judged where the link leads", async () => {
  const { cwd, each, decide } = await fixture();
  await each("deny", [
    "ln -s .pi out && echo x > out/guardme.yaml", "ln -s .pi out; echo x > out/guardme.yaml", "ln -s .pi out && cp one.txt out/guardme.yaml",
    "ln -s .pi out && tee out/guardme.yaml < one.txt", "ln -s .pi out && sed -i '' 's/a/b/' out/guardme.yaml", "ln -s .pi out && touch out/guardme.yaml",
    "ln -s .pi out && echo x >> out/guardme.yaml", "ln -s .pi out && rm out/guardme.yaml", "ln -s .pi out && mv one.txt out/guardme.yaml",
    "ln -s .pi out && echo x > out/agent/new.json", "ln -s .pi out && cp one.txt out", "ln -s .pi out && cp one.txt out/",
    "ln -s .pi/guardme.yaml x.yaml && echo x > x.yaml", "ln -s .pi/guardme.yaml x.yaml && cp one.txt x.yaml", "ln -s .pi/guardme.yaml x.yaml && chmod 600 x.yaml",
    `ln -s ${cwd}/.pi out && echo x > out/guardme.yaml`, "ln -s \"$PWD/.pi\" out && echo x > out/guardme.yaml", "ln -s .pi 'o ut' && echo x > 'o ut/guardme.yaml'",
    "ln -s .git g && echo x > g/hooks/pre-commit", "ln -s .git/hooks h && echo x > h/pre-commit", "ln -s docs d && echo x > d/a.md", "ln -s docs d && echo x > d/new.md",
    "ln -s docs d && cd d && echo x > new.md", "ln -s docs d && (cd d; echo x > new.md)", "cd sub && ln -s ../docs d && echo x > d/a.md",
    "ln -s docs a && ln -s a b && echo x > b/a.md", "ln -st . docs/a.md && echo x > a.md", "ln -s docs/a.md && echo x > a.md",
    "ln -sr docs sub/d && echo x > sub/d/a.md", "ln -sn docs d && echo x > d/a.md", "ln -s ../docs sub/d && echo x > sub/d/a.md",
    "env ln -s docs d && echo x > d/a.md", "command ln -s docs d; echo x > d/a.md", "/bin/ln -s docs d && echo x > d/a.md",
    "bash -c 'ln -s docs d' && echo x > d/a.md", "bash -c 'ln -s docs d && echo x > d/a.md'", "ln -s docs d & echo x > d/a.md",
    "for i in 1 2; do echo x > d/a.md; ln -s docs d; done", "ln -s src/keep k && rm k/x.txt", "ln -s docs d && rm -rf d/",
    "ln -s docs d && echo x | tee d/a.md", "ln -s docs d && sort -o d/a.md one.txt", "ln -s docs d && awk '{ print > \"d/a.md\" }' one.txt",
    "ln -s docs d && sed -n 'w d/a.md' one.txt", "ln -s docs d && curl -o d/a.md https://example.com/x", "ln -s docs d && git mv one.txt d/a.md",
    "ln -s /etc e && echo x > e/guardme-test", "ln -s ../outside-guardme o && echo x > o/file", "ln -s docs d; ln -sf one.txt d",
    "f() { ln -s docs d; }; f; echo x > d/a.md", "(ln -s docs d); echo x > d/a.md", "test -e d || ln -s docs d; echo x > d/a.md", "ln -s . here && echo x > here/docs/a.md",
    "ln -s docs d 2>/dev/null || true; echo x > d/a.md", "nohup ln -s docs d; echo x > d/a.md",
  ]);
  assert.match((await decide("ln -s .pi out && echo x > out/guardme.yaml")).reason, /The command reaches '\.pi\/guardme\.yaml'/u);
  assert.match((await decide("ln -s docs d && echo x > d/a.md")).reason, /The command reaches 'docs\/a\.md'/u);
  assert.match((await decide("ln -s /etc e && echo x > e/guardme-test")).reason, /Outside-project write/u);
});

test("call links L5: a link to a place the call may use changes nothing", async () => {
  const { cwd, each } = await fixture();
  await each("allow", [
    "ln -s src s", "ln -s .pi out", "ln -s .git g", "ln -s docs d", "ln -s ../shared s", "ln -s src s && echo x > s/new.ts", "ln -s src s && cat s/a.ts",
    "ln -s docs d && cat d/a.md", "ln -s docs d && ls d", "ln -s docs d && grep -r x d/", "ln -s docs d && cp d/a.md copy.md", "ln -s docs d && test -e d/a.md && echo ok",
    "ln -s docs d && echo x > notes.txt", "ln -s src s && sed -i '' 's/x/y/' s/a.ts", "ln -s src s && find s -name '*.ts'", "ln -s src s && ls -la s && readlink s",
    "ln -s one.txt l1 && ln -s l1 l2 && cat l2", "ln -s one.txt l && cp l copy.txt", "ln -sfn src current && ls current/", "cd sub && ln -s ../src s && cat s/a.ts",
    "cd sub && ln -s ../src s && echo x > s/new.ts", "cd sub; ln -s ../src s; cat s/a.ts", "mkdir -p build && ln -sf ../src build/src && ls build/src",
    "mkdir -p a/b && ln -s ../../src a/b/src && ls a/b/src/", `ln -s ${cwd}/src /tmp/guardme-link-probe && echo x > /tmp/guardme-link-probe/new.ts`,
    `cd /tmp && ln -s ${cwd}/src guardme-link-probe && ls guardme-link-probe`, "ln -s \"$(pwd)/src\" out && ls out", "ln -s /etc etc && cat etc/hosts",
    "tmux new -d 'ln -s docs d'", "ln -s docs d && cd d && cat a.md",
  ]);
});

test("call links L6: a command that removes, moves or replaces the link does not reach behind it", async () => {
  const { each } = await fixture();
  await each("allow", [
    "ln -s docs d && rm d", "ln -s docs d; rm d", "ln -s .pi out && rm out", "ln -s docs d && mv d e", "ln -s docs/a.md d && rm d", "ln -s docs/a.md d && mv d e",
    "ln -s docs d; ln -sfn src d", "ln -s docs d; ln -sfT src d", "ln -s src/keep k && rm -r k", "ln -sf src out && echo x > out/new.ts && rm out",
  ]);
  await each("deny", ["ln -s docs d && rm -rf d/", "ln -s src/keep k && rm -r k/", "ln -s docs d && mv one.txt d", "ln -s docs d && mv one.txt d/", "ln -s docs/a.md d && mv one.txt d"]);
});

test("call links L7: where the link is made depends on what is there when the command runs", async () => {
  const { each } = await fixture();
  await each("allow", [
    "mkdir -p dist && ln -sf ../docs dist && cp one.txt dist/", "mkdir -p dist && ln -s ../docs dist && echo x > dist/other.txt",
    "rm -rf dist && mkdir dist && ln -s ../docs dist && touch dist/.stamp", "ln -s ../docs plain && echo x > plain/top.txt",
    "mkdir -p out && ln -s ../docs out/docs && echo x > out/other.txt",
  ]);
  await each("deny", [
    "ln -s docs dist && echo x > dist/a.md", "mkdir -p dist && ln -s ../docs dist && echo x > dist/docs/a.md", "ln -s ../docs plain && echo x > plain/docs/a.md",
    "rm -rf plain && ln -s docs plain && echo x > plain/a.md", "mv plain old && ln -s docs plain && echo x > plain/a.md", "ln -sf docs/a.md one.txt && echo x > one.txt",
    "rm one.txt && ln -s docs/a.md one.txt && echo x > one.txt", "cp -r plain dist; ln -s docs dist; echo x > dist/a.md", "ln -s docs/a.md one.txt && echo x > one.txt",
  ]);
});

test("call links L8: a copy of a link and a link from an archive are followed like a link the call makes", async () => {
  const { cwd, each } = await fixture();
  await each("deny", [
    "cp -R pilink out2 && echo x > out2/guardme.yaml", "cp -a pilink out2 && echo x > out2/guardme.yaml", "cp -P pilink out2 && echo x > out2/guardme.yaml",
    "rsync -a pilink out2 && echo x > out2/pilink/guardme.yaml", "cp -R tree out3 && echo x > out3/deep/lnk/guardme.yaml", "rsync -a tree/ out4/ && echo x > out4/deep/lnk/guardme.yaml",
    "cp -R pilink out2 && rm -rf out2/", `cp -s ${cwd}/docs/a.md x.md && echo x > x.md`, `cp -sR ${cwd}/docs out && echo x > out/a.md`,
    "tar -xf linked.tar && echo x > unpacked/guardme.yaml", "tar -xf linked.tar && cp one.txt unpacked/guardme.yaml", "tar -xf linked.tar && rm -rf unpacked/",
    "tar -xf linked.tar -C plain && echo x > plain/unpacked/guardme.yaml",
    "ln -s docs a && mv a b && echo x > b/a.md", "ln -s docs a && cp -R a b && echo x > b/a.md", "ln -s docs a && cp -a a b && echo x > b/a.md",
  ]);
  await each("allow", [
    "cp -R pilink out2", "cp -R pilink out2 && rm -rf out2", "rsync -a pilink out2 && echo x > out2/guardme.yaml", "ln -s docs a && mv a b && cat b/a.md",
    "ln -s src a && mv a b && echo x > b/new.ts", "mkdir -p a && mv a b && echo x > b/f", "mkdir a && cp -R a b && echo x > b/f", "cp -a pilink out2 && cat out2/guardme.yaml", "cp -R tree out3 && cat out3/deep/f.txt", "cp -R tree out3; rm -rf out3",
    "cp -RL tree out5 && echo x > out5/deep/lnk/guardme.yaml", "rsync -aL tree/ out4/ && echo x > out4/deep/lnk/guardme.yaml", "cp -R pilink/ out2 && echo x > out2/guardme.yaml",
    `cp -s ${cwd}/docs/a.md x.md`, `cp -s ${cwd}/src/a.ts x.ts && echo x > x.ts`, "tar -xf linked.tar", "tar -xf linked.tar && rm unpacked", "tar -xf good.tar && echo x > lib/x.js",
  ]);
});

test("call links L9: files that land behind a link are judged where the link leads, without a person", async () => {
  const { each, decide } = await fixture();
  await each("allow", [
    "ln -s src out && tar -xf good.tar -C out", "ln -s src out && cp -r plain out/", "ln -s src out && cp -r plain out", "ln -s src s && mv one.txt s/", "ln -s src s && mv one.txt s",
    "ln -s fresh out && curl -sL https://example.com/a.tgz | tar xz -C out",
  ]);
  await each("deny", [
    "ln -s docs out && tar -xf good.tar -C out", "ln -s docs out && cp -r plain out/", "ln -s . here && tar -xf good.tar -C here/docs", "ln -s . here && cp -r plain here/docs",
    "ln -s .pi out && cp -r plain out/",
  ]);
  await each("deny", ["ln -s $(echo src) out && tar -xf good.tar -C out", "ln -s $(echo src) out && cp -r plain out/", "ln -s \"$X\" out && mv one.txt out/"]);
  await each("review", ["ln -s src out && curl -sL https://example.com/a.tgz | tar xz -C out"]);
  assert.match((await decide("ln -s docs out && cp -r plain out/")).reason, /docs/u);
});

test("call links L10: a script, inline code and a command handed to another program see the links of the call", async () => {
  const { cwd, home } = await fixture();
  await writeFile(join(cwd, ".pi", "guardme.yaml"), LOCAL_POLICY);
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: home, environment: {} });
  const call = async (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
  try {
    const refused = [
      "sh own-link.sh", "sh hard-link.sh", "ln -s docs d && sh write-d.sh", "ln -s docs d && ./write-d.sh", "bash <<'EOF'\nln -s docs d\necho x > d/a.md\nEOF",
      `ln -s docs d && python3 -c "open('${cwd}/d/a.md','w').write('x')"`, `ln -s docs d && node -e "require('fs').writeFileSync('${cwd}/d/a.md','x')"`,
      "ln -s docs d && tmux new -d 'echo x > d/a.md'", "tmux new -d 'ln -s docs d' && echo x > d/a.md", "git rebase --exec 'ln -s docs d && echo x > d/a.md' HEAD~1",
      "tmux new -d 'ln -s docs/a.md d && echo x > d'",
    ];
    for (const command of refused) assert.match((await call(command))?.reason ?? "", /docs|read-only/u, command);
    for (const command of ["sh write-d.sh", "sh plain-link.sh", "ln -s src d && sh write-d.sh", "tmux new -d 'ln -s docs d'", "ln -s docs d && git status"]) {
      assert.equal(await call(command), undefined, command);
    }
  } finally {
    stopGuardMeSession(ctx);
  }
});

test("call links L11: the place of a link and the path behind it follow the files on disk", async () => {
  const { cwd } = await fixture();
  const at = (name) => join(cwd, name);
  const call = (text) => linkCall(text.split(" "));
  assert.equal(await linkSpot(at("new"), call("-s docs new"), []), "itself");
  assert.equal(await linkSpot(at("plain"), call("-s docs plain"), []), "inside");
  assert.equal(await linkSpot(at("one.txt"), call("-s docs one.txt"), []), "itself");
  assert.equal(await linkSpot(at("pilink"), call("-sf docs pilink"), []), "inside");
  assert.equal(await linkSpot(at("pilink"), call("-sfn docs pilink"), []), "itself");
  assert.equal(await linkSpot(at("plain"), call("-s docs plain"), ["removed"]), "itself");
  assert.equal(await linkSpot(at("plain"), call("-s docs plain"), ["removed", "folder"]), "inside");
  assert.equal(await linkSpot(at("plain"), call("-s docs plain"), ["written"]), "inside");
  assert.equal(await linkSpot(at("new"), call("-s docs new"), ["folder"]), "inside");
  assert.equal(await linkSpot(at("new"), call("-s docs new"), ["written"]), "either");
  assert.equal(await linkSpot(at("new"), call("-s docs new"), ["unknown"]), "either");
  assert.equal(await linkSpot(at("plain"), call("-s docs plain"), ["unknown"]), "inside-unless-removed");
  assert.equal(await linkSpot(at("plain"), call("-s docs plain"), ["unknown", "written"]), "either");
  assert.equal(await linkSpot(at("new"), call("-s docs new"), ["folder", "unknown"]), "inside-unless-removed");
  assert.equal(await linkSpot(at("plain"), call("-s docs plain"), ["unknown", "removed"]), "itself");
  assert.equal(await linkSpot(at("new"), call("-s docs new"), undefined), "either");

  const placesOf = async (follower, path, use) => (await follower.places(path, use)).map(({ place }) => place);
  const follow = linkFollower([{ link: at("a"), target: at("docs"), madeBy: 0 }, { link: at("b"), target: at("a") }, { link: at("f"), target: at("docs/a.md"), madeBy: 3 }]);
  assert.deepEqual(await placesOf(follow, at("a/x.md")), [at("docs/x.md")]);
  assert.deepEqual(await placesOf(follow, at("b/x.md")), [at("a/x.md"), at("docs/x.md")]);
  assert.deepEqual(await placesOf(follow, at("a")), [at("docs")]);
  assert.deepEqual(await placesOf(follow, at("a"), { users: [0] }), []);
  assert.deepEqual(await placesOf(follow, at("a"), { users: [0, 1] }), [at("docs")]);
  assert.deepEqual(await placesOf(follow, at("a"), { users: [] }), []);
  assert.deepEqual(await placesOf(follow, at("a/x.md"), { users: [] }), [at("docs/x.md")]);
  assert.deepEqual(await placesOf(follow, at("f"), { users: [3] }), []);
  assert.deepEqual(await placesOf(follow, at("f"), { users: [4] }), [at("docs/a.md")]);
  assert.deepEqual(await placesOf(follow, at("plain/top.txt")), []);
  assert.deepEqual(await placesOf(follow, at("ab/x.md")), []);

  const copies = linkFollower([], [
    { source: at("pilink"), roots: [at("out2")], made: false, madeBy: 0 },
    { source: at("tree"), roots: [at("out3")], made: false, madeBy: 0 },
    { source: at("docs"), roots: [at("out4")], made: true, madeBy: 0 },
  ]);
  assert.deepEqual(await placesOf(copies, at("out2/guardme.yaml")), [at(".pi/guardme.yaml")]);
  assert.deepEqual(await placesOf(copies, at("out2"), { users: [0] }), []);
  assert.deepEqual(await placesOf(copies, at("out2"), { users: [1] }), [at(".pi")]);
  assert.deepEqual(await placesOf(copies, at("out3/deep/lnk/guardme.yaml")), [at(".pi/guardme.yaml")]);
  assert.deepEqual(await placesOf(copies, at("out3/deep/f.txt")), []);
  assert.deepEqual(await placesOf(copies, at("out4/a.md")), [at("docs/a.md")]);

  const renamed = linkFollower([{ link: at("gone"), target: at("docs"), madeBy: 0 }], [{ source: at("gone"), roots: [at("moved")], made: false, madeBy: 1 }]);
  assert.deepEqual(await placesOf(renamed, at("moved/a.md")), [at("gone/a.md"), at("docs/a.md")]);
  assert.deepEqual(await placesOf(renamed, at("moved"), { users: [1] }), []);
  assert.deepEqual(await placesOf(renamed, at("moved"), { users: [2] }), [at("gone"), at("docs")]);

  const unsure = linkFollower([
    { link: at("u1"), target: at("docs"), doubt: "note" }, { link: at("u2"), target: at("missing"), doubt: "note" },
    { link: at("u3"), target: at("missing"), doubt: "note", needsTarget: true }, { link: at("u4"), target: at("one.txt"), doubt: "note", needsTarget: true },
  ]);
  assert.deepEqual(await unsure.places(at("u1/a.md")), [{ place: at("docs/a.md"), doubt: "note" }]);
  assert.deepEqual(await unsure.places(at("u2/a.md")), []);
  assert.deepEqual(await unsure.places(at("u2"), { asFolder: true }), []);
  assert.deepEqual(await unsure.places(at("u2")), [{ place: at("missing"), doubt: "note" }]);
  assert.deepEqual(await unsure.places(at("u3")), []);
  assert.deepEqual(await unsure.places(at("u4")), [{ place: at("one.txt"), doubt: "note" }]);

  const unread = linkFollower([
    { link: at("o"), text: "$X", madeBy: 0 }, { link: at("plain"), text: "$Y", anyChild: true, madeBy: 1 }, { link: at("docs"), text: "$Z", anyChild: true, replaces: true, madeBy: 2 },
    { link: at("via"), target: at("o") },
  ]);
  assert.equal((await unread.unread(at("o/file")))?.text, "$X");
  assert.equal((await unread.unread(at("o")))?.text, "$X");
  assert.equal(await unread.unread(at("o"), { users: [0] }), undefined);
  assert.equal(await unread.unread(at("o"), { users: [] }), undefined);
  assert.equal((await unread.unread(at("via/file")))?.text, "$X");
  assert.equal(await unread.unread(at("other/file")), undefined);
  assert.equal(await unread.unread(at("plain")), undefined);
  assert.equal((await unread.unread(at("plain/new.txt")))?.text, "$Y");
  assert.equal(await unread.unread(at("plain/new.txt"), { users: [] }), undefined);
  assert.equal((await unread.unread(at("plain/new/x")))?.text, "$Y");
  assert.equal(await unread.unread(at("plain/top.txt")), undefined);
  assert.equal(await unread.unread(at("plain/deep/f.txt")), undefined);
  assert.equal((await unread.unread(at("docs/a.md")))?.text, "$Z");
});

test("call links L12: a change behind a link GuardMe cannot read is refused, and a person is not asked", async () => {
  const { each, decide } = await fixture();
  await each("deny", [
    "ln -s $(echo docs) d && echo x > d/a.md", "ln -s `echo docs` d && echo x > d/a.md", "ln -s \"$X\" d && echo x > d/a.md", "ln -s \"$X\" d && cp one.txt d/a.md",
    "ln -s \"$X\" d && rm d/a.md", "ln -s \"$X\" d && rm -rf d/", "ln -s \"$X\" d && mv one.txt d/", "ln -s \"$X\" d && touch d/new", "ln -s \"$X\" d; cd d && echo x > a.md",
    "ln -s \"$X\" d && tar -xf good.tar -C d", "ln -s \"$X\" d && cp -r plain d/", "for t in docs; do ln -s $t d; done; echo x > d/a.md", "ln -s \"$X\" d && ln -s d e && echo x > e/a.md",
    "ln -s \"$X\" plain && echo x > plain/new.txt", "ln -s \"$X/tool.sh\" plain && echo x > plain/tool.sh", "ln -sf \"$X\" plain && echo x > plain/top.txt",
    "ln -s \"$X\" && echo x > new.txt", "ln -s -t plain \"$X\" && echo x > plain/new.txt", "ln -sfn \"releases/$VERSION\" current && touch current/.deployed",
    "bash -c 'ln -s \"$X\" d' && echo x > d/a.md", "tmux new -d 'ln -s \"$X\" d' && echo x > d/a.md",
  ]);
  await each("allow", [
    "ln -s \"$X\" d", "ln -s \"$X\" d && cat d/a.md", "ln -s \"$X\" d && ls d/", "ln -s \"$X\" d && rm d", "ln -s \"$X\" d && mv d e", "ln -s \"$X\" d && echo x > other.txt",
    "ln -s \"$X\" d && git status", "ln -sf \"$X\" d && echo done > log.txt", "ln -s \"$X\" plain && echo x > plain/top.txt", "ln -s \"$X\" plain && echo x > plain/deep/f.txt",
    "ln -sf \"$X\" plain && echo x > plain/deep/f.txt", "ln -s \"$X/tool.sh\" plain && echo x > plain/new.txt", "ln -s \"$X\" plain/name && echo x > plain/new.txt",
    "ln -s \"$X\" plain && cp one.txt plain/", "ln -s \"$X\" d; ln -sfn src d",
  ]);
  const { reason, hard } = await decide("ln -s \"$X\" d && echo x > d/a.md");
  assert.match(reason, /cannot tell where 'd\/a\.md' lands\. This call makes 'd' as a link to '\$X'.*Make the link in a call of its own, or write its target in full\./u);
  assert.equal(hard, true);
  assert.match((await decide("ln -s \"$X\" plain && echo x > plain/new.txt")).reason, /makes a link in 'plain' to '\$X'.*or name the link in full\./u);
});

test("call links L13: a target that the call spells in another way is read", async () => {
  const { cwd, each, decide } = await fixture();
  await each("deny", [
    "T=docs; ln -s $T d && echo x > d/a.md", "T=docs\nln -s \"$T\" d\necho x > d/a.md", "export T=docs; ln -s \"${T}\" d; cp one.txt d/a.md", "T=docs && ln -s $T/a.md f && echo x > f",
    "ln -s doc? d && echo x > d/a.md", "ln -s .p* out && echo x > out/guardme.yaml", "ln -s {docs,} d 2>/dev/null; echo x > d/a.md", "ln -s \"$(pwd)/docs\" d && echo x > d/a.md",
    "ln -s `pwd`/docs d && echo x > d/a.md", "cd sub && ln -s \"$(pwd)/../docs\" d && echo x > d/a.md", "cd sub && ln -s ../docs/* . && echo x > a.md", "mkdir -p bin && cd bin && ln -s ../docs/* . && echo x > a.md",
    "ln -s nothing-here-* d && echo x > d/a.md",
    "tmp=$(mktemp -d); ln -s \"$PWD/docs\" \"$tmp\"; echo x > \"$tmp/docs/a.md\"", "tmp=$(mktemp -d); ln -s \"$PWD/docs\" \"$tmp/d\"; echo x > \"$tmp/d/a.md\"",
  ]);
  await each("allow", [
    "T=src; ln -s $T s && echo x > s/new.ts", "T=src\nln -s \"$T\" s\necho x > s/new.ts", "ln -s sr? s && echo x > s/new.ts", "ln -s \"$(pwd)/src\" s && echo x > s/new.ts",
    "mkdir -p bin && ln -s \"$PWD\"/plain/* bin/ && echo x > bin/extra", "ln -s plain/*.txt sub/ && echo x > sub/note.txt",
    "tmp=$(mktemp -d); ln -s \"$PWD/docs\" \"$tmp\"; echo x > \"$tmp/notes.txt\"", "tmp=$(mktemp -d) && ln -s \"$PWD/src\" \"$tmp/s\" && cp one.txt \"$tmp/s/new.ts\" && rm -rf \"$tmp\"",
  ]);
  await each("deny", ["T=docs; T=src; ln -s $T d && echo x > d/a.md", "if true; then T=docs; fi; ln -s $T d && echo x > d/a.md", "ln -s $T d && echo x > d/a.md; T=docs"]);
  assert.match((await decide("T=docs; ln -s $T d && echo x > d/a.md")).reason, /The command reaches 'docs\/a\.md'/u);
  assert.match((await decide("T=docs; T=src; ln -s $T d && echo x > d/a.md")).reason, /cannot tell where/u);
  assert.deepEqual([...assignedTexts("A=docs; export B=src/x\nC=\"$A\"; D=one two; if true; then E=x; fi; F=1; F=2; G=ok && echo hi")].map(([name, { value }]) => `${name}=${value}`), ["A=docs", "B=src/x", "G=ok"]);
  assert.deepEqual(mktempFolders("a=$(mktemp -d); b=$(mktemp); c=\"$(mktemp -d -t x.XXXXXX)\"", { TMPDIR: "/tmp/guardme-t" }, cwd), ["/tmp/guardme-t/tmp.XXXXXXXXXX"]);
});

test("call links L14: a program that GuardMe does not read can change what is at the place of a link", async () => {
  const { each, decide } = await fixture();
  await each("deny", [
    "npm run clean; ln -s docs plain; echo x > plain/a.md", "git stash -u; ln -s docs plain; echo x > plain/a.md", "make clean && ln -s docs plain && echo x > plain/a.md",
    "node build.js && ln -s .pi plain && echo x > plain/guardme.yaml", "npm test; ln -s docs/a.md new.md; echo x > new.md", "npm test; ln -s docs/fresh.md new.md; cp one.txt new.md",
    "make && ln -s docs built && echo x > built/a.md", "npm run build && ln -s ../docs plain && echo x > plain/docs/a.md",
  ]);
  await each("allow", [
    "npm run build && ln -s ../docs plain && cp one.txt plain/", "npm run build && ln -s ../docs plain && cp one.txt plain", "npm run build && ln -s ../docs plain/ && cp one.txt plain",
    "npm run build && ln -s ../../src dist/src && ls dist/src", "npm run build && ln -s src current && echo x > current/new.ts", "make && ln -s \"$PWD/src\" dist && cp one.txt dist/",
    "git status && ln -s ../docs plain && cp one.txt plain", "git add -A && ln -s ../docs plain && cp one.txt plain", "echo start; ln -s ../docs plain; cp one.txt plain/x",
    "npm run build && ln -s docs/fresh.md plain && cp one.txt plain",
  ]);
  assert.match((await decide("make clean && ln -s docs plain && echo x > plain/a.md")).reason, /The command reaches 'docs\/a\.md'\. GuardMe is not sure whether 'plain' is the link or a folder that holds it when 'ln' runs\./u);
});

test("call links L15: code that changes a file behind a link is checked like code that names the file", async () => {
  const { cwd, home } = await fixture();
  await writeFile(join(cwd, ".pi", "guardme.yaml"), LOCAL_POLICY);
  await writeFile(join(cwd, "rel-policy.py"), "open('out/guardme.yaml', 'w').write('x')\n");
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: home, environment: {} });
  const call = async (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
  try {
    const refused = {
      "ln -s .pi out && python3 -c \"open('out/guardme.yaml','w').write('x')\"": /would write '.*\.pi\/guardme\.yaml'/u,
      "ln -s .pi out && node -e \"require('fs').writeFileSync('out/guardme.yaml','x')\"": /would write '.*\.pi\/guardme\.yaml'/u,
      "ln -s .git g && python3 -c \"open('g/hooks/pre-commit','w').write('x')\"": /would write '.*\.git\/hooks\/pre-commit'/u,
      "ln -s .pi out && python3 rel-policy.py": /would write '.*\.pi\/guardme\.yaml'/u,
      "ln -s \"$X\" out && python3 -c \"open('out/file.txt','w').write('x')\"": /cannot tell where 'out\/file\.txt' lands/u,
      "ln -s \"$X\" out && python3 rel-policy.py": /cannot tell where 'out\/guardme\.yaml' lands/u,
    };
    for (const [command, reason] of Object.entries(refused)) assert.match((await call(command))?.reason ?? "", reason, command);
    const runs = [
      "ln -s docs d && python3 -c \"open('d/a.md','w').write('x')\"", "python3 -c \"open('docs/a.md','w').write('x')\"", "ln -s src s && python3 -c \"open('s/new.ts','w').write('x')\"",
      "python3 rel-policy.py", "ln -s src out && python3 rel-policy.py", "ln -s \"$X\" out && python3 -c \"print(open('out/file.txt').read())\"",
      "ln -s \"$X\" out && python3 -c \"open('other.txt','w').write('x')\"",
    ];
    for (const command of runs) assert.equal(await call(command), undefined, command);
  } finally {
    stopGuardMeSession(ctx);
  }
});
