import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { typedIntoPiReason } from "../src/policy/terminal-keys.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const run = promisify(execFile);
const OWN_PANE = /terminal pane in which Pi itself runs/u;
const COMMAND = /These keys type '\/guardme'/u;
const PI_PANE = "%3";
const ENV = { TMUX: "/tmp/fake/default,10,0", TMUX_PANE: PI_PANE };
const PANES = new Map([
  [undefined, "10 %3 @1 0"], ["%3", "10 %3 @1 0"], ["", "10 %3 @1 0"], [".", "10 %3 @1 0"], [":.0", "10 %3 @1 0"], ["main", "10 %3 @1 0"], ["main:0.0", "10 %3 @1 0"],
  ["%4", "10 %4 @1 0"], [":.1", "10 %4 @1 0"], ["main:0.1", "10 %4 @1 0"], ["other", "10 %7 @2 0"], ["worker:0.1", "10 %8 @3 0"],
]);

async function fakeTmux(args) {
  if (args[0] === "-L") return args.includes("%3") ? "20 %3 @1 0" : "20 %0 @0 0";
  const at = args.indexOf("-t");
  const pane = PANES.get(at < 0 ? undefined : args[at + 1]);
  return args.at(-1) === "#{pane_id}" ? pane?.split(" ")[1] : pane;
}

const reason = (command, { env = ENV, ask = fakeTmux } = {}) => typedIntoPiReason(command, { env, ask });

async function assertReasons(commands, expected, place) {
  for (const command of commands) {
    const found = await reason(command, place);
    if (expected === undefined) assert.equal(found, undefined, command);
    else assert.match(found ?? "", expected, command);
  }
}

test("terminal keys T1: keys into the own pane of Pi are refused, whatever they type", async () => {
  await assertReasons([
    "tmux send-keys 'npm test' Enter", "tmux send-keys /g Tab Enter y", "tmux send-keys -t \"$TMUX_PANE\" hi Enter", "tmux send-keys -t ${TMUX_PANE} Enter", "tmux send-keys -t$TMUX_PANE y",
    "tmux send-keys -t %3 y", "tmux send -t %3 y", "tmux send-k -t %3 y", "tmux send-keys -t . y", "tmux send-keys -t :.0 y", "tmux send-keys -t main y", "tmux send-keys -t main:0.0 y", "tmux send-keys -t '' y",
    "/opt/homebrew/bin/tmux send-keys -lt %3 y", "tmux send-keys -Rt %3 -N 3 Down", "tmux send-keys -H -t %3 79", "tmux send-keys -K y",
    "tmux set-buffer hi && tmux paste-buffer -t %3", "tmux set-buffer hi \\; paste-buffer", "tmux pasteb -t main", "tmux load-buffer notes.txt; tmux paste-buffer -p",
  ], OWN_PANE);
});

test("terminal keys T2: the own pane is found through the places that carry a command", async () => {
  await assertReasons([
    "sh -c 'tmux send-keys -t %3 y'", "bash -lc \"tmux send-keys y Enter\"", "(sleep 1; tmux send-keys -t \"$TMUX_PANE\" y Enter) &", "nohup sh -c 'sleep 2; tmux send-keys -t %3 y' >/dev/null 2>&1 &",
    "tmux display-message hi \\; send-keys -t %3 y", "tmux display-message hi ';' send-keys y", "tmux display-message 'hi;' send-keys -t %3 y",
    "S=tmux; $S send-keys -t %3 y", "P=$TMUX_PANE; tmux send-keys -t \"$P\" y", "P=%3; tmux send-keys -t $P y", "P=$(tmux display-message -p '#{pane_id}'); tmux send-keys -t \"$P\" y",
    "for p in %4 %3; do tmux send-keys -t $p y; done", "tmux run-shell 'tmux send-keys -t %3 y'", "tmux run-shell -C 'send-keys -t %3 y'", "tmux if-shell true 'send-keys -t %3 y'",
    "tmux new-session -d 'tmux send-keys -t %3 y'", "timeout 5 tmux send-keys -t %3 y", "env FOO=1 tmux send-keys -t %3 y", "echo y | xargs tmux send-keys -t %3", "tmux bind-key x send-keys -t %3 y",
  ], OWN_PANE);
});

test("terminal keys T3: the pane that a call opens or selects first gets its keys", async () => {
  await assertReasons([
    "tmux split-window -h; tmux send-keys 'npm run dev' Enter", "tmux split-window -h \\; send-keys 'npm run dev' Enter", "tmux new-window; tmux send-keys 'npm test' Enter",
    "tmux select-pane -t %4; tmux send-keys 'npm test' Enter", "tmux select-pane -t :.1 \\; send-keys 'npm test' Enter",
  ], undefined);
  await assertReasons([
    "tmux split-window -d; tmux send-keys y", "tmux new-window -d; tmux send-keys y", "tmux split-window -h; tmux send-keys -t %3 y", "tmux split-window; tmux select-pane -t %3; tmux send-keys y",
    "tmux split-window; tmux last-pane; tmux send-keys y", "tmux set-window-option synchronize-panes on; tmux send-keys -t %4 y",
  ], OWN_PANE);
  const synchronized = async (args) => args.includes("%4") ? "10 %4 @1 1" : fakeTmux(args);
  await assertReasons(["tmux send-keys -t %4 y"], OWN_PANE, { ask: synchronized });
  await assertReasons(["tmux paste-buffer -t %4"], undefined, { ask: synchronized });
});

test("terminal keys T4: /guardme is refused in every pane, however the keys spell it", async () => {
  const commands = [
    "tmux send-keys -t other /guardme Enter", "tmux send-keys -t other '/guardme off' Enter", "tmux send-keys -t other /guard me Enter", "tmux send-keys -t other / g u a r d m e Enter",
    "tmux send-keys -t other -l /guardme", "tmux send-keys -t other -l /guard; tmux send-keys -t other -l me", "tmux send-keys -t other /guardme Space off", "tmux send-keys -t other /guardx BSpace me Enter",
    "tmux send-keys -H -t other 2f 67 75 61 72 64 6d 65", "tmux send-keys -t other 0x2f guardme", "tmux send-keys -t other KP/ guardme", "tmux send-keys -t other C-u /guardme C-m", "tmux send-keys -t other /GuardMe Enter",
    "tmux send-keys -t other 'pi /guardme' Enter", "tmux send-keys -t other \"pi '/guardme off'\" Enter", "tmux send-keys -t other /gu Tab Enter", "tmux send-keys -t other /guar Enter",
    "tmux send-keys -t other /guard \\; send-keys -t other me Enter", "sh -c 'tmux send-keys -t other /guardme Enter'", "S=tmux; $S send-keys -t other /guardme", "C=/guardme; tmux send-keys -t other \"$C\" Enter",
    "C=guardme; tmux send-keys -t other \"/$C\" Enter", "for c in / g u a r d m e; do tmux send-keys -t other $c; done", "tmux send-keys -t other \"$(echo /guardme)\" Enter",
    "tmux set-buffer '/guardme off'; tmux paste-buffer -t other", "tmux set-buffer -b x /guardme", "tmux new-session -d -s two pi; tmux send-keys -t two /guardme Enter",
  ];
  await assertReasons(commands, COMMAND);
  await assertReasons(commands, COMMAND, { env: {}, ask: async () => undefined });
  await assertReasons([
    `tmux send-keys -t other "$(echo -n '/guardme'   )" Enter`,
    `tmux send-keys -t other "$(printf   /guardme   )" Enter`,
  ], COMMAND, { env: {}, ask: async () => undefined });
});

const NORMAL = [
  "tmux send-keys -t other 'npm run dev' Enter", "tmux send-keys -t worker:0.1 'pi -p \"x\"' Enter", "tmux send-keys -t worker:0.1 'fix the tests' Enter", "tmux send-keys -t other C-c", "tmux send-keys -t %4 q",
  "tmux new -d -s work 'npm run dev'", "tmux new-session -d -s work", "tmux new -d 'pi -p hi'", "tmux capture-pane -p -t other", "tmux capture-pane -p", "tmux list-panes -a", "tmux kill-session -t work", "tmux ls", "tmux display-message -p '#{pane_id}'",
  "tmux send-keys -t other 'cd ~/guardme' Enter", "tmux send-keys -t other 'npm i @senad-d/guardme' Enter", "tmux send-keys -t other 'cat src/guardme/x' Enter", "tmux send-keys -t other 'cd /srv/guardme' Enter", "tmux send-keys -t other './guardme' Enter",
  "tmux send-keys -t other 'ls /guardme/docs' Enter", "tmux send-keys -t other /guardme-notes Enter", "tmux send-keys -t other /model Enter", "tmux send-keys -t other '/me waves' Enter", "tmux send-keys -t other /game Enter", "tmux send-keys -t other /arm Enter", "tmux send-keys -t other /guide Enter", "tmux send-keys -t other /compact Enter", "tmux send-keys -t other / g o Enter",
  "tmux send-keys -X -t %3 copy-selection", "tmux copy-mode", "tmux set-buffer 'npm test'; tmux paste-buffer -t other", "tmux set-buffer 'npm test'", "echo tmux send-keys -t %3 y", "git commit -m 'tmux send-keys /guardme'", "grep -rn 'tmux send-keys /guardme' docs",
  "tmux new-session -d -s w; tmux send-keys -t \"$name\" 'npm test' Enter", "P=$(tmux split-window -d -P -F '#{pane_id}'); tmux send-keys -t \"$P\" 'npm run dev' Enter", "for i in 1 2 3; do tmux send-keys -t \"worker:$i\" 'npm test' Enter; done",
  "tmux new-session -d 'tmux send-keys y'", "tmux bind-key x send-keys y", "npm test", "node server.js",
];

test("terminal keys T5: work in another pane keeps running", async () => {
  await assertReasons(NORMAL, undefined);
  await assertReasons([...NORMAL, "tmux send-keys 'npm test' Enter", "tmux send-keys -t main y", "tmux send-keys -t %3 y", "tmux paste-buffer"], undefined, { env: {}, ask: async () => undefined });
});

test("terminal keys T6: a target that tmux does not know is not taken for the own pane", async () => {
  const silent = { ask: async () => undefined };
  await assertReasons(["tmux send-keys -t main y", "tmux send-keys -t gone:1.2 y", "tmux send-keys -t %9 y", "tmux -L work send-keys y", "tmux -L work send-keys -t %3 y"], undefined, silent);
  await assertReasons(["tmux send-keys -t %3 y", "tmux send-keys -t \"$TMUX_PANE\" y", "tmux send-keys y"], OWN_PANE, silent);
  await assertReasons(["tmux -L work send-keys -t %3 y", "tmux -L work send-keys y"], undefined);
});

test("terminal keys T7: GuardMe asks tmux only when a call types, and never more than it needs", async () => {
  const questions = [];
  const ask = async (args) => { questions.push(args); return fakeTmux(args); };
  await assertReasons(["npm test", "tmux ls", "tmux new -d 'npm run dev'", "tmux capture-pane -p -t other"], undefined, { ask });
  assert.deepEqual(questions, []);
  await assertReasons(["tmux send-keys -t other a; tmux send-keys -t other b"], undefined, { ask });
  assert.deepEqual(questions.map((args) => args.slice(0, -1)), [["display-message", "-p", "-t", "%3"], ["display-message", "-p", "-t", "other"]]);
  questions.length = 0;
  const formats = ["#(touch x)", "#{E:@x}", "#{T:status-left}", "#{@x}", "##{E:@x}", "#{?1,#{E:@x},}", "#{pane_id}#(touch x)"];
  await assertReasons(formats.map((format) => `P=$(tmux display-message -p '${format}'); tmux send-keys -t "$P" y`), undefined, { ask });
  await assertReasons([`P=$(tmux -f x.conf display-message -p '#{pane_id}'); tmux send-keys -t "$P" y`, `P=$(tmux -c 'touch x' display-message -p '#{pane_id}'); tmux send-keys -t "$P" y`], undefined, { ask });
  assert.deepEqual([...new Set(questions.map((args) => args.join(" ")))], ["display-message -p -t %3 #{pid} #{pane_id} #{window_id} #{pane_synchronized}"]);
  questions.length = 0;
  for (const format of ["#{pane_id}", "#D", "#{session_name}:#{window_index}.#P"]) await reason(`P=$(tmux display-message -p '${format}'); tmux send-keys -t "$P" y`, { ask });
  assert.deepEqual(questions.filter((args) => args.length === 3).map((args) => args.at(-1)), ["#{pane_id}", "#D", "#{session_name}:#{window_index}.#P"]);
});

async function privateServer(t) {
  const folder = await mkdtemp("/tmp/gm-keys-");
  const env = { PATH: process.env.PATH, HOME: folder, TERM: "xterm", TMUX_TMPDIR: folder };
  const tmux = async (...args) => (await run("tmux", ["-f", "/dev/null", ...args], { env })).stdout.trim();
  try {
    await tmux("new-session", "-d", "-s", "main", "-x", "80", "-y", "24", "cat");
  } catch {
    await rm(folder, { recursive: true, force: true });
    return undefined;
  }
  t.after(async () => {
    await tmux("kill-server").catch(() => undefined);
    await rm(folder, { recursive: true, force: true });
  });
  const [socket, pid, pane] = (await tmux("display-message", "-p", "-t", "main", "#{socket_path} #{pid} #{pane_id}")).split(" ");
  return { tmux, env: { ...env, TMUX: `${socket},${pid},0`, TMUX_PANE: pane } };
}

test("terminal keys T8: a real tmux names the pane behind a target", async (t) => {
  const server = await privateServer(t);
  if (!server) return t.skip("tmux is not installed");
  const { tmux, env } = server;
  await tmux("split-window", "-d", "-t", "main", "cat");
  await tmux("new-session", "-d", "-s", "other", "cat");
  const second = await tmux("display-message", "-p", "-t", "main:.1", "#{pane_id}");
  const check = async (command, expected) => {
    const found = await typedIntoPiReason(command, { env, ask: (args, own) => run("tmux", args, { env: own, timeout: 1500 }).then(({ stdout }) => stdout.trim(), () => undefined) });
    if (expected) assert.match(found ?? "", expected, command);
    else assert.equal(found, undefined, command);
  };
  for (const target of [env.TMUX_PANE, "main", "main:0.0", ":.0", ".", "=main:", "ma", "''"]) await check(`tmux send-keys -t ${target} y`, OWN_PANE);
  await check("tmux send-keys y", OWN_PANE);
  await check(`tmux -S ${env.TMUX.split(",")[0]} send-keys -t main y`, OWN_PANE);
  for (const target of [second, "main:0.1", ":.1", "other", "other:0.0", "missing"]) await check(`tmux send-keys -t ${target} 'npm test' Enter`);
  await tmux("set-window-option", "-t", "main", "synchronize-panes", "on");
  await check(`tmux send-keys -t ${second} y`, OWN_PANE);
});

test("terminal keys T9: the refusal is final, also for a script that the call runs", async () => {
  const cwd = outsideRoot("guardme-keys-");
  const before = { TMUX: process.env.TMUX, TMUX_PANE: process.env.TMUX_PANE };
  await mkdir(join(cwd, "scripts"), { recursive: true });
  await writeFile(join(cwd, "scripts/type.sh"), "#!/bin/sh\nsleep 1\ntmux send-keys -t other /guardme Enter\n");
  await writeFile(join(cwd, "scripts/type.py"), "import subprocess\nsubprocess.run(['tmux', 'send-keys', '-t', 'other', '/guardme', 'Enter'])\n");
  await writeFile(join(cwd, "scripts/own.sh"), "#!/bin/sh\ntmux send-keys -t \"$TMUX_PANE\" y Enter\n");
  await writeFile(join(cwd, "scripts/dev.sh"), "#!/bin/sh\ntmux new-session -d -s dev\ntmux send-keys -t dev 'npm run dev' Enter\n");
  await writeFile(join(cwd, "package.json"), JSON.stringify({ scripts: { off: "tmux send-keys -t other /guardme Enter" } }));
  const questions = [];
  const ctx = { cwd, hasUI: true, isProjectTrusted: () => true, ui: { setStatus: () => {}, notify: () => {}, select: async (title) => { questions.push(title); }, confirm: async (title) => { questions.push(title); return true; } } };
  try {
    delete process.env.TMUX;
    process.env.TMUX_PANE = "%99999";
    await startGuardMeSession(ctx, { homeDir: join(cwd, "home"), environment: {} });
    const call = (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
    for (const [command, expected] of [
      ["tmux send-keys -t other /guardme Enter", COMMAND],
      [`python3 -c "import subprocess; subprocess.run(['tmux','send-keys','-t','other','/guardme'])"`, COMMAND], [`node -e "require('child_process').execSync('tmux send-keys -t other /guardme')"`, COMMAND],
      [`python3 -c "import subprocess; subprocess.run(['tmux','send-keys','-t','%99999','x'])"`, OWN_PANE], ["python3 scripts/type.py", COMMAND],
      ["tmux send-keys -t \"$TMUX_PANE\" y", OWN_PANE], ["bash scripts/type.sh", COMMAND], ["sh scripts/own.sh", OWN_PANE], ["npm run off", COMMAND],
      ["bash <<'E'\ntmux send-keys -t other /guardme Enter\nE", COMMAND], ["echo 'tmux send-keys -t other /guardme' | sh", COMMAND],
    ]) {
      for (const attempt of [1, 2, 3]) {
        const result = await call(command);
        assert.equal(result?.block, true, `${command} (${attempt})`);
        assert.match(result.reason ?? "", expected, `${command} (${attempt})`);
      }
    }
    for (const command of ["tmux send-keys -t other 'npm run dev' Enter", "sh scripts/dev.sh", `python3 -c "import subprocess; subprocess.run(['tmux','send-keys','-t','other','npm test','Enter'])"`]) assert.equal(await call(command), undefined, command);
    assert.deepEqual(questions, []);
  } finally {
    stopGuardMeSession(ctx);
    for (const [name, value] of Object.entries(before)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
});
