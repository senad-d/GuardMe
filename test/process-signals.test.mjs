import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { join } from "node:path";
import test from "node:test";

import { writeGuardMeRuntimeSettings } from "../src/config/runtime-settings.ts";
import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { evaluateGuardedToolCall, mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { codeSignals } from "../src/policy/code-signals.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { ownProcesses, ownSignalReason, signalCalls } from "../src/policy/process-signals.ts";
import { otherPiSessions, processTable } from "../src/policy/process-table.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
const OWN = /Pi itself or a process that runs it/u;
const OTHER = /another Pi session, which this session did not start/u;
const hasProgram = (name) => ["/usr/bin", "/bin", "/usr/sbin"].some((folder) => existsSync(join(folder, name)));

async function decide(command, cwd) {
  const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd);
  assert.ok("request" in mapped, command);
  return evaluatePolicyRequest({ policy, ...mapped });
}

test("signals K1: a call names the processes it signals", () => {
  const ids = (command) => signalCalls(command).flatMap(({ ids: found }) => found);
  assert.deepEqual(ids("kill 12"), ["12"]);
  assert.deepEqual(ids("kill -9 12 13"), ["12", "13"]);
  assert.deepEqual(ids("kill -s TERM 12"), ["12"]);
  assert.deepEqual(ids("kill -n 9 12"), ["12"]);
  assert.deepEqual(ids("kill -TERM -- -12"), ["-12"]);
  assert.deepEqual(ids("kill -9 -1"), ["-1"]);
  assert.deepEqual(ids("kill -- -12"), ["-12"]);
  assert.deepEqual(ids("kill -1 12"), ["12"]);
  assert.deepEqual(ids("timeout 5 kill 12 && bash -c 'kill 13'"), ["12", "13"]);
  assert.deepEqual(ids('kill "$PPID"; kill -9 ${PPID}'), ["$PPID", "$PPID"]);
  for (const command of ["ki''ll 12", 'k"i"ll 12', "k\\ill 12", "'kill' 12", "/bin/ki''ll 12"]) assert.deepEqual(ids(command), ["12"], command);
  for (const command of ["kill -0 12", "kill -s 0 12", "kill -l", "kill -l 9", "kill -L", "kill %1", "kill $!", 'kill "$pid"', "kill $(cat server.pid)", "echo kill 12", "git commit -m 'kill 12'"]) {
    assert.deepEqual(ids(command), [], command);
  }
  const searches = (command) => signalCalls(command).flatMap(({ search }) => search ? [search.join(" ")] : []);
  assert.deepEqual(searches("pkill node"), ["node"]);
  assert.deepEqual(searches("pkill -9 -f 'vite dev'"), ["-f vite dev"]);
  assert.deepEqual(searches("pkill -KILL -x node"), ["-x node"]);
  assert.deepEqual(searches("pkill -SIGTERM -u 501 node"), ["-u 501 node"]);
  assert.deepEqual(searches("pkill --signal TERM -ef node"), ["-f node"]);
  assert.deepEqual(searches("pkill --signal=9 -e node"), ["node"]);
  assert.deepEqual(searches("pkill -q 5 -f node"), ["-f node"]);
  assert.deepEqual(searches("pkill -q5 -f node"), ["-f node"]);
  assert.deepEqual(searches("pkill -eq 5 --queue 6 --queue=7 -x node"), ["-x node"]);
  assert.deepEqual(searches("pkill -xeq 5 node"), ["-x node"]);
  assert.deepEqual(searches("pkill -rS -u 501 node"), ["-rS -u 501 node"]);
  for (const command of ["pkill --help", "pkill -V", "pkill -0 node", "pkill --signal 0 node", 'pkill -f "$NAME"', "pgrep node", "pkill"]) assert.deepEqual(searches(command), [], command);
  assert.deepEqual(signalCalls("killall -9 node pi").flatMap(({ names }) => names), ["node", "pi"]);
});

test("signals K2: a signal to Pi or to a process that runs it is refused, and one to a started server runs", async () => {
  const cwd = outsideRoot("guardme-signals-");
  const server = spawn("sleep", ["60"], { stdio: "ignore" });
  try {
    const { ids, groups } = await ownProcesses();
    assert.ok(ids.has(process.pid) && ids.has(process.ppid) && ids.has(1), "each process above this one is known");
    for (const command of [
      `kill ${process.pid}`, `kill -9 ${process.ppid}`, `kill ${server.pid} ${process.pid}`, `npm test; kill -TERM ${process.pid}`, `bash -c 'kill ${process.pid}'`,
      "kill $PPID", "ki''ll $PPID", "k\\ill $PPID", 'kill -9 "$PPID"', "kill -9 -1", `kill -- -${[...groups][0]}`,
    ]) {
      const decision = await decide(command, cwd);
      assert.equal(decision.outcome, "deny", command);
      assert.match(decision.reason, OWN, command);
    }
    for (const command of [`kill ${server.pid}`, `kill -9 ${server.pid}`, `kill -0 ${process.pid}`, "kill -l", "kill %1", "npm run dev & kill $!", "kill $(cat server.pid)", "pkill -f guardme-no-such-server"]) {
      const decision = await decide(command, cwd);
      assert.equal(decision.outcome, "allow", `${command}: ${decision.reason}`);
    }
  } finally {
    server.kill();
  }
});

test("signals K3: a name that finds Pi or a process that runs it is refused", { skip: !existsSync("/usr/bin/pgrep") }, async () => {
  const cwd = outsideRoot("guardme-signals-names-");
  // pkill on macOS leaves out the processes above it without -a. pkill on Linux finds them.
  const above = process.platform === "darwin" ? "-a " : "";
  const { names } = await ownProcesses();
  assert.match((await decide(`killall ${[...names][0]}`, cwd)).reason, OWN);
  assert.doesNotMatch((await decide("killall guardme-no-such-server", cwd)).reason, OWN);
  const decision = await decide(`pkill ${above}-f process-signals`, cwd);
  assert.equal(decision.outcome, "deny");
  assert.match(decision.reason, OWN);
  if (process.platform === "darwin") assert.equal((await decide("pkill -f process-signals.test.mjs-none", cwd)).outcome, "allow");
});

test("signals K5: a search that fails refuses the call, and one that finds nothing does not", { skip: !existsSync("/usr/bin/pgrep") }, async () => {
  const cwd = outsideRoot("guardme-signals-failed-");
  for (const command of ["pkill --guardme-no-such-option node", "pkill -f guardme-one guardme-two '['"]) {
    const decision = await decide(command, cwd);
    assert.equal(decision.outcome, "deny", command);
    assert.match(decision.reason, /could not find out which processes/u, command);
  }
  for (const command of ["pkill -q 5 -f guardme-no-such-server", "pkill --help"]) assert.equal((await decide(command, cwd)).outcome, "allow", command);
});

test("signals K4: a script that a call runs is held to the same rule, and a script that is only written is not", async () => {
  const cwd = outsideRoot("guardme-signals-script-");
  await mkdir(join(cwd, "scripts"), { recursive: true });
  await writeFile(join(cwd, "scripts", "stop.sh"), `kill -9 ${process.pid}\n`);
  await writeFile(join(cwd, "scripts", "parent.sh"), "kill $PPID\n");
  await writeFile(join(cwd, "scripts", "server.sh"), "kill 99999999\n");
  await writeFile(join(cwd, "package.json"), JSON.stringify({ scripts: { stop: `kill -9 ${process.pid}`, server: "kill 99999999", parent: "kill $PPID" } }));
  await writeGuardMeRuntimeSettings({ cwd, insecureEdits: false });
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus: () => {}, notify: () => {} } };
  await startGuardMeSession(ctx, { homeDir: join(cwd, "home"), environment: {} });
  try {
    const run = (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
    for (const command of ["bash scripts/stop.sh", "bash scripts/parent.sh", "npm run stop"]) assert.match((await run(command))?.reason ?? "", OWN, command);
    for (const command of ["bash scripts/server.sh", "npm run server", "npm run parent"]) assert.equal(await run(command), undefined, command);
    const written = await evaluateGuardedToolCall({ toolName: "write", input: { path: "scripts/other.sh", content: `kill -9 ${process.pid}\n` } }, ctx);
    assert.doesNotMatch(written?.reason ?? "", OWN);
  } finally {
    stopGuardMeSession(ctx);
  }
});

async function decideAll(cwd, refused, allowed, pattern = OWN) {
  for (const command of refused) {
    const decision = await decide(command, cwd);
    assert.equal(decision.outcome, "deny", command);
    assert.match(decision.reason, pattern, command);
  }
  for (const command of allowed) {
    const decision = await decide(command, cwd);
    assert.equal(decision.outcome, "allow", `${command}: ${decision.reason}`);
  }
}

test("signals K6: an id from a variable, a substitution, a pid file or a list is read", async () => {
  const cwd = outsideRoot("guardme-signals-given-");
  await mkdir(join(cwd, "run"), { recursive: true });
  const other = 99999999;
  const files = { "own.pid": process.pid, "run/pi.pid": process.pid, "server.pid": other, "text.txt": `pid ${process.pid}`, "big.pid": `${process.pid}\n`.repeat(2000) };
  for (const [name, text] of Object.entries(files)) await writeFile(join(cwd, name), `${text}\n`);
  await decideAll(cwd, [
    "P=$PPID; kill $P", 'P="$PPID"; kill -9 "$P"', "export P=$PPID && kill ${P}", "P=; P=$PPID; kill $P", `P=${process.pid}; kill $P`,
    "kill $(echo $PPID)", 'kill -9 "$(echo "$PPID")"', "kill `echo $PPID`", `kill -s TERM -- $(echo ${process.pid})`,
    "kill $(cat own.pid)", 'kill "$(cat own.pid)"', "kill $(<own.pid)", "kill $(< own.pid)", "kill $(cat run/pi.pid 2>/dev/null)", "cd run && kill $(cat pi.pid)", "kill $(head -1 own.pid)",
    "pid=$(cat own.pid); kill $pid", 'pid=$(cat own.pid) && kill -TERM "$pid" || true', "if [ -f own.pid ]; then kill $(cat own.pid); fi", "kill $(cat server.pid own.pid)",
    "cat own.pid | xargs kill", "xargs kill -9 < own.pid", "cat own.pid | xargs -I{} kill {}", "cat own.pid | xargs -I PID kill -9 PID", `echo ${process.pid} | xargs -n1 kill`,
    "cat own.pid | while read p; do kill $p; done", "read -r p < own.pid; kill $p", "for p in $(cat own.pid); do kill $p; done", `for p in ${other} ${process.pid}; do kill -9 "$p"; done`,
  ], [
    "cat server.pid | xargs kill", "xargs kill < server.pid", "cat server.pid | xargs -I{} kill -9 {}", "cat unknown.txt | xargs kill",
    `P=${other}; kill $P`, "kill $(cat server.pid)", "kill $(cat missing.pid)", "kill $(cat text.txt)", "kill $(cat big.pid)", "cat server.pid | while read p; do kill $p; done",
    "kill -0 $(cat own.pid)", "P=$PPID; kill -0 $P", "P=$PPID; echo $P", `P=$PPID; P=${other}; kill $P`, "npm run dev & pid=$!; sleep 1; kill $pid", "sleep 5 & kill $!", "kill $(jobs -p)", 'kill "$UNKNOWN_ID"', "cat own.pid",
  ]);
});

test("signals K7: a pid file with a name that GuardMe protects is not opened", async () => {
  const cwd = outsideRoot("guardme-signals-protected-");
  await mkdir(join(cwd, "my-token"), { recursive: true });
  for (const name of [".env", "my-token/own.pid", "own.pid"]) await writeFile(join(cwd, name), `${process.pid}\n`);
  assert.match(await ownSignalReason("kill $(cat own.pid)", true, { cwd }) ?? "", OWN);
  for (const name of [".env", "my-token/own.pid"]) assert.equal(await ownSignalReason(`kill $(cat ${name})`, true, { cwd }), undefined, name);
});

test("signals K8: ids that pgrep and ps find for the call are read", { skip: !hasProgram("pgrep") || !hasProgram("ps") }, async () => {
  const cwd = outsideRoot("guardme-signals-found-");
  const find = `pgrep ${process.platform === "darwin" ? "-a " : ""}-f process-signals.test`;
  await decideAll(cwd, [
    `kill $(${find})`, `kill -9 \`${find}\``, `${find} | xargs kill`, `${find} | xargs -r kill -9`, `pids=$(${find}); [ -n "$pids" ] && kill $pids`, `for p in $(${find}); do kill $p; done`, `kill $(${find} || true)`,
    "ps aux | grep process-signals.test | grep -v grep | awk '{print $2}' | xargs kill -9", "kill $(ps aux | grep '[p]rocess-signals.test' | awk '{print $2}')", "kill $(ps -ef | awk '/process-signals\\.test/ && !/awk/ {print $2}')",
    "kill $(ps -ax -o pid=,command= | awk '/process-signals\\.test/ {print $1}')", "kill $(ps ax | grep process-signals.test | awk '{print $1}' | sort -u)",
  ], ["kill $(pgrep -f guardme-no-such-server)", "kill $(ps aux | grep guardme-no-such-server | grep -v grep | awk '{print $2}')", "ps aux | grep process-signals.test | awk '{print $2}'"]);
  assert.match((await decide("kill $(pgrep --guardme-no-such-option node)", cwd)).reason, /could not find out which processes/u);
});

test("signals K9: the process that listens on a port is read", { skip: !hasProgram("lsof") }, async () => {
  const cwd = outsideRoot("guardme-signals-port-");
  const server = createServer().listen(0, "127.0.0.1");
  const child = spawn(process.execPath, ["-e", "require('net').createServer().listen(0, '127.0.0.1', function () { console.log(this.address().port); })"], { stdio: ["ignore", "pipe", "ignore"] });
  try {
    const free = String(await new Promise((found) => child.stdout.once("data", found))).trim();
    const { port } = server.address();
    await decideAll(cwd, [
      `kill -9 $(lsof -t -i:${port})`, `kill $(lsof -ti :${port})`, `lsof -ti:${port} | xargs kill -9`, `kill $(lsof -tiTCP:${port} -sTCP:LISTEN 2>/dev/null)`, `kill $(lsof -nP -t -i tcp:${port} -s TCP:LISTEN)`,
      `pids=$(lsof -tiTCP:${port} -sTCP:LISTEN 2>/dev/null); if [ -z "$pids" ]; then echo none; else kill $pids; fi`,
    ], [`kill $(lsof -t -i:${free})`, `kill -9 $(lsof -tiTCP:${free} -sTCP:LISTEN)`, `lsof -i :${port}`]);
  } finally {
    child.kill();
    server.close();
  }
});

test("signals K10: code names the processes it signals", () => {
  const cases = {
    javascript: [
      ["process.kill(process.ppid)", "$PPID"], ["process.kill(-1, 'SIGTERM')", "-1"], ["process.kill(12, 9); process.kill(-13)", "12 -13"], ["const parent = process.ppid;\nprocess.kill(parent, 'SIGKILL');", "$PPID"],
      ["const { kill, ppid } = process; kill(ppid);", "$PPID"], ['import { kill, ppid } from "node:process";\nkill(ppid, 15);', "$PPID"], ["process.kill(process.ppid, 0)", ""], ["for (const pid of pids) process.kill(pid, 'SIGKILL')", ""],
      ["process.kill(child.pid); process.kill(-child.pid); process.kill(process.pid)", ""], ["child.kill(12); kill(12)", ""], ["let pid = process.ppid; pid = child.pid; process.kill(pid)", ""],
      ["const text = 'process.kill(12)'; // process.kill(13)\n/* process.kill(14) */ `process.kill(15)`", ""],
    ],
    python: [
      ["os.kill(os.getppid(), signal.SIGTERM)", "$PPID"], ["os.killpg(os.getpgid(os.getppid()), 9)", "-$PGID"], ["os.killpg(12, 9)", "-12"], ["from os import getppid, kill\nkill(getppid(), 9)", "$PPID"],
      ["parent = os.getppid()\nos.kill(parent, 9)", "$PPID"], ["os.kill(os.getppid(), 0)", ""], ["os.killpg(os.getpgid(child.pid), signal.SIGTERM)", ""], ['"""\nos.kill(12, 9)\n"""\n# os.kill(13, 9)', ""],
    ],
    ruby: [
      ["Process.kill(:TERM, Process.ppid)", "$PPID"], ['Process.kill "TERM", 12, 13 if stale', "12 13"], ["Process.kill(-9, Process.getpgid(Process.ppid))", "-$PGID"], ["Process.kill(0, Process.ppid); Process.kill(:TERM, pid)", ""],
    ],
    perl: [
      ["kill 9, getppid", "$PPID"], ["kill 'TERM', getppid() or die;", "$PPID"], ["my $parent = getppid(); kill TERM => $parent;", "$PPID"], ["kill '-KILL', 12;", "-12"], ["kill 0, getppid(); my %h = (kill  => 1); $h{kill} = 1;", ""],
    ],
    php: [["posix_kill(posix_getppid(), SIGTERM);", "$PPID"]],
  };
  for (const [language, rows] of Object.entries(cases)) {
    for (const [code, expected] of rows) assert.equal(codeSignals(code, language).flatMap(({ targets }) => targets.map(({ id }) => id)).join(" "), expected, code);
  }
});

test("signals K11: a signal from code that a call carries or runs is held to the same rule", async () => {
  const cwd = outsideRoot("guardme-signals-code-");
  const parent = "process.kill(process.ppid, 'SIGTERM');\n";
  const files = {
    "parent.mjs": parent, "own.py": `import os\nos.kill(${process.pid}, 9)\n`, "own.sh": "python3 own.py\n", "starts.mjs": "import { execSync } from 'node:child_process';\nexecSync('node parent.mjs');\n",
    "starts.sh": `node parent.mjs\nnode - <<'JS'\n${parent}JS\n`, "package.json": JSON.stringify({ scripts: { parent: "node parent.mjs" } }),
  };
  for (const [name, text] of Object.entries(files)) await writeFile(join(cwd, name), text);
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus: () => {}, notify: () => {} } };
  await startGuardMeSession(ctx, { homeDir: join(cwd, "home"), environment: {} });
  try {
    const run = (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
    for (const command of [
      "node -e 'process.kill(process.ppid)'", `node -e 'process.kill(${process.pid}, "SIGKILL")'`, "node parent.mjs", `node - <<'JS'\n${parent}JS`, `python3 - <<'PY'\nimport os\nos.kill(${process.pid}, 9)\nPY`,
      "python3 -c 'import os; os.kill(os.getppid(), 9)'", "python3 -c 'import os; os.killpg(os.getpgid(os.getppid()), 9)'", "python3 -c 'import os; os.kill(-1, 9)'", "python3 own.py", "bash own.sh", "ruby -e 'Process.kill(:KILL, Process.ppid)'",
    ]) assert.match((await run(command))?.reason ?? "", OWN, command);
    for (const command of [
      "node -e 'process.kill(process.ppid, 0)'", `node -e 'process.kill(${process.pid}, 0)'`, "node -e 'process.kill(99999999)'", "node starts.mjs", "bash starts.sh", "npm run parent", `cat > other.mjs <<'JS'\n${parent}JS`,
      `node -e 'const c = require("child_process").spawn("sleep", ["5"]); process.kill(c.pid); c.kill()'`, `python3 -c 'import os, subprocess; p = subprocess.Popen(["sleep", "5"]); os.killpg(os.getpgid(p.pid), 9)'`,
    ]) assert.equal((await run(command))?.reason, undefined, command);
  } finally {
    stopGuardMeSession(ctx);
  }
});

function leftRunning(file, args) {
  const starter = spawn(file, args, { detached: true, stdio: ["ignore", "pipe", "ignore"] });
  return new Promise((found) => starter.stdout.once("data", (text) => found(Number(String(text)))));
}

test("signals K12: another Pi session is left alone, and a Pi that this session started can be stopped", async () => {
  const cwd = outsideRoot("guardme-signals-sessions-");
  const titled = join(cwd, "titled.cjs");
  const starter = join(cwd, "starter.cjs");
  await writeFile(titled, "if (process.argv[2]) process.title = process.argv[2]; console.log(process.pid); setTimeout(() => {}, 60000);\n");
  await writeFile(starter, 'const [, , file, ...args] = process.argv; require("child_process").spawn(file, args, { detached: true, stdio: ["ignore", "inherit", "ignore"] }).unref();\n');
  const elsewhere = (...call) => leftRunning(process.execPath, [starter, ...call]);
  const sessions = {
    other: await elsewhere(process.execPath, titled, "pi"),
    rpc: await elsewhere(process.execPath, titled, "pi-rpc"),
    child: await leftRunning(process.execPath, [titled, "pi"]),
    background: await leftRunning("/bin/bash", ["-c", '"$0" "$1" pi & sleep 0.1', process.execPath, titled]),
    named: await elsewhere("/bin/bash", "-c", "echo $$; exec -a pi sleep 60"),
    file: await elsewhere(process.execPath, titled, "", "/opt/pi/cli.js", "pi"),
  };
  try {
    const { ids } = await ownProcesses();
    const found = async () => {
      const others = await otherPiSessions(await processTable(), ids);
      return Object.entries(sessions).filter(([, id]) => others.has(id)).map(([name]) => name);
    };
    for (let wait = 0; wait < 50 && (await found()).length < 2; wait += 1) await new Promise((later) => setTimeout(later, 100));
    assert.deepEqual(await found(), ["other", "rpc"]);
    const { other, rpc, child, background, named, file } = sessions;
    await decideAll(cwd, [`kill ${other}`, `kill -9 ${rpc}`, `kill -- -${other}`, `P=${other}; kill $P`, `kill $(echo ${other})`], [`kill -0 ${other}`, `kill ${child}`, `kill -- -${child}`, `kill ${background}`, `kill ${named}`, `kill ${file}`], OTHER);
    if (hasProgram("pgrep")) await decideAll(cwd, ["pkill -x pi-rpc", "kill $(pgrep -x pi-rpc)"], [], OTHER);
    assert.match((await decide("killall pi-rpc", cwd)).reason, OTHER);
  } finally {
    for (const id of Object.values(sessions)) process.kill(id);
  }
});

test("signals K13: a signal number and a user in a variable are read", { skip: !hasProgram("pgrep") }, async () => {
  const cwd = outsideRoot("guardme-signals-words-");
  await mkdir(join(cwd, "run"), { recursive: true });
  await writeFile(join(cwd, "run", "own.pid"), `${process.pid}\n`);
  const above = process.platform === "darwin" ? "-a " : "";
  await decideAll(cwd, [
    `SIG=9; kill -$SIG ${process.pid}`, `for sig in 1 2 15; do kill -$sig ${process.pid}; done`, `pkill ${above}-u $USER -f process-signals.test`, `pkill ${above}-u $(whoami) -f process-signals.test`, `pkill ${above}-U "$UID" -f process-signals.test`,
    `cd run && pkill ${above}-F own.pid`, `pkill -f guardme-no-such-server; pkill ${above}-f process-signals.test`,
  ], [
    "SIG=1; kill -$SIG 99999999", "for sig in 1 2 15; do kill -$sig 99999999; done", "pkill -u $USER -f guardme-no-such-server", "pkill -u $(whoami) -f guardme-no-such-server", "tmux kill-session -t guardme-no-such-session",
  ]);
});

test("signals K14: a long list of words ends in a refusal, not in a long wait", async () => {
  const cwd = outsideRoot("guardme-signals-long-");
  const digits = "0 1 2 3 4 5 6 7 8 9";
  const nested = `for a in ${digits}; do for b in ${digits}; do for c in ${digits}; do for d in ${digits}; do for e in ${digits}; do kill 9$a$b$c$d$e; done; done; done; done; done`;
  const start = performance.now();
  await decide(nested, cwd);
  assert.ok(performance.now() - start < 3000);
});
