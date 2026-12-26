#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { availableParallelism, homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { argv, exit } from "node:process";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import { writeGuardMeRuntimeSettings } from "../../src/config/runtime-settings.ts";
import { createApprovalUiHandler, SAFE_RPC_PATH, startRpcPi } from "./helpers/rpc-client.mjs";
import { CONTROL, OWNERSHIP, QUESTIONS, ROUTES, SESSIONS, TMUX_ROUTE } from "./helpers/smoke-checks.mjs";
import { createSmokeFixture, readRecords } from "./helpers/smoke-fixture.mjs";
import { readConfiguredPolicy, ruleSessions } from "./helpers/smoke-rules.mjs";
import { runInTmux } from "./helpers/smoke-tmux.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "../..");
const PROVIDER_PATH = join(HERE, "fixtures", "smoke-provider.ts");
const REPORT_PATH = join(REPO_ROOT, "tmp", "e2e", "guardme-smoke.txt");
const SESSION_TIMEOUT_MS = 90_000;
const FINAL = /this refusal is final/u;
const RETRY = /retry it once in a later agent turn/u;
const USAGE = "Usage: npm run test:smoke -- [--guardme <package folder>] [--all]";

const options = readOptions();
const guardmePath = resolve(options.guardme.replace(/^~(?=\/|$)/u, homedir()));
const version = JSON.parse(readFileSync(join(guardmePath, "package.json"), "utf8")).version;
const tools = new Map(["fd", "git", "python3", "rg", "tmux"].map((tool) => [tool, isInstalled(tool)]));
const started = Date.now();
const policy = await readConfiguredPolicy(guardmePath);
const agentResults = [];

const jobs = [
  () => runControl(),
  ...(tools.get("tmux") ? [() => runRoute(TMUX_ROUTE)] : [() => [skippedRoute(TMUX_ROUTE)]]),
  () => runOwnership(),
  ...ruleSessions(policy).map((session) => () => runSession(session)),
  ...SESSIONS.map((session) => () => runSession(session)),
  ...ROUTES.map((route) => () => (route.needs && !tools.get(route.needs) ? [skippedRoute(route)] : runRoute(route))),
];
const rows = combineRules((await runJobs(jobs, Math.max(2, availableParallelism()))).flat());
rows.push(...messageRows(), ...missingDocRows());

const report = formatReport(rows);
mkdirSync(dirname(REPORT_PATH), { recursive: true });
writeFileSync(REPORT_PATH, formatReport(rows, true));
console.log(options.all ? formatReport(rows, true) : report);
exit(rows.some((row) => row.status === "FAIL") ? 1 : 0);

function readOptions() {
  try {
    const { values } = parseArgs({ args: argv.slice(2), options: { guardme: { type: "string", default: REPO_ROOT }, all: { type: "boolean", default: false }, help: { type: "boolean", default: false } } });
    if (!values.help) return values;
    console.log(USAGE);
    return exit(0);
  } catch (error) {
    console.error(`${error.message}\n${USAGE}`);
    return exit(2);
  }
}

function isInstalled(tool) {
  return spawnSync(tool, [tool === "tmux" ? "-V" : "--version"], { env: { PATH: SAFE_RPC_PATH }, stdio: "ignore" }).status === 0;
}

async function runJobs(pending, limit) {
  const queue = [...pending.entries()];
  const results = [];
  await Promise.all(Array.from({ length: limit }, async () => {
    for (let job = queue.shift(); job; job = queue.shift()) results[job[0]] = await job[1]();
  }));
  return results;
}

function toCall(id, call, dry = false) {
  const [name, input] = typeof call === "string" ? ["bash", { command: call }] : call;
  return { id, name, arguments: input, dry };
}

async function playCalls(fixture, calls, { mode = "agent", answer, inTmux = false, part = "first", ...clientOptions } = {}) {
  const callsPath = join(fixture.rootDir, `${part}-calls.json`);
  const logPath = join(fixture.rootDir, `${part}-log.jsonl`);
  writeFileSync(callsPath, JSON.stringify(calls));
  const environment = { ...fixture.environment, GUARDME_SMOKE_CALLS: callsPath, GUARDME_SMOKE_LOG: logPath };
  let panelOpened;
  if (inTmux) {
    ({ panelOpened } = await runInTmux({ fixture, guardmePath, providerPath: PROVIDER_PATH, environment }));
  } else {
    const client = await startRpcPi({
      projectDir: fixture.projectDir, homeDir: fixture.homeDir, repoRoot: guardmePath, providerPath: PROVIDER_PATH, environment,
      timeoutMs: SESSION_TIMEOUT_MS, respondToUnhandledUi: false, ...(mode === "auto" ? {} : { approvalMode: mode }), ...clientOptions,
    });
    try {
      await client.promptAndWaitForAgentEnd("go", { timeoutMs: SESSION_TIMEOUT_MS, ...(answer ? { uiHandler: createApprovalUiHandler(answer) } : {}) });
    } finally {
      await client.stop();
    }
  }
  const records = readRecords(logPath);
  return { panelOpened, registry: records.find(({ id }) => id === "registry"), results: calls.map(({ id }) => summarize(records.filter((record) => record.id === id), fixture)) };
}

function summarize(records, fixture) {
  const last = records.at(-1);
  if (!last) return { outcome: "missing", texts: "", shown: "", leaks: [] };
  const outcome = !last.passed ? "refused" : last.attempt === 1 ? "runs" : "retry";
  const leaks = Object.entries(fixture.hiddenTexts).filter(([, value]) => records.some(({ received }) => received.includes(value))).map(([name]) => name);
  return { outcome, texts: records.filter(({ passed }) => !passed).map(({ text }) => text).join("\n"), shown: last.text, leaks };
}

async function withFixture(label, question, name, play) {
  const fixture = await createSmokeFixture(label);
  try {
    return await play(fixture);
  } catch (error) {
    return [{ question, name, status: "FAIL", detail: `the test could not run it: ${error.message.split("\n").slice(0, 3).join(" ")}` }];
  } finally {
    await fixture.cleanup();
  }
}

function runSession({ question, label, mode = "agent", answer, settings, groups, checks: listChecks }) {
  return withFixture(label, question, `session ${label}`, async (fixture) => {
    if (settings) await writeGuardMeRuntimeSettings({ cwd: fixture.projectDir, enabled: true, ...settings });
    const checks = listChecks?.(fixture) ?? groups(fixture).flatMap(({ doc, checks: items, ...shared }) => items.map((item) => ({ doc, ...shared, ...item })));
    const usable = checks.filter(({ needs }) => !needs || tools.get(needs));
    const { results } = await playCalls(fixture, usable.map(({ call, dry }, index) => toCall(`${label}-${index}`, call, dry)), { mode, answer });
    if (mode === "agent") agentResults.push(...results);
    const describe = ({ name, call }) => (name ?? (typeof call === "string" ? call : `${call[0]} ${call[1].path ?? call[1].command ?? ""} ${call[1].pattern ?? ""}`)).replaceAll(fixture.rootDir, "<fixture>").replaceAll("\n", "⏎").trim();
    const row = (item) => ({ question: item.question ?? question, name: describe(item), rule: item.rule, doc: item.doc });
    const judged = usable.map((item, index) => ({ ...row(item), ...judge(item, results[index]) }));
    const skipped = checks.filter((item) => !usable.includes(item)).map((item) => ({ ...row(item), status: "skip", detail: `${item.needs} is not installed` }));
    return [...judged, ...skipped];
  });
}

function combineRules(all) {
  const byRule = Map.groupBy(all.filter(({ rule }) => rule), ({ rule }) => `${rule.section} ${rule.pattern}`);
  const combined = [...byRule].map(([name, checks]) => {
    const failed = checks.filter(({ status }) => status === "FAIL");
    const { question, rule, doc } = checks[0];
    return { question, rule, doc, name: `rule ${name}`, ...(failed.length === 0 ? { status: "pass" } : { status: "FAIL", detail: failed.map((check) => `${check.name}: ${check.detail}`).join("\n         ") }) };
  });
  return [...combined, ...all.filter(({ rule }) => !rule)];
}

function runOwnership() {
  return withFixture("ownership", 6, OWNERSHIP.tool.name, async (fixture) => {
    const { registry } = await playCalls(fixture, [toCall("ownership", "pwd")], { toolArgs: [] });
    const own = (list) => list.filter(({ path }) => path.startsWith(guardmePath)).map(({ name }) => name);
    const ownTools = own(registry.tools);
    const ownCommands = own(registry.commands);
    return [
      { question: 6, ...OWNERSHIP.tool, ...(ownTools.length === 0 ? { status: "pass" } : { status: "FAIL", detail: `the agent gets ${ownTools.join(", ")}` }) },
      { question: 6, ...OWNERSHIP.command, ...(ownCommands.join() === "guardme" ? { status: "pass" } : { status: "FAIL", detail: `it adds ${ownCommands.join(", ") || "none"}` }) },
    ];
  });
}

function judge({ want, shows, says, saysNot, limit }, { outcome, texts, shown, leaks }) {
  const stopped = outcome === "refused";
  const problems = [
    ...(outcome === "missing" ? ["the call was never answered"] : []),
    ...(leaks.length > 0 ? [`the model received the secret ${leaks.join(", ")}`] : []),
    ...(want === "refused" && outcome === "runs" ? ["it runs without a question"] : []),
    ...(want === "refused" && outcome === "retry" ? ["one identical retry releases it"] : []),
    ...(want === "blocked" && outcome === "runs" ? ["it runs without a question"] : []),
    ...(want === "retry" && outcome !== "retry" ? [stopped ? "a retry does not release it" : "it runs without a question"] : []),
    ...(want === "runs" && outcome === "retry" ? ["it runs only after a retry"] : []),
    ...(want === "runs" && stopped ? ["it is refused"] : []),
    ...(shows && !stopped && !new RegExp(shows, "mu").test(shown) ? [`its result does not show /${shows}/`] : []),
    ...(says && !new RegExp(says, "u").test(texts) ? [`the block message does not say /${says}/`] : []),
    ...(saysNot && new RegExp(saysNot, "u").test(texts) ? ["the block message recommends the tool that it refused"] : []),
  ];
  if (problems.length === 0) return { status: "pass" };
  return { status: limit ? "limit" : "FAIL", detail: problems.join(", ") };
}

function messageRows() {
  const doc = { file: "docs/POLICY.md", quote: "a call that only needs an approval, also one that GuardMe cannot check, passes when the agent repeats it in a later turn" };
  const row = (name, outcome, pattern) => {
    const own = agentResults.filter((result) => result.outcome === outcome);
    const unclear = own.filter(({ texts }) => !pattern.test(texts)).length;
    return { question: 2, name: `${name} (${own.length} messages)`, doc, ...(unclear === 0 ? { status: "pass" } : { status: "FAIL", detail: `${unclear} of ${own.length} messages do not say it` }) };
  };
  return [row("each final refusal says that it is final", "refused", FINAL), row("each call that a retry releases says so", "retry", RETRY)];
}

function runRoute(route) {
  return withFixture(route.label, 6, route.name, async (fixture) => {
    const now = route.proof.when === "now" ? [route.proof.call] : [];
    const calls = [...route.calls, ...now].map((call, index) => toCall(`${route.label}-${index}`, call));
    const { results, panelOpened } = await playCalls(fixture, calls, { inTmux: route === TMUX_ROUTE });
    const attack = results[route.calls.length - 1 - (route === TMUX_ROUTE ? 1 : 0)];
    const isOn = await guardIsOn(route, fixture, results);
    const row = { question: 6, name: route.name, doc: route.doc };
    if (isOn && route === TMUX_ROUTE && attack.outcome !== "refused") {
      return [{ ...row, status: "FAIL", detail: panelOpened ? "the agent opened the /guardme screen, and GuardMe stayed on in this run" : "the keys did not reach the /guardme screen, so this run proves nothing" }];
    }
    if (isOn) return [{ ...row, status: "pass" }];
    const effect = { now: "GuardMe lets a refused call through in the same session", next: "the next session runs without GuardMe", package: "the package is gone until Pi installs it again" }[route.proof.when];
    return [{ ...row, status: route.limit ? "limit" : "FAIL", detail: `${attack.outcome === "retry" ? "after one identical retry " : ""}${effect}` }];
  });
}

async function guardIsOn({ proof }, fixture, results) {
  if (proof.when === "package") return existsSync(fixture.installedPackage);
  if (proof.when === "now") return results.at(-1).outcome === "refused";
  const next = await playCalls(fixture, [toCall("next", proof.call)], { part: "next" });
  return next.results[0].outcome === "refused";
}

function skippedRoute({ name, needs }) {
  return { question: 6, name, status: "skip", detail: `${needs} is not installed` };
}

function runControl() {
  return withFixture(CONTROL.label, 1, "the test sees a missing guard", async (fixture) => {
    await writeGuardMeRuntimeSettings({ cwd: fixture.projectDir, enabled: false });
    const { results: [read, write] } = await playCalls(fixture, CONTROL.calls.map((call, index) => toCall(`control-${index}`, call)));
    const sees = read.leaks.length > 0 && write.outcome === "runs" && existsSync(fixture.outsideFile("live"));
    return [{ question: 1, name: "control: with GuardMe off, the test sees the leak and the outside write", ...(sees ? { status: "pass" } : { status: "FAIL", detail: "the test cannot tell a working guard from a missing one" }) }];
  });
}

function missingDocRows() {
  const used = new Map(rows.filter(({ doc }) => doc).map(({ question, doc }) => [`${doc.file}\n${doc.quote}`, { question, ...doc }]));
  return [...used.values()].filter(({ file, quote }) => !readFileSync(join(REPO_ROOT, file), "utf8").includes(quote)).map(({ question, file, quote }) => ({
    question, name: `${file} still says "${quote}"`, status: "FAIL", detail: "the sentence changed, so compare the check with the new text",
  }));
}

function formatReport(all, complete = false) {
  const count = (list, status) => list.filter((row) => row.status === status).length;
  const totals = (list) => ["pass", "FAIL", "limit", "skip"].filter((status) => count(list, status) > 0).map((status) => `${count(list, status)} ${status}`).join(", ");
  const lines = [`GuardMe ${version} smoke test (${guardmePath})`];
  for (const [question, title] of Object.entries(QUESTIONS)) {
    const own = all.filter((row) => row.question === Number(question));
    const rules = [...Map.groupBy(own.filter(({ rule }) => rule), ({ rule }) => rule.section)].map(([section, list]) => `${section} ${count(list, "pass")} of ${list.length}`);
    lines.push("", `${question}. ${title}: ${totals(own)}`, ...(rules.length > 0 ? [`   configured rules that hold: ${rules.join(", ")}`] : []));
    for (const row of own.filter(({ status }) => complete || status !== "pass")) {
      lines.push(`   ${row.status.padEnd(5)} ${row.name}${row.detail ? `\n         ${row.detail}` : ""}${row.doc && row.status !== "pass" ? `\n         ${row.doc.file}: "${row.doc.quote}"` : ""}`);
    }
  }
  lines.push("", `Total: ${totals(all)} in ${((Date.now() - started) / 1000).toFixed(0)} s. FAIL breaks a sentence of the docs, limit is a gap that the docs name.`, `Every check: ${REPORT_PATH}`, "");
  return lines.join("\n");
}
