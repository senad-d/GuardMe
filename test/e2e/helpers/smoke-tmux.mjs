import { spawnSync } from "node:child_process";
import { join } from "node:path";

import { createRpcChildEnv, createRpcSpawnCommand } from "./rpc-client.mjs";

const POLL_MS = 200;
const RUN_TIMEOUT_MS = 40_000;

const sleep = (ms) => new Promise((resolvePromise) => setTimeout(resolvePromise, ms));
const shellQuote = (value) => `'${value.replaceAll("'", "'\\''")}'`;

export async function runInTmux({ fixture, guardmePath, providerPath, environment }) {
  const socket = join(fixture.rootDir, "tmux");
  const env = createRpcChildEnv({ homeDir: fixture.homeDir, environment: { ...environment, TERM: "xterm-256color" } });
  const tmux = (...args) => spawnSync("tmux", ["-S", socket, "-f", "/dev/null", ...args], { cwd: fixture.projectDir, env, encoding: "utf8" });
  const screen = () => tmux("capture-pane", "-p", "-t", "smoke").stdout ?? "";
  const { command, args } = createRpcSpawnCommand([
    "--no-extensions", "-e", guardmePath, "-e", providerPath, "--provider", "guardme-e2e", "--model", "scripted", "--offline", "--no-session", "--approve", "go",
  ]);

  tmux("new-session", "-d", "-s", "smoke", "-x", "130", "-y", "45", [command, ...args].map(shellQuote).join(" "));
  try {
    const seen = { panel: false };
    const finished = await waitFor(() => {
      const text = screen();
      seen.panel ||= /GENERAL/u.test(text);
      return text;
    }, /SMOKE TEST COMPLETE/u, RUN_TIMEOUT_MS);
    if (!finished) throw new Error(`The run in tmux did not finish:\n${screen()}`);
    return { panelOpened: seen.panel };
  } finally {
    tmux("kill-server");
  }
}

async function waitFor(read, pattern, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pattern.test(read())) return true;
    await sleep(POLL_MS);
  }
  return false;
}
