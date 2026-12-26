import { type ExecException, execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { readFile, readdir, readlink } from "node:fs/promises";
import { basename } from "node:path";

const PROCESS_PROBE_TIMEOUT_MS = 3000;
const MAX_PROCESS_OUTPUT = 4 * 1024 * 1024;
const OPEN_FILES_AT_ONCE = 64;
const PS = "/bin/ps";
const SYSTEM_FOLDERS = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] as const;

export interface ProcessEntry {
  readonly parent: number;
  readonly group: number;
  readonly name: string;
  readonly start: number;
}

export type ProcessTable = ReadonlyMap<number, ProcessEntry>;

export function processTable(): Promise<ProcessTable> {
  return process.platform === "linux" ? linuxProcesses() : listedProcesses();
}

async function listedProcesses(): Promise<ProcessTable> {
  const text = await output(PS, ["-axo", "pid=,ppid=,pgid=,etime=,comm="]);
  const processes = new Map<number, ProcessEntry>();
  for (const line of text.split("\n")) {
    const row = line.trimStart();
    const columns = /^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s/u.exec(row);
    if (!columns) continue;
    const [prefix, id, parent, group, age = ""] = columns;
    const name = row.slice(prefix.length).trimStart();
    processes.set(Number(id), { parent: Number(parent), group: Number(group), name, start: -elapsedSeconds(age) });
  }
  return processes;
}

// `ps` prints the age of a process as `[[days-]hours:]minutes:seconds`.
function elapsedSeconds(age: string): number {
  const [clock = "", days = "0"] = age.split("-").reverse();
  return clock.split(":").reduce((total, part) => total * 60 + Number(part), 0) + Number(days) * 86_400;
}

async function linuxProcesses(): Promise<ProcessTable> {
  const ids = (await readdir("/proc")).filter((name) => /^\d+$/u.test(name)).map(Number);
  const processes = new Map<number, ProcessEntry>();
  for (let at = 0; at < ids.length; at += OPEN_FILES_AT_ONCE) {
    await Promise.all(ids.slice(at, at + OPEN_FILES_AT_ONCE).map(async (id) => {
      const entry = await linuxProcess(id);
      if (entry) processes.set(id, entry);
    }));
  }
  return processes;
}

// Linux writes `pid (name) state parent group …`, and the name itself can hold spaces and brackets. Field 22 is the start time.
async function linuxProcess(id: number): Promise<ProcessEntry | undefined> {
  const text = await readFile(`/proc/${id}/stat`, "utf8").catch(() => "");
  const close = text.lastIndexOf(")");
  if (close < 0) return undefined;
  const fields = text.slice(close + 2).split(" ");
  return { parent: Number(fields[1]), group: Number(fields[2]), name: text.slice(text.indexOf("(") + 1, close), start: Number(fields[19]) };
}

// Pi sets its process title to `pi`, or to `pi-rpc` when a program drives it. Node then shows the title as the name of the process.
const PI_TITLES: ReadonlySet<string> = new Set(["pi", "pi-rpc"]);
const PI_RUNTIME = /^(?:node|nodejs|bun)(?:[\d.-]+)?(?: \(deleted\))?$/u;

export async function otherPiSessions(table: ProcessTable, own: ReadonlySet<number>): Promise<ProcessTable> {
  const others = [...table].filter(([id, { name }]) => PI_TITLES.has(name) && !own.has(id) && !mayBelongToThisSession(id, table));
  if (others.length === 0) return new Map();
  const programs = await runningPrograms(others.map(([id]) => id));
  return new Map(others.filter(([id]) => PI_RUNTIME.test(programs.get(id) ?? "")));
}

function mayBelongToThisSession(id: number, table: ProcessTable): boolean {
  const seen = new Set<number>();
  for (let above = id; above > 0 && !seen.has(above); above = table.get(above)?.parent ?? 0) {
    if (above === process.pid) return true;
    seen.add(above);
  }
  return isLeftBehind(id, table);
}

// Pi starts bash as the leader of a new process group. A job that bash leaves behind stays in that group after bash has ended, under another parent.
function isLeftBehind(id: number, table: ProcessTable): boolean {
  const entry = table.get(id);
  const self = table.get(process.pid);
  return entry !== undefined && self !== undefined && !table.has(entry.group) && entry.start >= self.start;
}

async function runningPrograms(ids: readonly number[]): Promise<ReadonlyMap<number, string>> {
  if (process.platform === "linux") {
    return new Map(await Promise.all(ids.map(async (id) => [id, basename(await readlink(`/proc/${id}/exe`).catch(() => ""))] as const)));
  }
  const text = await output(PS, ["-o", "pid=,ucomm=", "-p", ids.join(",")]);
  const programs = new Map<number, string>();
  for (const line of text.split(/[\r\n\u2028\u2029]/u)) {
    const row = line.trimStart();
    const prefix = /^(\d+)\s/u.exec(row);
    if (prefix) programs.set(Number(prefix[1]), row.slice(prefix[0].length).trim());
  }
  return programs;
}

export function systemProgram(name: string): string | undefined {
  return SYSTEM_FOLDERS.map((folder) => `${folder}/${name}`).find((path) => existsSync(path));
}

// `pgrep`, `pidof` and `grep` end with 1 when they find nothing, and `lsof` when one of its searches does. A system without `pgrep` has no `pkill` either.
const findsNothing = ({ code }: ExecException): boolean => code === 1 || code === "ENOENT";

export function output(file: string, args: readonly string[], options?: { readonly input?: string; readonly cwd?: string }): Promise<string> {
  const { input, cwd } = options ?? {};
  return new Promise((resolveOutput, reject) => {
    const child = execFile(file, args, { timeout: PROCESS_PROBE_TIMEOUT_MS, maxBuffer: MAX_PROCESS_OUTPUT, ...(cwd === undefined ? {} : { cwd }) }, (error, stdout) => {
      if (error && !findsNothing(error)) reject(new Error(`Process probe failed: ${file}`, { cause: error }));
      else resolveOutput(stdout);
    });
    if (input === undefined) return;
    child.stdin?.on("error", () => {});
    child.stdin?.end(input);
  });
}
