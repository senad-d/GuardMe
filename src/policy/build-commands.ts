import { basename } from "node:path";
import { localScriptExecutionFromSegment, type CommandWords, type ExecutableCommandSegment } from "./commands.ts";

const BUILD_PROGRAMS: ReadonlySet<string> = new Set([
  "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "deno", "corepack", "turbo", "nx", "lerna",
  "tsc", "esbuild", "vite", "webpack", "rollup", "tsup", "swc", "babel", "parcel", "ncc",
  "make", "gmake", "cmake", "ninja", "meson", "bazel", "bazelisk", "just", "task", "rake",
  "gcc", "g++", "cc", "c++", "clang", "clang++", "ld", "swift", "swiftc", "xcodebuild", "zig",
  "cargo", "rustc", "go", "tinygo", "dotnet", "msbuild",
  "javac", "kotlinc", "scalac", "sbt", "ant", "gradle", "gradlew", "mvn", "mvnw",
  "ghc", "cabal", "stack", "dune", "mix", "nim", "crystal",
  "bundle", "composer", "pip", "pip3", "pipenv", "poetry", "pdm", "uv", "virtualenv", "tox", "nox", "pyinstaller",
]);
const PYTHON = /^python[\d.]*$/u;
const PYTHON_BUILD_MODULES: ReadonlySet<string> = new Set(["venv", "virtualenv", "build", "pip", "PyInstaller", "nuitka"]);

export function buildsBefore({ segments }: CommandWords, segmentId?: number): boolean {
  const end = segmentId === undefined ? segments.length : segments.findIndex((segment) => segment.segmentId === segmentId);
  return segments.slice(0, Math.max(end, 0)).some(canBuild);
}

function canBuild(segment: ExecutableCommandSegment): boolean {
  const name = basename(segment.commandName ?? "");
  if (BUILD_PROGRAMS.has(name)) return true;
  const module = PYTHON.test(name) ? segment.argv[segment.argv.indexOf("-m") + 1] : undefined;
  if (module !== undefined && PYTHON_BUILD_MODULES.has(module)) return true;
  return (segment.runnerInterpreter?.source ?? segment.programSource).kind === "file" || localScriptExecutionFromSegment(segment) !== undefined;
}
