import assert from "node:assert/strict";
import childProcess from "node:child_process";
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test, { mock } from "node:test";

const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const checkerPath = "scripts/check-package-contents.mjs";
const taskPlan = "docs/tasks/3-plan.md";
const requiredFiles = ["src/extension.ts", "docs/POLICY.md", "docs/VALIDATION.md"];
const nodeDirectory = dirname(process.execPath);

function packWorkspace(t, files = manifest.files) {
  const cwd = mkdtempSync(join(tmpdir(), "guardme-pack-test-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));

  const packManifest = { ...manifest, files };
  delete packManifest.scripts;
  writeFileSync(join(cwd, "package.json"), JSON.stringify(packManifest));
  cpSync(new URL("../docs", import.meta.url), join(cwd, "docs"), { recursive: true });
  mkdirSync(join(cwd, "src"));
  copyFileSync(new URL("../src/extension.ts", import.meta.url), join(cwd, "src/extension.ts"));

  // Do not load operator npm config, inherit credentials, or execute lifecycle scripts.
  const env = {
    PATH: nodeDirectory,
    HOME: cwd,
    npm_config_cache: join(cwd, "npm-cache"),
    npm_config_globalconfig: join(cwd, "empty-global.npmrc"),
    npm_config_userconfig: join(cwd, "empty-user.npmrc"),
    npm_config_offline: "true",
    npm_config_ignore_scripts: "true",
    npm_config_update_notifier: "false",
  };
  return { cwd, env, encoding: "utf8" };
}

async function importChecker() {
  const pack = mock.method(childProcess, "execFileSync", () => {
    assert.fail("Importing the package checker must not run npm pack");
  });
  syncBuiltinESMExports();
  try {
    const { findPackageViolations } = await import("../scripts/check-package-contents.mjs");
    assert.equal(typeof findPackageViolations, "function", "the checker must expose its listing decision");
    return findPackageViolations;
  } finally {
    pack.mock.restore();
    syncBuiltinESMExports();
  }
}

test("npm dry-run keeps the extension and user guides but excludes working plans", (t) => {
  const output = childProcess.execFileSync(
    "npm",
    ["pack", "--dry-run", "--json", "--offline", "--ignore-scripts"],
    packWorkspace(t),
  );
  const [pack] = JSON.parse(output);
  const files = pack.files.map(({ path }) => path);
  for (const path of requiredFiles) assert.ok(files.includes(path), path);
  assert.deepEqual(files.filter((path) => path.startsWith("docs/plans/") || path === taskPlan), []);
});

test("the importable checker rejects working-plan paths independently of the package allowlist", async () => {
  const findPackageViolations = await importChecker();
  const workingPlans = [
    "docs/plans/objective/nested/plan.md",
    "docs/plans/objective/plan.yaml",
    "docs/plans/objective/design-notes.md",
    taskPlan,
  ];
  for (const path of workingPlans) {
    const violations = findPackageViolations([...requiredFiles, path]);
    assert.deepEqual(violations.map(({ file }) => file), [path]);
  }
  assert.deepEqual(findPackageViolations([...requiredFiles, "docs/PROJECT_DEFINITION_BRIEF.md"]), []);
});

test("the checker rejects the reserved task tree without rejecting similarly named guides", async () => {
  const findPackageViolations = await importChecker();
  const guides = [...requiredFiles, "docs/tasks-overview.md", "docs/plans-overview.md"];
  const path = "docs/tasks/25-plan.yaml";

  assert.deepEqual(findPackageViolations(guides), []);
  assert.deepEqual(findPackageViolations([...guides, path]), [{ file: path, label: "working plans" }]);
});

test("the checker reports working plans alongside legacy violations without rejecting an allowed guide", async () => {
  const findPackageViolations = await importChecker();
  const plan = "docs/plans/25-plan.yaml";
  const spec = "specs/spec-architecture.md";

  assert.deepEqual(findPackageViolations([plan, "docs/plans-overview.md", spec]), [
    { file: plan, label: "working plans" },
    { file: spec, label: "planning specs" },
  ]);
});

test("the checker retains existing forbidden classes and its CLI fails on a violation", async (t) => {
  // Admit one real document on purpose. The checker must enforce the boundary even when files does not.
  const { cwd, env } = packWorkspace(t, [taskPlan]);
  mkdirSync(join(cwd, "scripts"));
  copyFileSync(new URL("../scripts/check-package-contents.mjs", import.meta.url), join(cwd, checkerPath));
  const result = childProcess.spawnSync("node", ["scripts/check-package-contents.mjs"], { cwd, env, encoding: "utf8" });
  assert.ifError(result.error);
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Forbidden package contents detected:/);
  assert.ok(result.stderr.includes(taskPlan), result.stderr);

  const findPackageViolations = await importChecker();
  assert.deepEqual(findPackageViolations(requiredFiles), []);
  const forbidden = [
    [".env.example", "environment files"],
    [".pi/config.json", "project-local pi state"],
    ["src/node_modules/dependency/index.ts", "node_modules"],
    ["specs/spec-architecture.md", "planning specs"],
    ["docs/.cache/index.json", "local caches"],
    ["coverage/lcov.info", "generated reports"],
    ["guardme.tgz", "npm tarballs"],
    ["docs/.DS_Store", "OS/editor files"],
    ["debug.log", "OS/editor files"],
  ];
  for (const [file, label] of forbidden) {
    assert.deepEqual(findPackageViolations([...requiredFiles, file]), [{ file, label }]);
  }
});
