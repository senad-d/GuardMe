import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { registerRedaction } from "../src/events/register-redaction.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const VALUE = "synthetic-Pw-0901";
const OUTPUTS = `output "endpoint" {
  value = aws_db_instance.a.endpoint
}
output "dsn" {
  value     = local.dsn

    sensitive = true
}
output "db_password" {
  value     = local.password
  sensitive = true
}
output "secret_arn" {
  value = aws_secretsmanager_secret.a.arn
}
`;

async function shownResults(cases) {
  const root = outsideRoot("guardme-bare-outputs-");
  const cwd = join(root, "project");
  await Promise.all([join(cwd, "infra"), join(root, "home")].map((folder) => mkdir(folder, { recursive: true })));
  await writeFile(join(cwd, "infra", "outputs.tf"), OUTPUTS);
  const handlers = {};
  registerRedaction({ on: (name, handler) => { handlers[name] = handler; } });
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: join(root, "home"), environment: {} });
  try {
    const found = [];
    for (const [index, [command, text]] of cases.entries()) {
      const toolCallId = `call-${index}`;
      assert.equal(await evaluateGuardedToolCall({ toolName: "bash", toolCallId, input: { command } }, ctx), undefined, command);
      found.push([command, (await handlers.tool_result({ toolCallId, content: [{ type: "text", text }] }, { cwd }))?.content[0].text ?? text]);
    }
    return Object.fromEntries(found);
  } finally {
    stopGuardMeSession(ctx);
  }
}

const hidden = (name, source) => `[hidden by GuardMe: ${name} in ${source}]`;

async function assertShown(cases) {
  assert.deepEqual(await shownResults(cases), Object.fromEntries(cases.map(([command, , expected]) => [command, expected])));
}

test("bare outputs B1: a sensitive output is hidden when the call prints it without its name", () => assertShown([
  ["terraform -chdir=infra output -raw db_password", VALUE, hidden("db_password", "terraform-output")],
  ["cd infra && terraform output -raw dsn", VALUE, hidden("dsn", "terraform-output")],
  ["cd infra && terraform output db_password", `"${VALUE}"`, hidden("db_password", "terraform-output")],
  ["cd infra && terraform output -json | jq -r .db_password.value", VALUE, hidden("db_password", "terraform-output")],
  [`cd infra && terraform output -json | jq -r '.["db_password"].value'`, VALUE, hidden("db_password", "terraform-output")],
  ["echo start; cd infra; terraform output -raw db_password; echo; ls", `start\n${VALUE}\noutputs.tf\nmain.tf`, `start\n${hidden("db_password", "terraform-output")}\noutputs.tf\nmain.tf`],
]));

test("bare outputs B2: an output that is not sensitive, a message and a list of names stay visible", () => assertShown([
  ["cd infra && terraform output -raw endpoint", "db.example.com", "db.example.com"],
  ["cd infra && terraform output -raw secret_arn", "arn:aws:secretsmanager:eu:1:secret:x", "arn:aws:secretsmanager:eu:1:secret:x"],
  ["cd infra && terraform output -json | jq -r .endpoint.value", "db.example.com", "db.example.com"],
  ["cd infra && terraform output -json | jq keys", '[\n  "db_password",\n  "endpoint"\n]', '[\n  "db_password",\n  "endpoint"\n]'],
  ["cd infra && terraform output -raw db_password", "│ Error: no outputs found\n│ x", "│ Error: no outputs found\n│ x"],
  ["cd infra && terraform output -raw dsn", "\n  \n  Warning: no outputs found", "\n  \n  Warning: no outputs found"],
  ["cd infra && terraform output -raw db_password > pw.txt", "", ""],
]));

test("bare outputs B3: a value that a filter takes out of the state, a plan or a console is hidden by the name in the call", () => assertShown([
  ["terraform state pull | jq -r '.resources[0].instances[0].attributes.password'", VALUE, hidden("password", "terraform-state-pull")],
  ["terraform state pull | jq .serial", "12", "12"],
  ["terraform show -json | jq '.values.root_module.resources[].values.password'", `"${VALUE}"`, `"${hidden("password", "terraform-show")}"`],
  ["echo 'nonsensitive(var.db_password)' | terraform console", `"${VALUE}"`, `"${hidden("nonsensitive", "terraform-console")}"`],
  ["terraform console <<< 'var.region'", '"eu-central-1"', '"eu-central-1"'],
]));

test("bare outputs B4: the resolved Compose file shows its settings and hides the secrets in them", () => assertShown([
  ["docker compose config", `services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${VALUE}\n      MODE: dev\n`, `services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${hidden("POSTGRES_PASSWORD", "compose-config")}\n      MODE: dev\n`],
  ["docker compose config --environment", `POSTGRES_PASSWORD=${VALUE}\nMODE=dev`, `POSTGRES_PASSWORD=${hidden("POSTGRES_PASSWORD", "compose-config")}\nMODE=dev`],
  ["docker compose config --services", "db\nweb", "db\nweb"],
]));
