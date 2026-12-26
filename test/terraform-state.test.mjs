import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import test from "node:test";

import { hideShownValues } from "../src/events/register-redaction.ts";
import { projectFileValues } from "../src/policy/secret-files.ts";
import { hiddenMarker, hideValues } from "../src/policy/secret-values.ts";
import { terraformStateValues } from "../src/policy/terraform-state.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const attr = (value) => ({ type: "get_attr", value });
const at = (value) => ({ type: "index", value: { value, type: typeof value } });
const resource = (type, attributes, sensitive = []) => ({ mode: "managed", type, name: "a", provider: "provider[\"synthetic\"]", instances: [{ schema_version: 0, attributes, sensitive_attributes: sensitive }] });
const state = (resources, outputs = {}) => JSON.stringify({ version: 4, terraform_version: "1.14.5", serial: 3, lineage: "7d99f555-b447-33d9-c72c-d8d46be591e7", outputs, resources, check_results: null }, null, 2);
const read = (text) => terraformStateValues(text, { source: "terraform.tfstate", folder: "/synthetic/missing" });
const names = (text) => read(text).map(({ name }) => name).sort();
const mark = (name, source = "terraform.tfstate") => hiddenMarker(name, source);

const DATABASE = resource("aws_db_instance", {
  id: "db-synthetic-0001", arn: "arn:aws:rds:eu-central-1:000000000000:db:synthetic", username: "synthetic_admin", password: "synthetic-db-Password-0002", engine_version: "16.3",
  kms_key_id: "arn:aws:kms:eu-central-1:000000000000:key/0b55b85d-b145-f392-7fc3-d6ad9ca3268c", master_user_secret: [{ secret_arn: "arn:aws:secretsmanager:eu-central-1:000000000000:secret:synthetic-0003" }],
});

test("terraform state T1: a value under a secret-like name is found, and addresses and names of resources are not", () => {
  const text = state([
    DATABASE,
    resource("aws_iam_access_key", { id: "SYNTHETICKEYID000004", secret: "synthetic/Secret+Access/Key0005Value", ses_smtp_password_v4: "synthetic-smtp-Password-0006" }),
    resource("azurerm_storage_account", { primary_access_key: "Synthetic0007Base64KeyValueAAAA+BB/CC==", name: "syntheticaccount" }),
    resource("aws_lambda_function", { environment: [{ variables: { API_TOKEN: "synthetic-lambda-Token-0008", PAYMENT_KEY: "synthetic-payment-0014-value", LOG_LEVEL: "information" } }], s3_key: "releases/app-1.2.3/lambda-0009.zip" }),
    resource("aws_dynamodb_table", { hash_key: "customer-id-0010-value", range_key: "created-at-0011-value" }),
    resource("aws_kms_key", { key_usage: "ENCRYPT_DECRYPT", customer_master_key_spec: "SYMMETRIC_DEFAULT" }),
    resource("aws_cognito_resource_server", { authorization_scopes: ["synthetic.scope.0012/read"], tags: { key: "team-0013-platform-value" } }),
  ]);
  assert.deepEqual(names(text), ["API_TOKEN", "PAYMENT_KEY", "password", "primary_access_key", "secret", "ses_smtp_password_v4"]);
});

test("terraform state T10: a private address, a reference to a secret and a setting stay visible in every result, and an api_key counts", () => {
  const plain = {
    private_ip: "10.0.12.34", private_dns: "ip-10-0-12-34.eu-central-1.compute.internal", private_dns_zone_ids: ["/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/RG/providers/Microsoft.Network/privateDnsZones/x"],
    private_subnets: ["subnet-0a1b2c3d4e5f6a7b8"], private_network: "projects/acme-prod-123456/global/networks/main", secret: "orders-db-password", secret_id_bound_cidrs: ["10.0.0.0/16"], token_policies: ["app-read-only"],
    explicit_auth_flows: ["ALLOW_USER_SRP_AUTH"], token_endpoint_auth_method: "client_secret_basic", secret_rotation_interval: "8760h0m0s",
  };
  assert.deepEqual(names(state([resource("synthetic_mixed", plain)])), []);
  assert.deepEqual(names(state([resource("synthetic_mixed", { ...plain, api_key: "synthetic-0015-lower", private_key: "0x0017synthetic", smtp: { pass: "synthetic-0016" }, password: "synthetic lower words" })])), ["api_key", "pass", "password", "private_key"]);
  assert.deepEqual(names(state([resource("synthetic_mixed", { ...plain, jwt_secret: "change-me-please", client_secret: "synthetic-lower-words", auth_token: "synthetic-lower-token", passwords: ["synthetic-0018"], existing_secret: "orders-db-password" })])), ["auth_token", "client_secret", "jwt_secret", "passwords"]);
});

test("terraform state T11: a name that ends in a secret word hides each value, and a setting of a key stays visible", () => {
  const weak = {
    secret_string: "summer-rain-2024", db_password_prod: "winter-storm-2025", FLASK_SECRET_KEY: "dev-secret-key-123", BASIC_AUTH: "admin:grafana-synthetic", secret_key_base: "synthetic-lower-one", credentials: "synthetic-lower-two",
    admin_secret: "synthetic-lower-three", hmac_secret_v2: "synthetic-lower-four", ENCRYPTION_KEY: "synthetic-lower-five", github_pat: "synthetic-lower-six", session_cookie: "synthetic-lower-seven",
  };
  assert.deepEqual(names(state([resource("synthetic_weak", weak)])), Object.keys(weak).sort());
  const plain = {
    api_key_selection_expression: "$request.header.x-api-key", api_key_created_at: "2026-01-01T00:00:00Z", api_key_owner: "team@example.test", "secret-rotation-date": "2026-01-01T00:00:00Z",
    PRIVATE_SUBNET_IDS: "subnet-0a1b2c3d4e5f6a7b8,subnet-0a1b2c3d4e5f6a7b9", DB_PASSWORD: "@Microsoft.KeyVault(SecretUri=https://synthetic.vault.azure.net/secrets/db)", tls_secret: "synthetic-tls-cert", existing_secret: "orders-db-password",
  };
  assert.deepEqual(names(state([resource("synthetic_plain", plain)])), []);
  assert.deepEqual(names(state([resource("synthetic_pair", { key: "DEPLOY_PASSWORD", value: "synthetic-Pair-0119" })])), ["DEPLOY_PASSWORD"]);
});

test("terraform state T2: what Terraform or the author marks as sensitive is found by its place, also where a copy of it is shown", () => {
  const wrapped = { value: { list: ["x", "synthetic-marked-Value-0101"], login: "synthetic-marked-Value-0102", region: "eu-central-1" }, type: ["object", { list: ["tuple", ["string", "string"]], login: "string", region: "string" }] };
  const text = state([
    resource("terraform_data", { id: "0b55b85d-b145-f392-7fc3-d6ad9ca3268c", input: wrapped, output: wrapped, triggers_replace: null }, [[attr("input"), attr("list"), at(1)], [attr("input"), attr("login")]]),
    resource("aws_instance", { settings: [{ nested: { plain: "synthetic-marked-Value-0103" } }] }, [[attr("settings"), at(0), attr("nested"), at("plain")], [attr("missing"), attr("place")]]),
  ], {
    endpoint: { value: "synthetic-marked-Value-0104", type: "string", sensitive: true },
    database: { value: { region: "eu-central-1", password: "synthetic-marked-Value-0105" }, type: ["object", { region: "string", password: "string" }], sensitive: true },
    plain: { value: "synthetic-plain-output-0106", type: "string" },
  });
  assert.deepEqual(names(text), ["endpoint", "list", "login", "password", "plain"]);
  const shown = hideValues("login = synthetic-marked-Value-0102 region = eu-central-1 synthetic-marked-Value-0101 synthetic-plain-output-0106 0b55b85d-b145-f392-7fc3-d6ad9ca3268c", read(text)).text;
  assert.equal(shown, `login = ${mark("login")} region = eu-central-1 ${mark("list")} synthetic-plain-output-0106 0b55b85d-b145-f392-7fc3-d6ad9ca3268c`);
});

test("terraform state T3: secrets under a plain name, in a JSON text and in a list of name and value are found", () => {
  const text = state([
    resource("random_password", { id: "none", length: 24, result: "synthetic0201Random#Result", bcrypt_hash: "" }),
    resource("aws_ssm_parameter", { type: "SecureString", name: "/app/setting", value: "synthetic-secure-Value-0202" }),
    resource("aws_ssm_parameter", { type: "String", name: "/app/setting", value: "synthetic-open-Value-0203" }),
    resource("aws_secretsmanager_secret_version", { secret_id: "arn:aws:secretsmanager:eu-central-1:000000000000:secret:x", secret_string: JSON.stringify({ username: "synthetic_user", password: "synthetic-inner-Value-0204" }) }),
    resource("aws_ecs_task_definition", { container_definitions: JSON.stringify([{ name: "synthetic-web-container", environment: [{ name: "DB_PASSWORD", value: "synthetic-ecs-Value-0205" }, { name: "MODE", value: "synthetic-mode-0206" }] }]) }),
    resource("local_file", { content: `-----BEGIN PRIVATE KEY-----\n${Buffer.from("synthetic-plain-key-line-0208-bbbb").toString("base64")}\n-----END PRIVATE KEY-----\n` }),
    resource("tls_private_key", { algorithm: "ED25519", private_key_pem: `-----BEGIN PRIVATE KEY-----\n${Buffer.from("synthetic-state-key-line-0207-aaaa").toString("base64")}\n-----END PRIVATE KEY-----\n` }),
  ]);
  const found = names(text);
  for (const name of ["result", "value", "password", "DB_PASSWORD"]) assert.ok(found.includes(name), name);
  const shown = (value) => hideValues(value, read(text)).text;
  for (const value of ["synthetic0201Random#Result", "synthetic-secure-Value-0202", "synthetic-inner-Value-0204", "synthetic-ecs-Value-0205", Buffer.from("synthetic-state-key-line-0207-aaaa").toString("base64"), Buffer.from("synthetic-plain-key-line-0208-bbbb").toString("base64")]) {
    assert.match(shown(value), /^\[hidden by GuardMe: /u, value);
  }
  for (const value of ["synthetic-open-Value-0203", "synthetic-mode-0206", "synthetic_user", "synthetic-web-container"]) assert.equal(shown(value), value);
});

test("terraform state T6: the condition keys, the lines of a policy and a fingerprint are public and stay visible", () => {
  const policy = JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Condition: { StringEquals: { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:sub": "repo:synthetic/project-0401:*" } } }] }, null, 2);
  const text = state([
    resource("aws_iam_policy_document", { json: policy, statement: [{ condition: [{ variable: "token.actions.githubusercontent.com:aud", values: ["sts.amazonaws.com"] }] }] }),
    resource("aws_iam_role", { assume_role_policy: policy }, [[attr("assume_role_policy")]]),
    resource("aws_iam_user_login_profile", { key_fingerprint: "0123abcd4567ef890123abcd4567ef8901234567", encrypted_password: "synthetic0402Encrypted+Password/AAAA==" }),
  ]);
  const shown = (value) => hideValues(value, read(text)).text;
  for (const value of ["sts.amazonaws.com", "repo:synthetic/project-0401:*", '"Version": "2012-10-17",', "0123abcd4567ef890123abcd4567ef8901234567"]) assert.equal(shown(value), value);
  assert.equal(shown(policy), mark("assume_role_policy"));
  assert.equal(shown("synthetic0402Encrypted+Password/AAAA=="), mark("encrypted_password"));
});

test("terraform state: colons and fingerprint suffixes are public, but a fingerprint prefix is not", () => {
  const text = state([resource("terraform_data", {
    "password:label": "synthetic-public-Value-0411",
    password_FINGERPRINT: "synthetic-public-Value-0412",
    fingerprint_password: "synthetic-secret-Value-0413",
  })]);
  assert.deepEqual(names(text), ["fingerprint_password"]);
});

test("terraform state T4: a text that is no state gives nothing, whatever its shape", () => {
  for (const text of ["", "{", "[]", "null", "{}", '{"outputs":[],"resources":{}}', '{"resources":[null,{"instances":[null,{"attributes":null,"sensitive_attributes":[null,[null],[{"type":"get_attr"}]]}]}]}', '{"outputs":{"a":null}}']) {
    assert.deepEqual(read(text), [], text);
  }
});

test("terraform state T5: the state files of the project count in each result, also in a backup, and a value of theirs is hidden from any tool", async () => {
  const project = outsideRoot("guardme-terraform-state-");
  const files = {
    ".git/HEAD": "ref: refs/heads/main\n",
    "infra/terraform.tfstate": state([DATABASE]),
    "infra/terraform.tfstate.backup": state([resource("aws_db_instance", { password: "synthetic-old-Password-0301" })]),
    "infra/terraform.tfstate.1790000000.backup": state([resource("aws_db_instance", { password: "synthetic-older-Password-0302" })]),
    "terraform.tfstate.d/dev/terraform.tfstate": state([resource("aws_db_instance", { password: "synthetic-workspace-Password-0303" })]),
    "docs/terraform.tfstate.md": state([resource("aws_db_instance", { password: "synthetic-notes-Password-0304" })]),
  };
  for (const [name, text] of Object.entries(files)) {
    await mkdir(dirname(join(project, name)), { recursive: true });
    await writeFile(join(project, name), text);
  }
  const labels = (await projectFileValues(project, {})).map(({ name, source }) => `${name} in ${source}`).sort();
  assert.deepEqual(labels, ["infra/terraform.tfstate", "infra/terraform.tfstate.1790000000.backup", "infra/terraform.tfstate.backup", "terraform.tfstate.d/dev/terraform.tfstate"].map((file) => `password in ${file}`));
  const hidden = async (text) => (await hideShownValues({ content: [{ type: "text", text }] }, { projectFolder: project, environment: {} }))?.content?.[0]?.text ?? text;
  assert.equal(await hidden(files["infra/terraform.tfstate"]), files["infra/terraform.tfstate"].replace("synthetic-db-Password-0002", mark("password", "infra/terraform.tfstate")));
  await writeFile(join(project, "infra", "terraform.tfstate"), state([resource("aws_db_instance", { password: "synthetic-new-Password-0305" })]));
  assert.equal(await hidden("password = \"synthetic-new-Password-0305\""), `password = "${mark("password", "infra/terraform.tfstate")}"`);
});

test("terraform state T7: each text in a marked map, list or block is found, and a region, a user name and a host in it stay visible", () => {
  const text = state([
    resource("kubernetes_secret", { data: { "app.conf": "synthetic-marked-Value-0501", username: "synthetic_user", region: "eu-central-1", stage: "AWSCURRENT", host: "db-0502.synthetic.example.test:5432", hook: "https://hooks.example.test/services/T0503/B0503/synthetic" } }, [[attr("data")]]),
    resource("terraform_data", { items: ["synthetic-marked-Value-0504"], blocks: [{ body: "synthetic-marked-Value-0505", inner: { text: "sYn0506" } }], open: { body: "synthetic-open-Value-0507" } }, [[attr("items")], [attr("blocks")]]),
    resource("terraform_data", { input: { value: { a: "synthetic-marked-Value-0508" }, type: ["object", { a: "string" }] } }, [[attr("input")]]),
    resource("terraform_data", { list: ["arn:aws:iam::000000000000:role/synthetic-0509", JSON.stringify({ Effect: "Allow", Sid: "synthetic-statement-0510" })] }, [[attr("list")]]),
  ], {
    database: { value: { entry: "synthetic-marked-Value-0511", more: ["synthetic-marked-Value-0512"], region: "eu-central-1" }, sensitive: true },
    open: { value: { entry: "synthetic-open-Value-0513" } },
  });
  const shown = (value) => hideValues(value, read(text)).text;
  for (const value of ["synthetic-marked-Value-0501", "https://hooks.example.test/services/T0503/B0503/synthetic", "synthetic-marked-Value-0504", "synthetic-marked-Value-0505", "synthetic-marked-Value-0508", "synthetic-marked-Value-0511", "synthetic-marked-Value-0512"]) {
    assert.match(shown(value), /^\[hidden by GuardMe: /u, value);
  }
  for (const value of ["synthetic_user", "eu-central-1", "AWSCURRENT", "db-0502.synthetic.example.test:5432", "synthetic-open-Value-0507", "arn:aws:iam::000000000000:role/synthetic-0509", "synthetic-statement-0510", "synthetic-open-Value-0513"]) {
    assert.equal(shown(value), value);
  }
});

test("terraform state T8: the credentials of a backend are found in the state file below .terraform, and the rest of that folder is not read", async () => {
  const project = outsideRoot("guardme-terraform-backend-");
  const backend = (type, config) => JSON.stringify({ version: 3, terraform_version: "1.14.5", backend: { type, config, hash: 601 } }, null, 2);
  const files = {
    ".git/HEAD": "ref: refs/heads/main\n",
    "infra/.terraform/terraform.tfstate": backend("s3", { bucket: "synthetic-bucket-0601", key: "prod/eu-west-1/app-0607/terraform.tfstate", workspace_key_prefix: "workspaces-0608-synthetic", region: "eu-central-1", access_key: "SYNTHETICKEYID000602", secret_key: "synthetic0603Secret/Access+KeyValue", token: null }),
    "db/.terraform/terraform.tfstate": backend("pg", { conn_str: "postgres://synthetic_user:synthetic-Pw-0604@db.example.test/state", schema_name: "synthetic_schema" }),
    "web/.terraform/terraform.tfstate": backend("http", { address: "https://state.example.test/synthetic", username: "synthetic_user", password: "synthetic-Pw-0605" }),
    "web/.terraform/modules/a/terraform.tfstate": state([resource("aws_db_instance", { password: "synthetic-module-Password-0606" })]),
  };
  for (const [name, text] of Object.entries(files)) {
    await mkdir(dirname(join(project, name)), { recursive: true });
    await writeFile(join(project, name), text);
  }
  await mkdir(join(project, "empty", ".terraform"), { recursive: true });
  const values = await projectFileValues(project, {});
  const shown = (value) => hideValues(value, values).text;
  assert.equal(shown("synthetic0603Secret/Access+KeyValue"), mark("secret_key", "infra/.terraform/terraform.tfstate"));
  assert.equal(shown("synthetic-Pw-0605"), mark("password", "web/.terraform/terraform.tfstate"));
  assert.doesNotMatch(shown(files["db/.terraform/terraform.tfstate"]), /synthetic-Pw-0604/u);
  for (const value of ["synthetic-bucket-0601", "prod/eu-west-1/app-0607/terraform.tfstate", "workspaces-0608-synthetic", "synthetic_schema", "https://state.example.test/synthetic", "synthetic-module-Password-0606"]) assert.equal(shown(value), value);
});

test("terraform state T9: a large state gives every secret value it holds", () => {
  const passwords = Array.from({ length: 3000 }, (_, index) => `synthetic-${index}-Password-0701`);
  const found = read(state(passwords.map((result) => resource("random_password", { result }))));
  assert.equal(new Set(found.map(({ forms }) => forms[0])).size, passwords.length);
});
