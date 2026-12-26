import assert from "node:assert/strict";
import { randomBytes, randomInt } from "node:crypto";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { hideShownValues } from "../src/events/register-redaction.ts";
import { hideApiKeys } from "../src/policy/api-keys.ts";
import { MAX_CONFIG_FILES, MAX_ENV_FILE_BYTES, projectFileValues } from "../src/policy/secret-files.ts";

const LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const pick = (from, length) => Array.from({ length }, () => from[randomInt(from.length)]).join("");
const random = (length) => `${pick(LETTERS, length - 6)}Q7w9Z2`;
const hex = (length) => `7f3a91c04e5b28d6${randomBytes(length).toString("hex")}`.slice(0, length);
// Join the start and the body here, so that no secret scanner takes this file for one that holds a key.
const KEYS = {
  "github-token": [["gh", "p_", random(36)], ["gh", "s_", random(36)], ["github", "_pat_", random(22), "_", random(59)]],
  "gitlab-token": [["gl", "pat-", random(20)]],
  "npm-token": [["np", "m_", random(36)]],
  "pypi-token": [["py", "pi-AgE", random(80)]],
  "docker-token": [["dckr", "_pat_", random(27)]],
  "slack-token": [["xo", "xb-", "81726354901-", random(24)], ["xa", "pp-1-A07QZ-", random(30)], ["hooks.slack", ".com/services/T07QZ8WK2/B05RT9YLM/", random(24)]],
  "stripe-key": [["s", "k_live_", random(24)], ["r", "k_live_", random(24)], ["wh", "sec_", random(32)]],
  "google-key": [["AI", "za", random(35)], ["GOC", "SPX-", random(28)]],
  "anthropic-key": [["s", "k-ant-api03-", random(93)]],
  "openai-key": [["s", "k-", random(48)], ["s", "k-proj-", random(120)], ["s", "k-or-v1-", hex(64)], ["s", "k-", hex(32)]],
  "huggingface-token": [["h", "f_", random(34)]],
  "sendgrid-key": [["S", "G.", random(22), ".", random(43)]],
  "digitalocean-token": [["do", "p_v1_", hex(64)]],
  "shopify-token": [["shp", "at_", hex(32)]],
  "vault-token": [["hv", "s.", random(90)]],
};
const everyKey = Object.entries(KEYS).flatMap(([name, keys]) => keys.map((parts) => [name, parts.join("")]));

const project = (t) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "guardme-api-keys-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, ".git"));
  const put = (path, text) => {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  };
  const shown = async (text) => (await hideShownValues({ content: [{ type: "text", text }] }, { projectFolder: root, environment: {} }))?.content?.[0]?.text ?? text;
  const names = async (environment = {}) => (await projectFileValues(root, environment)).map(({ name, source }) => `${name} in ${source}`).sort();
  return { root, put, shown, names };
};

test("api keys A1: a key with the known form of its service is replaced, wherever the text comes from", async () => {
  for (const [name, key] of everyKey) {
    const marker = `[hidden by GuardMe: ${name}]`;
    const ways = [(value) => value, (value) => `KEY="${value}"`, (value) => `src/a.ts:12:const key = '${value}';`, (value) => JSON.stringify(`a\n${value}\n`), (value) => `https://a.test/?next=x%3D${value}&b=1`, (value) => `+${value}`];
    for (const way of ways) assert.equal(hideApiKeys(way(key)).text, way(marker), `${name}: ${way("KEY")}`);
    const result = await hideShownValues({ content: [{ type: "text", text: key }], details: { output: key } }, { environment: {} });
    assert.deepEqual([result.content[0].text, result.details.output], [marker, marker], name);
  }
});

test("api keys A2: a placeholder, a name of a style and a public id stay as they are", () => {
  const texts = [
    `${"gh"}p_${"x".repeat(36)}`, "sk-your-api-key-goes-here-please", "sk-ant-...", "AIza...", "sk-circle-fade-dot-animation-spin", "risk-assessment-model-Version2-final-report",
    `${"gh"}p_1234567890abcdef1234567890abcdef1234`, "npm_config_registry_and_more_names", "npm_lifecycle_event", "hf_model_name_that_is_rather_long_too", "xoxb-your-token-goes-right-here", "0".repeat(64), "AKIAIOSFODNN7EXAMPLE",
    "d41d8cd98f00b204e9800998ecf8427e", "sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg==",
  ];
  for (const text of texts) assert.deepEqual(hideApiKeys(text), { text, names: [] }, text);
});

test("api keys A3: a long text is read in one pass", () => {
  const start = performance.now();
  for (const text of ["sk-".repeat(600_000), `xoxb-${"a".repeat(2_000_000)}`, `SG.${"a-".repeat(900_000)}`, "SG.aaaaaaaaaaaaaaaaaaaa".repeat(90_000), "ghp_a-".repeat(300_000)]) hideApiKeys(text);
  assert.ok(performance.now() - start < 5_000, `${Math.round(performance.now() - start)} ms`);
});

test("api keys A4: a secret of a config file is hidden in each format, and the other settings stay visible", async (t) => {
  const formats = {
    "config.json": (key, password) => JSON.stringify({ apiKey: key, port: 3000, db: { password, host: "db.internal" } }),
    "app.jsonc": (key, password) => `{\n  // the key\n  "apiKey": "${key}",\n  "db": { "password": "${password}" }\n}\n`,
    "app.yaml": (key, password) => `api:\n  key_id: 7\n  apiKey: ${key}\ndb: { password: ${password}, port: 1 }\n`,
    "docker-compose.yml": (key, password) => `services:\n  web:\n    environment:\n      - API_KEY=${key}\n      - DB_PASSWORD=${password}\n      - PORT=3000\n`,
    "k8s/deploy.yaml": (key, password) => `env:\n  - name: API_KEY\n    value: ${key}\n  - name: DB_PASSWORD\n    value: "${password}"\n`,
    "app.toml": (key, password) => `[api]\napi_key = "${key}"\n[db]\npassword = '${password}'\n`,
    "app.ini": (key, password) => `[api]\napi_key=${key}\npassword = ${password}\n`,
    "application.properties": (key, password) => `app.api-key=${key}\nspring.datasource.password=${password}\nserver.port=8080\n`,
    "prod.tfvars": (key, password) => `api_key = "${key}"\ndb_password = "${password}"\nregion = "eu-west-1"\n`,
    "web.config": (key, password) => `<add key="ApiKey" value="${key}" />\n<password>${password}</password>\n`,
    "src/config.js": (key, password) => `export default {\n  apiKey: '${key}',\n  db: { password: "${password}" },\n};\n`,
    "src/firebaseConfig.ts": (key, password) => `const firebase = { apiKey: "${key}", password: '${password}' };\n`,
    "src/env.ts": (key, password) => `export const API_KEY: string = "${key}";\nexport const PASSWORD = '${password}';\n`,
    "app/settings.py": (key, password) => `API_KEY = "${key}"\nDATABASES = {"default": {"PASSWORD": "${password}"}}\n`,
    "wp-config.php": (key, password) => `define( 'DB_PASSWORD', '${password}' );\n$apiKey = '${key}';\n`,
  };
  for (const [path, text] of Object.entries(formats)) {
    const { put, shown } = project(t);
    const [key, password] = [random(24), `Hunter-${random(8)}!`];
    const source = text(key, password);
    put(path, source);
    const seen = await shown(source);
    assert.ok(!seen.includes(key) && !seen.includes(password), `${path}: ${seen}`);
    assert.equal(seen.replace(/\[hidden by GuardMe: [^\]]+\]/u, key).replace(/\[hidden by GuardMe: [^\]]+\]/u, password).length, source.length, path);
    assert.match(await shown(`curl -H 'x-api-key: ${key}' https://a.test`), new RegExp(`x-api-key: \\[hidden by GuardMe: [\\w.-]+ in ${path.replaceAll(".", "\\.")}\\]'`, "u"), path);
  }
});

test("config redaction accepts quoted settings and trims XML element values", async (t) => {
  const { put, shown } = project(t);
  const [quoted, typed, xml] = [random(24), random(24), random(24)];
  put("src/settings.ts", `const config = { 'apiKey': \`${quoted}\` };\nconst PASSWORD: string = '${typed}';`);
  put("web.config", `<settings><password>\n   ${xml}\n  </password><port>8080</port></settings>`);
  const result = await shown(`${quoted} ${typed} ${xml} 8080`);
  assert.equal(result, "[hidden by GuardMe: apiKey in src/settings.ts] [hidden by GuardMe: PASSWORD in src/settings.ts] [hidden by GuardMe: password in web.config] 8080");
});

test("api keys A5: a login in an address and in a header of a config file is hidden", async (t) => {
  const { put, shown } = project(t);
  const [password, token] = [random(14), random(40)];
  put("config/production.json", JSON.stringify({ queue: `amqp://svc:${password}@mq.internal:5672`, DATABASE_URL: "postgres://localhost:5432/app" }));
  put(".mcp.json", JSON.stringify({ mcpServers: { a: { url: "https://mcp.test", headers: { Authorization: `Bearer ${token}` } } } }));
  assert.equal(await shown(`${password} ${token} postgres://localhost:5432/app`), "[hidden by GuardMe: password in config/production.json] [hidden by GuardMe: authorization in .mcp.json] postgres://localhost:5432/app");
});

test("api keys A6: a plain setting, a reference, a placeholder and a translation stay visible", async (t) => {
  const { put, shown, names } = project(t);
  put("config.json", JSON.stringify({
    apiKey: "${API_KEY}", password: "{{ db_password }}", secret: "your-secret-goes-here-123", token: "changeme-please-123", tokenLifetime: "3600000000", accessTokenTime: "15minutes99", passwordPolicy: "min-length-12-and-2-digits",
    secretName: "prod-db-credentials-7", s3EncryptionSecret: "/prod/app7/encryption-key", authHost: "auth-server-2:8443", tokenUrl: "https://login7.test/oauth/token", publicKey: random(40), allowedAuthProviders: "google,github,saml", keyPrefix: "app7:cache:sessions", primaryKey: "customerId",
  }));
  put("src/locales/en.json", JSON.stringify({ resetPassword: "Reset your password now", forgotPassword: "Forgot-password", "auth.token.title": "Token7 of the session", confirm_password: "Potrdi geslo2 še enkrat" }));
  put("tsconfig.json", JSON.stringify({ apiKey: random(24) }));
  put("src/settings.ts", "export const token = process.env.TOKEN ?? readToken('main');\nexport const checkPassword = (password) => password.trim();\n");
  assert.deepEqual(await names(), []);
  const text = "min-length-12-and-2-digits prod-db-credentials-7 /prod/app7/encryption-key";
  assert.equal(await shown(text), text);
});

test("api keys A7: a value of an example file stays visible, and a test file hides only a random key", async (t) => {
  const { root, put, names } = project(t);
  const [shared, own, inTest] = [`Local-${random(10)}`, random(24), random(24)];
  put("config.example.json", JSON.stringify({ password: shared, apiKey: "put-the-key-here-1" }));
  put("config.json", JSON.stringify({ password: shared, apiKey: own }));
  put("test/fixtures/users.json", JSON.stringify([{ password: "Password123!", token: inTest }]));
  assert.deepEqual(await names(), ["apiKey in config.json", "token in test/fixtures/users.json"]);
  rmSync(join(root, "config.example.json"));
  assert.deepEqual(await names(), ["apiKey in config.json", "password in config.json", "token in test/fixtures/users.json"]);
});

test("api keys A8: a changed file is read again, a declared name counts, and the limits hold", async (t) => {
  const { root, put, names, shown } = project(t);
  const [first, second] = [random(24), random(30)];
  put("config.json", JSON.stringify({ apiKey: first, license: "plan-gold-77" }));
  assert.ok(!(await shown(first)).includes(first));
  put("config.json", JSON.stringify({ apiKey: second, license: "plan-gold-77" }));
  assert.ok(!(await shown(second)).includes(second));
  assert.equal(await shown(first), first);
  assert.deepEqual(await names({ GUARDME_SECRET_VARIABLES: "license" }), ["apiKey in config.json", "license in config.json"]);
  put("big.json", JSON.stringify({ apiKey: random(24), more: "#".repeat(MAX_ENV_FILE_BYTES) }));
  put("node_modules/a/config.json", JSON.stringify({ apiKey: random(24) }));
  assert.deepEqual(await names(), ["apiKey in config.json"]);
  rmSync(join(root, "big.json"));
  for (let index = 0; index < MAX_CONFIG_FILES + 5; index += 1) {
    put(`below/n${index}.json`, JSON.stringify({ apiKey: `Zqv9R7uG5bL3mN8hJ${index}` }));
  }
  assert.equal((await projectFileValues(root, {})).length, MAX_CONFIG_FILES);
  assert.ok(!(await shown(second)).includes(second));
});

test("api keys A9: a write that would put the marker over a key is refused, other changes run", async (t) => {
  const { root, put, shown } = project(t);
  const [key, token] = [random(24), KEYS["github-token"][0].join("")];
  put("config.json", JSON.stringify({ apiKey: key, port: 3000 }));
  put("src/client.mjs", `const token = "${token}";\nexport const PORT = 1;\n`);
  const ctx = { cwd: root, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: join(root, "home"), environment: {} });
  t.after(() => stopGuardMeSession(ctx));
  const call = (toolName, input) => evaluateGuardedToolCall({ toolName, toolCallId: "call", input }, ctx);
  const isRefused = /stands for a value that GuardMe hides/u;
  assert.match((await call("write", { path: "config.json", content: await shown(JSON.stringify({ apiKey: key, port: 4000 })) }))?.reason ?? "", isRefused);
  assert.match((await call("write", { path: "src/client.mjs", content: await shown(`const token = "${token}";\n`) }))?.reason ?? "", isRefused);
  assert.equal(await call("edit", { path: "config.json", edits: [{ oldText: '"port":3000', newText: '"port":4000' }] }), undefined);
  for (const command of ["cat config.json", "node src/client.mjs", "jq .port config.json", "git diff config.json"]) assert.equal(await call("bash", { command }), undefined, command);
});
