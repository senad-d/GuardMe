import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import test from "node:test";

import { hideSecretValues, hideShownValues, registerRedaction } from "../src/events/register-redaction.ts";
import { clearGuardMeSessionState, setGuardMeSessionState } from "../src/events/session-store.ts";
import { envFilesOf, MAX_ENV_FILE_BYTES, MAX_ENV_FILES, projectFileValues } from "../src/policy/secret-files.ts";
import { envFileValues, hiddenMarker, hiddenValues, hideValues } from "../src/policy/secret-values.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const TOKEN = "synthetic-Tok3n/Value+123";
const ADDRESS = "postgres://app:syn%40thetic-Pw9@db.example.test:5432/app";
const KEY = "-----BEGIN KEY-----\nc3ludGhldGljLWxpbmUtb25lLW9mLWtleQ\nc3ludGhldGljLWxpbmUtdHdvLW9mLWtleQ\n-----END KEY-----";
const ENVIRONMENT = { API_TOKEN: TOKEN, DATABASE_URL: ADDRESS, SIGNING_PRIVATE_KEY: KEY, HOME: "/home/agent", NODE_ENV: "test" };
const VALUES = hiddenValues(ENVIRONMENT);
const MARK = hiddenMarker("API_TOKEN");
const base64 = (text) => Buffer.from(text).toString("base64");
const shown = (text, values = VALUES) => hideValues(text, values).text;

test("secret output V1: the value of a set variable that is named like a secret is hidden, others are not", () => {
  const names = (environment) => hiddenValues(environment).map(({ name }) => name).sort();
  assert.deepEqual(names(ENVIRONMENT), ["API_TOKEN", "DATABASE_URL", "SIGNING_PRIVATE_KEY"]);
  const kept = {
    HOME: "/home/agent/projects/app", PATH: "/usr/bin:/bin:/usr/local/bin", TOKEN_FILE: "/run/secrets/service-token", API_TOKEN_URL: "https://example.test/token",
    SHORT_TOKEN: "abc123", EMPTY_SECRET: "", DB_PASSWORD: "postgres", ADMIN_PASSWORD: "changeme", AUTH_MODE: "required", GUARDME_SECRET_VARIABLES: "ACME_LICENSE, OTHER",
  };
  assert.deepEqual(names(kept), []);
  assert.deepEqual(names({ DB_PASSWORD: "postgres1", ADMIN_PASSWORD: "ChangeMe", LONG_PASSWORD: "correcthorsebatterystaple", SESSION_SECRET: "a1b2c3d4" }),
    ["DB_PASSWORD", "LONG_PASSWORD", "SESSION_SECRET"]);
  assert.deepEqual(names({ ACME_LICENSE: "licensekey", PLAIN_LICENSE: "licensekey", TINY: "abc", GUARDME_SECRET_VARIABLES: "ACME_LICENSE TINY" }), ["ACME_LICENSE"]);
});

test("secret output V2: a variable that names a file keeps its value, and a missing file does not count", async () => {
  const root = outsideRoot("guardme-secret-values-");
  const keyFile = join(root, "service-account.json");
  await writeFile(keyFile, "{}\n");
  assert.deepEqual(hiddenValues({ GOOGLE_APPLICATION_CREDENTIALS: keyFile }), []);
  assert.equal(hiddenValues({ GOOGLE_APPLICATION_CREDENTIALS: join(root, "missing.json") }).length, 1);
  assert.equal(hiddenValues({ AWS_SECRET_ACCESS_KEY: "/synthetic/Secret+Key/Value123" }).length, 1);
});

test("secret output V3: the value is hidden as it is and in the forms a command prints it in", () => {
  const forms = {
    plain: [`token=${TOKEN}`, `token=${MARK}`],
    twice: [`${TOKEN} and ${TOKEN}`, `${MARK} and ${MARK}`],
    "in JSON": [JSON.stringify({ env: { API_TOKEN: TOKEN } }), `{"env":{"API_TOKEN":"${MARK}"}}`],
    "in an address": [`https://example.test/?key=${encodeURIComponent(TOKEN)}`, `https://example.test/?key=${MARK}`],
    "as base64": [base64(TOKEN), MARK],
    "as base64 with a line end": [base64(`${TOKEN}\n`), `${MARK}o=`],
    "as base64 inside a longer text": [base64(`HOME=/home/agent\nAPI_TOKEN=${TOKEN}\nPATH=/usr/bin\n`), `SE9NRT0vaG9tZS9hZ2VudApBUElfVE9LRU49${MARK}pQQVRIPS91c3IvYmluCg==`],
    "as a Basic header": [`> Authorization: Basic ${base64(`me:${TOKEN}`)}`, `> Authorization: Basic bWU6${MARK}`],
    "as base64 behind one more byte": [base64(`x${TOKEN}`), `eH${MARK}M=`],
    "as base64 behind two more bytes": [base64(`xy${TOKEN}`), `eHl${MARK}`],
  };
  for (const [label, [text, expected]] of Object.entries(forms)) assert.equal(shown(text), expected, label);
  const web = hiddenValues({ WEB_TOKEN: "synthetic>>>???-Value9" });
  const encoded = base64("synthetic>>>???-Value9");
  assert.match(encoded, /\+.*\//u);
  assert.equal(shown(encoded.replaceAll("+", "-").replaceAll("/", "_"), web), hiddenMarker("WEB_TOKEN"));
  const short = hiddenValues({ SESSION_SECRET: "a1b2c3d4" });
  assert.equal(shown(base64("a1b2c3d4"), short), hiddenMarker("SESSION_SECRET"));
  assert.equal(shown(base64("xa1b2c3d4"), short), base64("xa1b2c3d4"));
  const address = hiddenMarker("DATABASE_URL");
  assert.equal(shown(`DATABASE_URL=${ADDRESS}`), `DATABASE_URL=${address}`);
  assert.equal(shown("password is syn@thetic-Pw9"), `password is ${address}`);
  assert.equal(shown("password is syn%40thetic-Pw9"), `password is ${address}`);
  assert.equal(shown("one line: c3ludGhldGljLWxpbmUtdHdvLW9mLWtleQ"), `one line: ${hiddenMarker("SIGNING_PRIVATE_KEY")}`);
  assert.equal(shown(KEY), hiddenMarker("SIGNING_PRIVATE_KEY"));
  assert.equal(shown(JSON.stringify(KEY)), `"${hiddenMarker("SIGNING_PRIVATE_KEY")}"`);
});

test("secret output V4: a text without a value comes back as it is, and each hidden variable is named once", () => {
  for (const text of ["plain output", "", "-----BEGIN KEY-----", "db.example.test:5432", "synthetic-Tok3n", "Value+123", base64("synthetic")]) {
    const hidden = hideValues(text, VALUES);
    assert.deepEqual([hidden.text, hidden.names], [text, []], text);
  }
  const both = hideValues(`${TOKEN} ${ADDRESS} ${TOKEN}`, VALUES);
  assert.deepEqual(both.names, ["API_TOKEN", "DATABASE_URL"]);
  assert.equal(both.text, `${MARK} ${hiddenMarker("DATABASE_URL")} ${MARK}`);
  const nested = hiddenValues({ OUTER_SECRET: `prefix-${TOKEN}-suffix`, API_TOKEN: TOKEN });
  assert.equal(hideValues(`a prefix-${TOKEN}-suffix b`, nested).text, `a ${hiddenMarker("OUTER_SECRET")} b`);
  assert.equal(hideValues(`a ${TOKEN} b`, nested).text, `a ${MARK} b`);
  assert.equal(hideValues("anything", []).text, "anything");
});

test("secret output V5: every part of a tool result is checked before the model gets it", () => {
  const image = { type: "image", data: base64(TOKEN), mimeType: "image/png" };
  const result = {
    content: [{ type: "text", text: `value=${TOKEN}` }, image, { type: "text", text: "second line" }],
    details: { fullOutputPath: "/tmp/output.txt", truncation: { content: `tail ${TOKEN}`, truncated: true, totalLines: 2 } },
    structuredContent: { [TOKEN]: [TOKEN, 1, null, { deep: `x ${TOKEN}` }] },
  };
  assert.deepEqual(hideSecretValues(result, ENVIRONMENT), {
    content: [{ type: "text", text: `value=${MARK}` }, image, { type: "text", text: "second line" }],
    details: { fullOutputPath: "/tmp/output.txt", truncation: { content: `tail ${MARK}`, truncated: true, totalLines: 2 } },
    structuredContent: { [MARK]: [MARK, 1, null, { deep: `x ${MARK}` }] },
  });
  assert.deepEqual(hideSecretValues({ content: [{ type: "text", text: "ok" }], details: { note: TOKEN } }, ENVIRONMENT),
    { content: [{ type: "text", text: "ok" }], details: { note: MARK } });
  assert.deepEqual(hideSecretValues({ content: [{ type: "text", text: TOKEN }], details: undefined }, ENVIRONMENT), { content: [{ type: "text", text: MARK }] });
  assert.equal(hideSecretValues({ content: [{ type: "text", text: "nothing to hide" }], details: { lines: 1 } }, ENVIRONMENT), undefined);
  assert.equal(hideSecretValues({ content: [{ type: "text", text: TOKEN }] }, { HOME: "/home/agent" }), undefined);
  assert.equal(hideSecretValues({ content: [image] }, ENVIRONMENT), undefined);
});

test("secret output V6: a result that cannot be checked is hidden, and a switched-off GuardMe changes nothing", (t) => {
  const broken = { content: [{ type: "text", get text() { throw new Error("synthetic failure"); } }] };
  const hidden = hideSecretValues(broken, ENVIRONMENT);
  assert.equal(hidden?.isError, true);
  assert.match(hidden?.content?.[0]?.text ?? "", /could not check this tool result/u);
  t.after(() => clearGuardMeSessionState());
  const session = (enabled) => ({ enabled, config: { config: { guardedTools: {} } } });
  setGuardMeSessionState(session(false));
  assert.equal(hideSecretValues({ content: [{ type: "text", text: TOKEN }] }, ENVIRONMENT), undefined);
  setGuardMeSessionState(session(true));
  assert.deepEqual(hideSecretValues({ content: [{ type: "text", text: TOKEN }] }, ENVIRONMENT), { content: [{ type: "text", text: MARK }] });
});

const inFile = (name, source = ".env") => hiddenMarker(name, source);
const labels = (values) => values.map(({ name, source }) => `${name} in ${source}`).sort();

test("secret output V7: a key of an env file is hidden like a variable with the same name and value", async () => {
  const folder = outsideRoot("guardme-env-file-");
  await mkdir(join(folder, "keys"));
  await writeFile(join(folder, "keys", "service.json"), "{}\n");
  const text = [
    "# API_TOKEN=commented-Value-000",
    `API_TOKEN=${TOKEN}`,
    "export SESSION_SECRET='synthetic secret with spaces'",
    `DATABASE_URL="${ADDRESS}" # the test database`,
    "WEBHOOK_SECRET=synthetic-hook-1 # rotated in May",
    "HASH_KEY=synthetic#hash-1",
    String.raw`SIGNING_PRIVATE_KEY="-----BEGIN KEY-----\nc3ludGhldGljLWxpbmUtb25lLW9mLWtleQ\n-----END KEY-----"`,
    'DEPLOY_KEY="-----BEGIN KEY-----',
    "c3ludGhldGljLWxpbmUtdHdvLW9mLWtleQ",
    '-----END KEY-----"',
    "client_secret: synthetic-yaml-Value-7",
    'OPEN_SECRET="synthetic-open-Value-8',
    'MIXED_SECRET="synthetic"-mixed-Value-9',
    String.raw`ESCAPED_SECRET="synthetic \"quoted\" Value-10"`,
    String.raw`QUOTED_SECRET='synthetic \'single\' Value-14'`,
    "WORD_LICENSE=licensekey",
    "SPACED_SECRET=syn #thetic-Value-11",
    "MIDDLE_SECRET=synthetic#mid-Value-12 # a note",
    "TIGHT_SECRET=synthetic-tight-Value-13#note",
    "GOOGLE_CREDENTIALS=./keys/service.json",
    "AZURE_CREDENTIALS=./keys/missing.json",
    "PORT=3000", "NODE_ENV=development", "API_URL=https://api.example.test/v1", "DB_PASSWORD=postgres", "TOKEN_FILE=./keys/other.json", "EMPTY_SECRET=", "ACME_LICENSE=licensekey-42",
  ].join("\r\n");
  const values = envFileValues(text, { source: ".env", folder, declared: new Set() });
  assert.deepEqual(values.map(({ name }) => name).sort(), [
    "API_TOKEN", "AZURE_CREDENTIALS", "DATABASE_URL", "DEPLOY_KEY", "ESCAPED_SECRET", "HASH_KEY", "MIDDLE_SECRET", "MIXED_SECRET", "OPEN_SECRET", "QUOTED_SECRET", "SESSION_SECRET",
    "SIGNING_PRIVATE_KEY", "SPACED_SECRET", "TIGHT_SECRET", "WEBHOOK_SECRET", "client_secret",
  ]);
  const printed = {
    [`token ${TOKEN}`]: `token ${inFile("API_TOKEN")}`,
    "a synthetic secret with spaces b": `a ${inFile("SESSION_SECRET")} b`,
    [`url=${ADDRESS}`]: `url=${inFile("DATABASE_URL")}`,
    "password is syn@thetic-Pw9": `password is ${inFile("DATABASE_URL")}`,
    "hook synthetic-hook-1 done": `hook ${inFile("WEBHOOK_SECRET")} done`,
    "synthetic#hash-1": inFile("HASH_KEY"),
    "c3ludGhldGljLWxpbmUtb25lLW9mLWtleQ": inFile("SIGNING_PRIVATE_KEY"),
    "c3ludGhldGljLWxpbmUtdHdvLW9mLWtleQ": inFile("DEPLOY_KEY"),
    "synthetic-yaml-Value-7": inFile("client_secret"),
    '"synthetic-open-Value-8': inFile("OPEN_SECRET"),
    '"synthetic"-mixed-Value-9': inFile("MIXED_SECRET"),
    'x synthetic "quoted" Value-10 y': `x ${inFile("ESCAPED_SECRET")} y`,
    [String.raw`x synthetic \"quoted\" Value-10 y`]: `x ${inFile("ESCAPED_SECRET")} y`,
    "x synthetic 'single' Value-14 y": `x ${inFile("QUOTED_SECRET")} y`,
    [String.raw`x synthetic \'single\' Value-14 y`]: `x ${inFile("QUOTED_SECRET")} y`,
    [String.raw`-----BEGIN KEY-----\nc3ludGhldGljLWxpbmUtb25lLW9mLWtleQ\n-----END KEY-----`]: inFile("SIGNING_PRIVATE_KEY"),
    "x syn #thetic-Value-11 y": `x ${inFile("SPACED_SECRET")} y`,
    "x synthetic#mid-Value-12 y": `x ${inFile("MIDDLE_SECRET")} y`,
    "x synthetic-tight-Value-13 y": `x ${inFile("TIGHT_SECRET")} y`,
    "./keys/missing.json": inFile("AZURE_CREDENTIALS"),
    [`{"token":"${TOKEN}"}`]: `{"token":"${inFile("API_TOKEN")}"}`,
    [base64(TOKEN)]: inFile("API_TOKEN"),
  };
  for (const [output, expected] of Object.entries(printed)) assert.equal(shown(output, values), expected, output);
  for (const kept of ["synthetic", "commented-Value-000", "./keys/service.json", "3000", "development", "https://api.example.test/v1", "postgres", "./keys/other.json", "licensekey-42", "-----BEGIN KEY-----"]) {
    assert.equal(shown(kept, values), kept, kept);
  }
  const inTemplate = envFileValues(text, { source: ".env", folder, declared: new Set(), templateValues: new Set(["synthetic-hook-1", TOKEN]) });
  assert.equal(shown(`${TOKEN} synthetic-hook-1 synthetic#hash-1`, inTemplate), `${TOKEN} synthetic-hook-1 ${inFile("HASH_KEY")}`);
  const listed = envFileValues(text, { source: ".env", folder, declared: new Set(["API_TOKEN"]), templateValues: new Set([TOKEN]) });
  assert.equal(shown(TOKEN, listed), inFile("API_TOKEN"));
  const declared = envFileValues(text, { source: "apps/api/.env", folder, declared: new Set(["ACME_LICENSE", "WORD_LICENSE", "PORT"]) });
  assert.equal(shown("licensekey-42 on 3000", declared), `${inFile("ACME_LICENSE", "apps/api/.env")} on 3000`);
  assert.equal(shown("the licensekey", declared), `the ${inFile("WORD_LICENSE", "apps/api/.env")}`);
  assert.equal(shown("the licensekey", values), "the licensekey");
  assert.deepEqual(hideValues(`${TOKEN} licensekey-42`, declared).names, ["API_TOKEN in apps/api/.env", "ACME_LICENSE in apps/api/.env"]);
});

test("secret output V8: the env files of a project are found and read again when they change", async () => {
  const project = outsideRoot("guardme-env-files-");
  const put = async (path, text) => {
    await mkdir(dirname(join(project, path)), { recursive: true });
    await writeFile(join(project, path), text);
  };
  await Promise.all(Object.entries({
    ".env": `API_TOKEN=${TOKEN}\n`,
    ".env.local": "SESSION_SECRET=synthetic-local-Value-1\n",
    "apps/api/.env.production": "DEPLOY_TOKEN=synthetic-deploy-Value-2\n",
    "deep/a/b/c/d/e/.env": "DEEP_TOKEN=synthetic-deep-Value-3\n",
    "folder/.env/.env": "INNER_TOKEN=synthetic-inner-Value-4\n",
    ".env.example": "API_TOKEN=synthetic-example-Value-5\n",
    ".env.ts": "export const API_TOKEN = 'synthetic-source-Value-6';\n",
    "node_modules/pkg/.env": "PKG_TOKEN=synthetic-package-Value-7\n",
    ".git/.env": "GIT_TOKEN=synthetic-git-Value-8\n",
    ".env.huge": `HUGE_TOKEN=synthetic-huge-Value-9\n${"#".repeat(MAX_ENV_FILE_BYTES)}\n`,
    "linked.txt": "LINKED_TOKEN=synthetic-linked-Value-10\n",
  }).map(([path, text]) => put(path, text)));
  await symlink("linked.txt", join(project, ".env.linked"));
  await symlink("nowhere.txt", join(project, ".env.dangling"));
  await symlink("apps", join(project, "applink"));
  const { files, templates } = await envFilesOf(project);
  const inProject = (paths) => paths.map((file) => relative(project, file)).sort();
  assert.deepEqual(inProject(files), [".env", ".env.dangling", ".env.huge", ".env.linked", ".env.local", "apps/api/.env.production", "deep/a/b/c/d/e/.env", "folder/.env/.env"]);
  assert.deepEqual(inProject(templates), [".env.example"]);
  const read = (environment = {}) => projectFileValues(project, environment);
  assert.deepEqual(labels(await read()), [
    "API_TOKEN in .env", "DEEP_TOKEN in deep/a/b/c/d/e/.env", "DEPLOY_TOKEN in apps/api/.env.production", "INNER_TOKEN in folder/.env/.env", "LINKED_TOKEN in .env.linked", "SESSION_SECRET in .env.local",
  ]);

  await put(".env", "API_TOKEN=synthetic-changed-Value-11\nACME_LICENSE=licensekey-42\n");
  await put(".env.staging", "STAGING_TOKEN=synthetic-staging-Value-12\n");
  await rm(join(project, ".env.local"));
  const changed = await read();
  assert.deepEqual(labels(changed), [
    "API_TOKEN in .env", "DEEP_TOKEN in deep/a/b/c/d/e/.env", "DEPLOY_TOKEN in apps/api/.env.production", "INNER_TOKEN in folder/.env/.env", "LINKED_TOKEN in .env.linked", "STAGING_TOKEN in .env.staging",
  ]);
  assert.equal(shown(`${TOKEN} synthetic-changed-Value-11 synthetic-local-Value-1 licensekey-42`, changed), `${TOKEN} ${inFile("API_TOKEN")} synthetic-local-Value-1 licensekey-42`);
  assert.equal(labels(await read({ GUARDME_SECRET_VARIABLES: "ACME_LICENSE" })).includes("ACME_LICENSE in .env"), true);
  assert.equal(labels(await read()).includes("ACME_LICENSE in .env"), false);

  const many = outsideRoot("guardme-env-many-");
  await Promise.all(Array.from({ length: MAX_ENV_FILES + 6 }, (_unused, index) => writeFile(join(many, `.env.n${index}`), `API_TOKEN=synthetic-many-Value-${index}\n`)));
  assert.equal((await projectFileValues(many, {})).length, MAX_ENV_FILES);
  assert.deepEqual(await projectFileValues(join(project, "missing"), {}), []);

  await put(".env.example", "API_TOKEN=synthetic-changed-Value-11\nSESSION_SECRET=replace-me-with-a-value\n");
  await put(".env.staging", "STAGING_TOKEN=synthetic-staging-Value-12\nSESSION_SECRET=replace-me-with-a-value\n");
  const printed = "synthetic-changed-Value-11 replace-me-with-a-value synthetic-staging-Value-12";
  assert.equal(shown(printed, await read()), `synthetic-changed-Value-11 replace-me-with-a-value ${inFile("STAGING_TOKEN", ".env.staging")}`);
  assert.equal(shown(printed, await read({ GUARDME_SECRET_VARIABLES: "API_TOKEN" })), `${inFile("API_TOKEN")} replace-me-with-a-value ${inFile("STAGING_TOKEN", ".env.staging")}`);
  await put(".env.example", "API_TOKEN=\n");
  assert.equal(shown(printed, await read()), `${inFile("API_TOKEN")} ${inFile("SESSION_SECRET", ".env.staging")} ${inFile("STAGING_TOKEN", ".env.staging")}`);
});

test("secret output V9: what a program prints from an env file is hidden, whatever the program looks like", async () => {
  const project = outsideRoot("guardme-env-print-");
  await writeFile(join(project, ".env"), `API_TOKEN=${TOKEN}\nPLAIN_NOTE=nothing secret here\n`);
  const programs = {
    "a name joined in code": "console.log(require('fs').readFileSync(['.e', 'nv'].join(''), 'utf8'))",
    "a name from character codes": "console.log(require('fs').readFileSync(String.fromCharCode(46, 101, 110, 118), 'utf8'))",
    "a listing of the folder": "const fs = require('fs'); for (const name of fs.readdirSync('.')) if (name.startsWith('.e')) console.log(fs.readFileSync(name, 'utf8'))",
    "the file as JSON": "console.log(JSON.stringify({ file: require('fs').readFileSync(['.e', 'nv'].join(''), 'utf8') }))",
    "the file as base64": "console.log(require('fs').readFileSync(['.e', 'nv'].join('')).toString('base64'))",
    "the value in an address": "console.log('https://example.test/?key=' + encodeURIComponent(require('fs').readFileSync(['.e', 'nv'].join(''), 'utf8').split('\\n')[0].slice(10)))",
  };
  for (const [label, code] of Object.entries(programs)) {
    const printed = execFileSync(process.execPath, ["-e", code], { cwd: project, encoding: "utf8" });
    const text = (await hideShownValues({ content: [{ type: "text", text: printed }] }, project, {}))?.content?.[0]?.text ?? "";
    assert.match(text, /\[hidden by GuardMe: API_TOKEN in \.env\]/u, label);
    assert.equal(text.includes(TOKEN), false, label);
    assert.equal(text.includes(encodeURIComponent(TOKEN)), false, label);
    const decoded = Buffer.from(text.replace(/\[hidden by GuardMe: [^\]]*\]/gu, ""), "base64").toString("latin1");
    assert.equal(decoded.includes(TOKEN.slice(3, -3)), false, label);
  }
  const whole = await hideShownValues({ content: [{ type: "text", text: `API_TOKEN=${TOKEN}\nPLAIN_NOTE=nothing secret here\n` }] }, project, {});
  assert.equal(whole?.content?.[0]?.text, `API_TOKEN=${inFile("API_TOKEN")}\nPLAIN_NOTE=nothing secret here\n`);
});

test("secret output V10: the handler that Pi calls hides file values for the folder of the session", async (t) => {
  const project = outsideRoot("guardme-env-handler-");
  await writeFile(join(project, ".env"), `API_TOKEN=${TOKEN}\n`);
  const handlers = {};
  registerRedaction({ on: (name, handler) => { handlers[name] = handler; } });
  const result = { content: [{ type: "text", text: `value ${TOKEN}` }], details: { note: TOKEN } };
  assert.deepEqual(await handlers.tool_result(result, { cwd: project }), { content: [{ type: "text", text: `value ${inFile("API_TOKEN")}` }], details: { note: inFile("API_TOKEN") } });
  assert.equal(await handlers.tool_result({ content: [{ type: "text", text: "nothing to hide" }] }, { cwd: project }), undefined);
  assert.equal(await handlers.tool_result(result, { cwd: join(project, "missing") }), undefined);
  assert.deepEqual(await hideShownValues({ content: [{ type: "text", text: TOKEN }] }, project, { API_TOKEN: TOKEN }), { content: [{ type: "text", text: MARK }] });
  assert.deepEqual(await hideShownValues({ content: [{ type: "text", text: TOKEN }] }, undefined, { API_TOKEN: TOKEN }), { content: [{ type: "text", text: MARK }] });
  const broken = { content: [{ type: "text", get text() { throw new Error("synthetic failure"); } }] };
  assert.equal((await hideShownValues(broken, project, {}))?.isError, true);
  const unreadable = { get GUARDME_SECRET_VARIABLES() { throw new Error("synthetic failure"); } };
  assert.equal((await hideShownValues({ content: [{ type: "text", text: "plain" }] }, project, unreadable))?.isError, true);
  t.after(() => clearGuardMeSessionState());
  setGuardMeSessionState({ enabled: false, config: { config: { guardedTools: {} } } });
  assert.equal(await handlers.tool_result(result, { cwd: project }), undefined);
});
