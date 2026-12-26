import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import test from "node:test";

import { noteEnvironmentListing, withCallFacts } from "../src/events/call-facts.ts";
import { markEnvironmentListing, takeEnvironmentListing } from "../src/events/environment-listings.ts";
import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { hideSecretValues, hideShownValues, registerRedaction } from "../src/events/register-redaction.ts";
import { clearGuardMeSessionState, setGuardMeSessionState } from "../src/events/session-store.ts";
import { envFilesOf, MAX_ENV_FILE_BYTES, MAX_ENV_FILES, projectFileValues } from "../src/policy/secret-files.ts";
import { envFileTexts, envFileValues, hiddenMarker, hiddenValues, hideValues, storeFileValues } from "../src/policy/secret-values.ts";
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

test("XML credential stores hide padded values without treating variable references as values", () => {
  const source = "settings.xml";
  const text = `<settings><password>\n  ${TOKEN}  \n</password><password>\n  \${OTHER_TOKEN}  \n</password></settings>`;
  const values = storeFileValues(text, { source, folder: "/synthetic/missing" });
  assert.deepEqual(values.map(({ name }) => name), ["password"]);
  assert.equal(shown(text, values), text.replace(TOKEN, hiddenMarker("password", source)));
});

test("environment listings hide URL passwords even under normally harmless variable names", () => {
  const environment = { PI_ENDPOINT: "https://agent:synthetic-Pw-123@example.test", PI_PUBLIC_ENDPOINT: "https://example.test/" };
  const values = hiddenValues(environment, { everyValue: true });
  assert.deepEqual(values.map(({ name }) => name), ["PI_ENDPOINT"]);
  assert.equal(shown("password: synthetic-Pw-123", values), `password: ${hiddenMarker("PI_ENDPOINT")}`);
});

test("secret output V1b: the name of a git setting stays visible, also in a listing, and a login in it is hidden", () => {
  const login = "url.https://agent:synthetic-Pw-123@example.test/.insteadOf";
  const token = "url.https://synthetic-Token-123@example.test/.insteadOf";
  const environment = { GIT_CONFIG_KEY_0: "core.hooksPath", GIT_CONFIG_KEY_1: login, GIT_CONFIG_KEY_2: token, GIT_CONFIG_KEY_10: "http.https://github.com/.extraheader" };
  for (const everyValue of [false, true]) {
    assert.deepEqual(hiddenValues(environment, { everyValue }).map(({ name }) => name), ["GIT_CONFIG_KEY_1", "GIT_CONFIG_KEY_2"]);
  }
  const declared = { GIT_CONFIG_KEY_0: "core.hooksPath", GUARDME_SECRET_VARIABLES: "GIT_CONFIG_KEY_0" };
  assert.deepEqual(hiddenValues(declared).map(({ name }) => name), ["GIT_CONFIG_KEY_0"]);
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
  const quoted = hiddenValues({ SHELL_FORM_TOKEN: "syn$the`tic\"va\\lue'x-y!z", LINES_FORM_TOKEN: "first-synthetic-line'q\nsecond-synthetic-line\tend" });
  const [shellMark, linesMark] = [hiddenMarker("SHELL_FORM_TOKEN"), hiddenMarker("LINES_FORM_TOKEN")];
  const inJson = hiddenValues({ JSON_FORM_TOKEN: 'syn"thetic-line-one\nsyn"thetic-line-two' });
  assert.equal(shown(JSON.stringify({ value: 'syn"thetic-line-one\nsyn"thetic-line-two' }), inJson), `{"value":"${hiddenMarker("JSON_FORM_TOKEN")}"}`);
  const printedByShell = {
    "declare -x SHELL_FORM_TOKEN=\"syn\\$the\\`tic\\\"va\\\\lue'x-y!z\"": `declare -x SHELL_FORM_TOKEN="${shellMark}"`,
    "SHELL_FORM_TOKEN='syn$the`tic\"va\\lue'\\''x-y!z'": `SHELL_FORM_TOKEN='${shellMark}'`,
    "export SHELL_FORM_TOKEN='syn$the`tic\"va\\lue'\"'\"'x-y!z'": `export SHELL_FORM_TOKEN='${shellMark}'`,
    "LINES_FORM_TOKEN=$'first-synthetic-line\\'q\\nsecond-synthetic-line\\tend'": `LINES_FORM_TOKEN=$'${linesMark}'`,
  };
  for (const [text, expected] of Object.entries(printedByShell)) assert.equal(shown(text, quoted), expected, text);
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
  assert.deepEqual(hideSecretValues({ ...broken, details: { diff: `+${TOKEN}` } }, ENVIRONMENT)?.details, {});
  t.after(() => clearGuardMeSessionState());
  const session = (enabled) => ({ enabled, config: { config: { guardedTools: {} } } });
  setGuardMeSessionState(session(false));
  assert.equal(hideSecretValues({ content: [{ type: "text", text: TOKEN }] }, ENVIRONMENT), undefined);
  setGuardMeSessionState(session(true));
  assert.deepEqual(hideSecretValues({ content: [{ type: "text", text: TOKEN }] }, ENVIRONMENT), { content: [{ type: "text", text: MARK }] });
});

test("unquoted env values keep all comment interpretations without crossing line separators", () => {
  const prefix = "synthetic-first # kept\u2028synthetic-second";
  assert.deepEqual(envFileTexts(`API_TOKEN=${prefix}#literal # comment`), [
    `${prefix}#literal # comment`, `${prefix}#literal`, prefix,
  ]);
  assert.deepEqual(envFileTexts("OTHER_TOKEN=synthetic-value\u2029# comment"), [
    "synthetic-value\u2029# comment", "synthetic-value",
  ]);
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
    String.raw`BOTH_QUOTES_SECRET='synthetic \"double\" \'single\' Value-15'`,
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
    "API_TOKEN", "AZURE_CREDENTIALS", "BOTH_QUOTES_SECRET", "DATABASE_URL", "DEPLOY_KEY", "ESCAPED_SECRET", "HASH_KEY", "MIDDLE_SECRET", "MIXED_SECRET", "OPEN_SECRET", "QUOTED_SECRET", "SESSION_SECRET",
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
    [String.raw`x synthetic \"double\" \'single\' Value-15 y`]: `x ${inFile("BOTH_QUOTES_SECRET")} y`,
    "x synthetic \"double\" 'single' Value-15 y": `x ${inFile("BOTH_QUOTES_SECRET")} y`,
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
    "API_TOKEN in .env", "API_TOKEN in .env.ts", "DEEP_TOKEN in deep/a/b/c/d/e/.env", "DEPLOY_TOKEN in apps/api/.env.production", "INNER_TOKEN in folder/.env/.env", "LINKED_TOKEN in .env.linked", "SESSION_SECRET in .env.local",
  ]);

  await put(".env", "API_TOKEN=synthetic-changed-Value-11\nACME_LICENSE=licensekey-42\n");
  await put(".env.staging", "STAGING_TOKEN=synthetic-staging-Value-12\n");
  await rm(join(project, ".env.local"));
  const changed = await read();
  assert.deepEqual(labels(changed), [
    "API_TOKEN in .env", "API_TOKEN in .env.ts", "DEEP_TOKEN in deep/a/b/c/d/e/.env", "DEPLOY_TOKEN in apps/api/.env.production", "INNER_TOKEN in folder/.env/.env", "LINKED_TOKEN in .env.linked", "STAGING_TOKEN in .env.staging",
  ]);
  assert.equal(shown(`${TOKEN} synthetic-changed-Value-11 synthetic-local-Value-1 licensekey-42`, changed), `${TOKEN} ${inFile("API_TOKEN")} synthetic-local-Value-1 licensekey-42`);
  assert.equal(labels(await read({ GUARDME_SECRET_VARIABLES: "ACME_LICENSE" })).includes("ACME_LICENSE in .env"), true);
  assert.equal(labels(await read()).includes("ACME_LICENSE in .env"), false);

  const many = outsideRoot("guardme-env-many-");
  await mkdir(join(many, ".git"));
  await Promise.all(Array.from({ length: MAX_ENV_FILES + 6 }, (_unused, index) => writeFile(join(many, `.env.n${index}`), `API_TOKEN=synthetic-many-Value-${index}\n`)));
  assert.equal((await projectFileValues(many, {})).length, MAX_ENV_FILES);
  const none = outsideRoot("guardme-env-none-");
  await mkdir(join(none, ".git"));
  assert.deepEqual(await projectFileValues(join(none, "missing"), {}, { homeDir: join(none, "missing") }), []);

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
  await mkdir(join(project, ".git"));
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
    const text = (await hideShownValues({ content: [{ type: "text", text: printed }] }, { projectFolder: project, environment: {} }))?.content?.[0]?.text ?? "";
    assert.match(text, /\[hidden by GuardMe: API_TOKEN in \.env\]/u, label);
    assert.equal(text.includes(TOKEN), false, label);
    assert.equal(text.includes(encodeURIComponent(TOKEN)), false, label);
    const decoded = Buffer.from(text.replace(/\[hidden by GuardMe: [^\]]*\]/gu, ""), "base64").toString("latin1");
    assert.equal(decoded.includes(TOKEN.slice(3, -3)), false, label);
  }
  const whole = await hideShownValues({ content: [{ type: "text", text: `API_TOKEN=${TOKEN}\nPLAIN_NOTE=nothing secret here\n` }] }, { projectFolder: project, environment: {} });
  assert.equal(whole?.content?.[0]?.text, `API_TOKEN=${inFile("API_TOKEN")}\nPLAIN_NOTE=nothing secret here\n`);
});

test("secret output V10: the handler that Pi calls hides file values for the folder of the session", async (t) => {
  const project = outsideRoot("guardme-env-handler-");
  const home = outsideRoot("guardme-env-home-");
  await mkdir(join(project, ".git"));
  await writeFile(join(project, ".env"), `API_TOKEN=${TOKEN}\n`);
  await writeFile(join(home, ".netrc"), "machine home.example.test login agent password synthetic-home-Value-1\n");
  t.after(() => clearGuardMeSessionState());
  const session = (enabled) => ({ enabled, homeDir: home, config: { config: { guardedTools: {} } } });
  setGuardMeSessionState(session(true));
  const handlers = {};
  registerRedaction({ on: (name, handler) => { handlers[name] = handler; } });
  const result = { content: [{ type: "text", text: `value ${TOKEN}` }], details: { note: TOKEN } };
  assert.deepEqual(await handlers.tool_result(result, { cwd: project }), { content: [{ type: "text", text: `value ${inFile("API_TOKEN")}` }], details: { note: inFile("API_TOKEN") } });
  assert.equal(await handlers.tool_result({ content: [{ type: "text", text: "nothing to hide" }] }, { cwd: project }), undefined);
  const fromHome = { content: [{ type: "text", text: "synthetic-home-Value-1" }] };
  assert.deepEqual(await handlers.tool_result(fromHome, { cwd: project }), { content: [{ type: "text", text: hiddenMarker("password", "~/.netrc") }] });
  const below = await handlers.tool_result({ content: [{ type: "text", text: TOKEN }] }, { cwd: join(project, "packages", "missing") });
  assert.deepEqual(below, { content: [{ type: "text", text: inFile("API_TOKEN", "../../.env") }] });
  const shown = (text, sources) => hideShownValues({ content: [{ type: "text", text }] }, sources);
  assert.deepEqual(await shown(TOKEN, { projectFolder: project, environment: { API_TOKEN: TOKEN } }), { content: [{ type: "text", text: MARK }] });
  assert.deepEqual(await shown(TOKEN, { environment: { API_TOKEN: TOKEN } }), { content: [{ type: "text", text: MARK }] });
  assert.equal(await shown("synthetic-home-Value-1", { projectFolder: project, environment: {} }), undefined);
  const broken = { content: [{ type: "text", get text() { throw new Error("synthetic failure"); } }] };
  assert.equal((await hideShownValues(broken, { projectFolder: project, environment: {} }))?.isError, true);
  const unreadable = { get GUARDME_SECRET_VARIABLES() { throw new Error("synthetic failure"); } };
  assert.equal((await shown("plain", { projectFolder: project, environment: unreadable }))?.isError, true);
  setGuardMeSessionState(session(false));
  assert.equal(await handlers.tool_result(result, { cwd: project }), undefined);
});

test("secret output V11: env files up to the top of the repository and the token files of npm, netrc and PyPI count too", async () => {
  const root = outsideRoot("guardme-env-root-");
  const home = join(root, "home");
  const repository = join(root, "repository");
  const session = join(repository, "packages", "api");
  await Promise.all([home, join(repository, ".git"), session].map((path) => mkdir(path, { recursive: true })));
  await Promise.all(Object.entries({
    [join(root, ".env")]: "OUTSIDE_TOKEN=synthetic-outside-Value-1\n",
    [join(repository, ".env")]: "ROOT_TOKEN=synthetic-root-Value-2\nNPM_TOKEN=${NPM_TOKEN}\nREF_TOKEN=$OTHER_TOKEN\nDEFAULT_TOKEN=${NPM_TOKEN:-synthetic}\n",
    [join(repository, "packages", ".env.local")]: "MIDDLE_TOKEN=synthetic-middle-Value-3\n",
    [join(repository, "packages", ".env.example")]: "SESSION_TOKEN=synthetic-shared-Value-4\n",
    [join(session, ".env")]: "SESSION_TOKEN=synthetic-shared-Value-4\nLOCAL_TOKEN=synthetic-local-Value-5\n",
    [join(repository, ".npmrc")]: [
      "; _authToken=synthetic-comment-Value-0",
      "registry=https://registry.example.test/",
      "//registry.example.test/:_authToken=synthetic-npm-Value-6",
      '//other.example.test/:_password="c3ludGhldGljLXBhc3N3b3Jk"',
      "_auth = c3ludGhldGljOmF1dGgtVmFsdWU=",
      "//env.example.test/:_authToken=${NPM_TOKEN}",
      "email=agent-mail@example.test",
      "keyfile=/synthetic/path/client.key",
    ].join("\n"),
    [join(session, ".netrc")]: "machine api.example.test login agent-login-name password synthetic-netrc-Value-7\nmachine other.example.test\n  login agent\n  password synthetic-netrc-Value-8 account synthetic-account-Value-9\n",
    [join(session, ".pypirc")]: "[pypi]\nusername = __token__\npassword: pypi-synthetic-Value-10\nrepository: https://upload.example.test/legacy/\n",
    [join(home, ".npmrc")]: "//registry.example.test/:_authToken=synthetic-home-Value-11\n",
    [join(home, ".netrc")]: "machine home.example.test login agent password synthetic-home-Value-12\n",
    [join(home, ".env")]: "HOME_TOKEN=synthetic-home-Value-13\n",
  }).map(([path, text]) => writeFile(path, text)));

  const values = await projectFileValues(session, {}, { homeDir: home });
  assert.deepEqual(labels(values), [
    "LOCAL_TOKEN in .env", "MIDDLE_TOKEN in ../.env.local", "ROOT_TOKEN in ../../.env", "_auth in ../../.npmrc", "_authToken in ../../.npmrc", "_authToken in ~/.npmrc",
    "_password in ../../.npmrc", "account in .netrc", "password in .netrc", "password in .netrc", "password in .pypirc", "password in ~/.netrc",
  ]);
  const printed = {
    "synthetic-root-Value-2 synthetic-middle-Value-3 synthetic-shared-Value-4 synthetic-local-Value-5":
      `${inFile("ROOT_TOKEN", "../../.env")} ${inFile("MIDDLE_TOKEN", "../.env.local")} synthetic-shared-Value-4 ${inFile("LOCAL_TOKEN")}`,
    "synthetic-npm-Value-6 c3ludGhldGljLXBhc3N3b3Jk c3ludGhldGljOmF1dGgtVmFsdWU=":
      `${inFile("_authToken", "../../.npmrc")} ${inFile("_password", "../../.npmrc")} ${inFile("_auth", "../../.npmrc")}`,
    "synthetic-netrc-Value-7 synthetic-netrc-Value-8 synthetic-account-Value-9 pypi-synthetic-Value-10":
      `${inFile("password", ".netrc")} ${inFile("password", ".netrc")} ${inFile("account", ".netrc")} ${inFile("password", ".pypirc")}`,
    "synthetic-home-Value-11 synthetic-home-Value-12": `${inFile("_authToken", "~/.npmrc")} ${inFile("password", "~/.netrc")}`,
  };
  for (const [output, expected] of Object.entries(printed)) assert.equal(shown(output, values), expected, output);
  const kept = "${NPM_TOKEN} $OTHER_TOKEN ${NPM_TOKEN:-synthetic} synthetic-comment-Value-0 https://registry.example.test/ agent-mail@example.test /synthetic/path/client.key "
    + "agent-login-name __token__ https://upload.example.test/legacy/ synthetic-home-Value-13 synthetic-outside-Value-1";
  assert.equal(shown(kept, values), kept);

  assert.deepEqual(labels(await projectFileValues(session, {})).filter((label) => label.includes("~")), []);
  assert.deepEqual(labels(await projectFileValues(repository, {})), [
    "LOCAL_TOKEN in packages/api/.env", "MIDDLE_TOKEN in packages/.env.local", "ROOT_TOKEN in .env", "_auth in .npmrc", "_authToken in .npmrc", "_password in .npmrc",
    "account in packages/api/.netrc", "password in packages/api/.netrc", "password in packages/api/.netrc", "password in packages/api/.pypirc",
  ]);
  assert.deepEqual(hiddenValues({ NPM_TOKEN: "${OTHER_TOKEN}", API_TOKEN: "$SYNTHETIC_REFERENCE", REAL_TOKEN: "$synthetic-Value-14" }).map(({ name }) => name), ["REAL_TOKEN"]);
});

test("secret output V12: in a listing of the environment every value is hidden unless it cannot be a secret", async () => {
  const folder = outsideRoot("guardme-listing-");
  await writeFile(join(folder, "token.txt"), "x");
  const shownByName = {
    PATH: "/usr/bin:relative/bin:/bin", HOME: "/home/agent-of-the-listing", LANG: "en_US.UTF-8", NODE_ENV: "development", LC_ALL: "en_US.UTF-8", GUARDME_APPROVAL_MODE: "interactive",
    PI_PACKAGE_DIR: "/synthetic/missing/pi", APP_REGION: "eu-central-1", APP_VERSION: "1.22.333-beta", DB_HOST: "db.example.test:5432", DOCKER_HOST: "ssh://agent@docker.example.test",
  };
  const shownByValue = {
    SHORT_VALUE: "abc1234", REFERENCE: "${OTHER_VARIABLE}", TOOL_ROOTS: "/opt/one:/opt/two:", TOKEN_FILE: join(folder, "token.txt"), SOME_FOLDER: folder, EMPTY_VALUE: "",
    GUARDME_SECRET_VARIABLES: "ACME_LICENSE_WORD",
  };
  const hidden = {
    API_TOKEN: TOKEN, ACME_LICENSE_WORD: "licenseword", PLAIN_NOTE: "nothing-secret-here", WEBHOOK_URL: "https://hooks.example.test/services/synthetic", API_URL: "http://localhost:3000",
    DB_PASSWORD: "postgresql", AWS_ACCESS_KEY_ID: "SYNTHETICKEYID000001", AUTH_MODE: "required", MISSING_FOLDER: "/synthetic/missing/folder", RELATIVE_ROOTS: "one/two:three/four",
    REGISTRY_HOST: "agent:pw@registry.example.test", EDITOR: "open https://agent:pw@example.test/editor", MIXED_ROOTS: "/opt/one:synthetic-part",
  };
  const environment = { ...shownByName, ...shownByValue, ...hidden };
  const names = (options) => hiddenValues(environment, options).map(({ name }) => name).sort();
  assert.deepEqual(names({ everyValue: true }), Object.keys(hidden).sort());
  assert.deepEqual(names({ everyValue: false }), ["ACME_LICENSE_WORD", "API_TOKEN"]);
  assert.deepEqual(names(), ["ACME_LICENSE_WORD", "API_TOKEN"]);

  const listing = Object.entries(environment).map(([name, value]) => `${name}=${value}`).join("\n");
  const expected = Object.entries(environment).map(([name, value]) => `${name}=${name in hidden ? hiddenMarker(name) : value}`).join("\n");
  const result = { content: [{ type: "text", text: listing }] };
  assert.equal(hideSecretValues(result, environment, [], true)?.content?.[0]?.text, expected);
  const byName = hideSecretValues(result, environment)?.content?.[0]?.text ?? "";
  assert.ok(byName.includes("PLAIN_NOTE=nothing-secret-here") && byName.includes(`API_TOKEN=${MARK}`));
  const fromFile = [{ name: "FILE_TOKEN", source: ".env", forms: ["nothing-secret-here"] }];
  assert.match(hideSecretValues(result, environment, fromFile, true)?.content?.[0]?.text ?? "", /PLAIN_NOTE=\[hidden by GuardMe: \$PLAIN_NOTE\]/u);
  assert.equal((await hideShownValues(result, { environment, everyValue: true }))?.content?.[0]?.text, expected);
  assert.equal(hideSecretValues({ content: [{ type: "text", text: "PATH=/usr/bin" }] }, { PATH: "/usr/bin:/bin" }, [], true), undefined);
});

test("secret output V13: the guard marks a call that lists the environment, and the handler hides every value in its result, once", { skip: process.platform === "win32" }, async (t) => {
  const root = outsideRoot("guardme-listing-call-");
  const cwd = join(root, "project");
  await mkdir(join(cwd, ".git"), { recursive: true });
  await writeFile(join(cwd, "dump.py"), "import os\nprint(dict(os.environ))\n");
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: join(root, "home"), environment: {} });
  process.env.ACME_PLAIN_NOTE = "nothing-secret-here";
  t.after(() => { delete process.env.ACME_PLAIN_NOTE; stopGuardMeSession(ctx); });
  const handlers = {};
  registerRedaction({ on: (name, handler) => { handlers[name] = handler; } });
  const text = "ACME_PLAIN_NOTE=nothing-secret-here";
  const resultOf = async (command) => {
    const refusal = await evaluateGuardedToolCall({ toolName: "bash", toolCallId: command, input: { command } }, ctx);
    const first = await handlers.tool_result({ toolCallId: command, content: [{ type: "text", text }] }, { cwd });
    const second = await handlers.tool_result({ toolCallId: command, content: [{ type: "text", text }] }, { cwd });
    return [refusal?.block ?? false, first?.content?.[0]?.text ?? text, second?.content?.[0]?.text ?? text];
  };
  const strict = `ACME_PLAIN_NOTE=${hiddenMarker("ACME_PLAIN_NOTE")}`;
  for (const command of ["env", "printenv | sort", "export -p", "set", "declare -x", "echo \"$(env)\"", "bash -c 'env | head'", "git rebase --exec 'env' HEAD~1", "node -e 'console.log(process.env)'", "python3 dump.py", "jq -n env"]) {
    assert.deepEqual(await resultOf(command), [false, strict, text], command);
  }
  for (const command of ["ls", "git status", "printenv HOME", "echo $HOME", "node -e 'console.log(1)'", "export NAME=value"]) {
    assert.deepEqual(await resultOf(command), [false, text, text], command);
  }
  for (const command of ["cat /proc/self/environ", "ps e", "env | sudo tee out.txt"]) {
    assert.deepEqual(await resultOf(command), [true, text, text], command);
  }
  assert.equal(await evaluateGuardedToolCall({ toolName: "bash", input: { command: "env" } }, ctx), undefined);
  assert.equal(await handlers.tool_result({ content: [{ type: "text", text }] }, { cwd }), undefined);
});

test("secret output V14: a mark belongs to one call, a judge that runs beside another does not share it, and old marks are dropped", async () => {
  const [noted, plain] = await Promise.all([
    withCallFacts(async () => { await Promise.resolve(); noteEnvironmentListing(); return "first"; }),
    withCallFacts(async () => { await Promise.resolve(); return "second"; }),
  ]);
  assert.deepEqual([noted, plain], [{ result: "first", listsEnvironment: true }, { result: "second", listsEnvironment: false }]);
  noteEnvironmentListing();
  assert.deepEqual(await withCallFacts(async () => "third"), { result: "third", listsEnvironment: false });
  for (let index = 0; index <= 256; index += 1) markEnvironmentListing(`mark-${index}`);
  assert.deepEqual([takeEnvironmentListing("mark-0"), takeEnvironmentListing("mark-1"), takeEnvironmentListing("mark-1"), takeEnvironmentListing("mark-256")], [false, true, false, true]);
  for (let index = 2; index < 256; index += 1) assert.equal(takeEnvironmentListing(`mark-${index}`), true);
  assert.deepEqual([undefined, 7, "", "unknown"].map(takeEnvironmentListing), [false, false, false, false]);
});

test("secret output V15: a value that a shell prints with its own quoting is hidden in each listing and in a trace", { skip: process.platform === "win32" }, () => {
  const tricky = "syn$the`tic\"va\\lue'x y!z";
  const lines = "synthetic-line-one-aaaa\nsynthetic-line-two-bbbb\tend's";
  const environment = { PATH: process.env.PATH, SYN_TRICKY_TOKEN: tricky, SYN_LINES_TOKEN: lines };
  const values = hiddenValues(environment);
  const trace = 'set -x; : "$SYN_TRICKY_TOKEN" "$SYN_LINES_TOKEN"';
  for (const [shell, command] of [
    ["bash", "env"], ["bash", "export -p"], ["bash", "declare -p SYN_TRICKY_TOKEN SYN_LINES_TOKEN"], ["bash", "declare -x"], ["bash", "set"], ["bash", trace],
    ["sh", "export -p"], ["sh", "set"], ["sh", trace],
  ]) {
    const output = execFileSync(shell, ["-c", `{ ${command}; } 2>&1`], { env: environment, encoding: "utf8" });
    const text = shown(output, values);
    assert.ok(/va\\+lue/u.test(output) && output.includes("line-two"), `${shell}: ${command} prints both values`);
    for (const part of ["lue", "x y!z", "line-one", "line-two"]) assert.ok(!text.includes(part), `${shell}: ${command} still shows '${part}'`);
    for (const name of ["SYN_TRICKY_TOKEN", "SYN_LINES_TOKEN"]) assert.ok(text.includes(hiddenMarker(name)), `${shell}: ${command} names ${name}`);
  }
});

test("secret output V16: a value that is a part of a public alphabet text is a placeholder and stays visible", () => {
  const capitals = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const smalls = capitals.toLowerCase();
  const alphabet = `${capitals}${smalls}0123456789+/`;
  const rows = {
    LETTERS_SECRET: capitals.slice(0, 24), SMALL_LETTERS_SECRET: smalls, DIGITS_SECRET: "12345678", WRAPPED_DIGITS_SECRET: "1234567890", HEX_SECRET: "0123456789abcdef", CAPITAL_HEX_SECRET: "0123456789ABCDEF",
    BASE64_TOKEN: alphabet, BASE64_END_TOKEN: "23456789+/", BASE64URL_END_TOKEN: "23456789-_", BASE32_TOKEN: "UVWXYZ234567", BASE36_TOKEN: "UVWXYZ0123", BASE62_TOKEN: `0123456789${smalls}${capitals}`,
  };
  const secrets = {
    REVERSED_SECRET: "9876543210", TWO_ROWS_SECRET: "abcdef0123456789", ROW_AND_MORE_SECRET: `${capitals.slice(0, 24)}y`, MORE_AND_ROW_SECRET: `x${smalls}`, SPLIT_ROWS_SECRET: "abcd1234efgh5678",
  };
  const names = (environment, options) => hiddenValues(environment, options).map(({ name }) => name).sort();
  assert.deepEqual(names(rows), []);
  assert.deepEqual(names(rows, { everyValue: true }), []);
  assert.deepEqual(names(secrets), Object.keys(secrets).sort());
  assert.deepEqual(names({ ...rows, GUARDME_SECRET_VARIABLES: "HEX_SECRET LETTERS_SECRET" }), ["HEX_SECRET", "LETTERS_SECRET"]);
  assert.deepEqual(names({ ...rows, GUARDME_SECRET_VARIABLES: "HEX_SECRET" }, { everyValue: true }), ["HEX_SECRET"]);

  const library = `const chars = "${alphabet}";\nconst hex = "0123456789abcdef";\ntoken ${TOKEN}`;
  assert.equal(shown(library, hiddenValues({ ...rows, API_TOKEN: TOKEN })), library.replace(TOKEN, MARK));
  const address = "postgres://app:12345678@db.example.test:5432/app";
  assert.equal(shown(`${address} and 12345678`, hiddenValues({ DATABASE_URL: address })), `${hiddenMarker("DATABASE_URL")} and 12345678`);

  const file = `API_KEY=${capitals.slice(0, 24)}\nHEX_SECRET="0123456789abcdef"\nDB_PASSWORD=12345678\nSERVICE_TOKEN=${TOKEN}\nREVERSED_SECRET=9876543210\n`;
  const inFile = envFileValues(file, { source: ".env", folder: "/synthetic/missing", declared: new Set(["HEX_SECRET"]) });
  assert.deepEqual(inFile.map(({ name }) => name), ["HEX_SECRET", "SERVICE_TOKEN", "REVERSED_SECRET"]);
});

test("secret output V17: a listing that shows only a part of a value hides that part", () => {
  const keyLine = "MIIEvQsyntheticADANBgkqhkiG9w0BAQEFAASC";
  const environment = {
    API_TOKEN: TOKEN, DATABASE_URL: ADDRESS, ACME_LICENSE: "Lic3nse-9f8e7d6c5b4a", SIGNING_PRIVATE_KEY: `-----BEGIN KEY-----\n${keyLine}\n-----END KEY-----`, PLAIN_NOTE: "nothing-secret-here", RELEASE_LABEL: "nightly-production-build-7", HOME: "/home/agent", APP_REGION: "production-west",
  };
  const listed = (text) => hideSecretValues({ content: [{ type: "text", text }] }, environment, [], true)?.content?.[0]?.text ?? text;
  const m = (name) => hiddenMarker(name);
  const parts = {
    [`API_TOKEN=${TOKEN.slice(0, 14)}`]: `API_TOKEN=${m("API_TOKEN")}`,
    [`API_TOKEN=${TOKEN.slice(0, 4)}`]: `API_TOKEN=${m("API_TOKEN")}`,
    [`DATABASE_URL=${ADDRESS.slice(0, 24)}`]: `DATABASE_URL=${m("DATABASE_URL")}`,
    [`PLAIN_NOTE=${"nothing-s"}`]: `PLAIN_NOTE=${m("PLAIN_NOTE")}`,
    [`'API_TOKEN': '${TOKEN.slice(0, 9)}`]: `'API_TOKEN': '${m("API_TOKEN")}`,
    [`"API_TOKEN"=>"${TOKEN.slice(0, 9)}`]: `"API_TOKEN"=>"${m("API_TOKEN")}`,
    [`declare -x API_TOKEN="${TOKEN.slice(0, 9)}`]: `declare -x API_TOKEN="${m("API_TOKEN")}`,
    [TOKEN.slice(0, 20)]: m("API_TOKEN"),
    [`x ${TOKEN.slice(5, 20)} y`]: `x ${m("API_TOKEN")} y`,
    [TOKEN.slice(-12)]: m("API_TOKEN"),
    [`${TOKEN.slice(0, 12)}\n${TOKEN.slice(12)}`]: `${m("API_TOKEN")}\n${m("API_TOKEN")}`,
    "9f8e7d6c": m("ACME_LICENSE"),
    [keyLine.slice(0, 24)]: m("SIGNING_PRIVATE_KEY"),
  };
  assert.deepEqual(Object.fromEntries(Object.keys(parts).map((text) => [text, listed(text)])), parts);
  const kept = ["API_TOKEN=", "API_TOKEN=syn", "OTHER_API_TOKEN=synthetic-note", "APP_REGION=production-west", "HOME=/home/agent", "synthetic-notes", "nightly", "API_TOKEN is set", "9f8e7d6"];
  assert.deepEqual(kept.map(listed), kept);
  const byName = `API_TOKEN=${TOKEN.slice(0, 20)}`;
  assert.equal(hideSecretValues({ content: [{ type: "text", text: byName }] }, environment), undefined);
});

test("secret output V18: the password of an address with several hosts is hidden too", () => {
  const several = "mongodb://app:syn%40thetic-Mongo-Pw7@one.example.test:27017,two.example.test:27017/app?replicaSet=rs0";
  const values = hiddenValues({ MONGODB_URI: several });
  const mark = hiddenMarker("MONGODB_URI");
  assert.equal(shown(`uri ${several} password syn%40thetic-Mongo-Pw7 or syn@thetic-Mongo-Pw7`, values), `uri ${mark} password ${mark} or ${mark}`);
  const at = hiddenValues({ MONGODB_URI: "mongodb://app:synthetic@Mongo-Pw8@one.example.test,two.example.test" });
  assert.equal(shown("synthetic@Mongo-Pw8", at), mark);
  assert.deepEqual(hiddenValues({ MONGODB_URI: "mongodb://one.example.test:27017,two.example.test:27017/a:b@c" }).flatMap(({ forms }) => forms).filter((form) => form.length < 20), []);
});

test("secret output V19: with thousands of values each one is still hidden, and the longest value at a place gives the name", () => {
  const environment = Object.fromEntries(Array.from({ length: 4000 }, (_, index) => [`KEY_${index}_TOKEN`, `synthetic-many-${index}-Value`]));
  const text = Object.values(environment).join(" ");
  assert.equal(shown(text, hiddenValues(environment)), Object.keys(environment).map((name) => hiddenMarker(name)).join(" "));
  const nested = [{ name: "SHORT", forms: ["synthetic-1"] }, { name: "LONG", forms: ["synthetic-1234"] }, { name: "BEHIND", forms: ["1234-behind"] }];
  assert.equal(shown("a synthetic-1234 b synthetic-1 c synthetic-1234-behind d", nested), "a [hidden by GuardMe: $LONG] b [hidden by GuardMe: $SHORT] c [hidden by GuardMe: $LONG] d");
});

test("secret output V20: the .envrc of direnv is read like an env file, and a command in it is no value", async () => {
  const root = outsideRoot("guardme-envrc-");
  await mkdir(join(root, ".git"));
  await mkdir(join(root, "app"));
  await writeFile(join(root, ".envrc"), "dotenv_if_exists\nexport DEPLOY_TOKEN=synthetic-direnv-Value-0102\nexport OTHER_TOKEN=$(pass show deploy/other)\nexport THIRD_TOKEN=\"$(pass show deploy/third)\"\nPATH_add bin\n");
  const values = await projectFileValues(join(root, "app"), {});
  assert.deepEqual(values.map(({ name, source }) => `${name} in ${source}`), ["DEPLOY_TOKEN in ../.envrc"]);
  assert.equal(shown("x synthetic-direnv-Value-0102 $(pass show deploy/other)", values), `x ${hiddenMarker("DEPLOY_TOKEN", "../.envrc")} $(pass show deploy/other)`);
});
