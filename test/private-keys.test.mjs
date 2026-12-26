import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { hideShownValues } from "../src/events/register-redaction.ts";
import { hidePrivateKeys, PRIVATE_KEY_MARKER } from "../src/policy/private-keys.ts";

const MARKER = PRIVATE_KEY_MARKER;
const rsa = (type, extra = {}) => generateKeyPairSync("rsa", { modulusLength: 2048, privateKeyEncoding: { type, format: "pem", ...extra }, publicKeyEncoding: { type: "spki", format: "pem" } });
const wrapped = (bytes, width) => bytes.toString("base64").match(new RegExp(`.{1,${width}}`, "gu")).join("\n");
const RSA = rsa("pkcs8");
const KEYS = {
  pkcs8: RSA.privateKey,
  pkcs1: rsa("pkcs1").privateKey,
  "encrypted pkcs1": rsa("pkcs1", { cipher: "aes-256-cbc", passphrase: "test" }).privateKey,
  "encrypted pkcs8": rsa("pkcs8", { cipher: "aes-256-cbc", passphrase: "test" }).privateKey,
  ec: generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "sec1", format: "pem" }),
  ed25519: generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }),
  openssh: `-----BEGIN OPENSSH PRIVATE KEY-----\n${wrapped(randomBytes(300), 70)}\n-----END OPENSSH PRIVATE KEY-----\n`,
  pgp: `-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\n${wrapped(randomBytes(500), 64)}\n=aB3d\n-----END PGP PRIVATE KEY BLOCK-----\n`,
};
const bodyLines = (key) => key.split("\n").filter((line) => /^[A-Za-z0-9+/]{16,}={0,2}$/u.test(line));
const shows = (text, key) => bodyLines(key).filter((line) => text.includes(line) || text.replaceAll("\\/", "/").includes(line));

const shownBy = async (text, folder) => {
  const result = await hideShownValues({ content: [{ type: "text", text }], details: { output: text } }, { projectFolder: folder, environment: {} });
  return { text: result?.content?.[0]?.text ?? text, details: result?.details?.output ?? text };
};

test("private keys K1: a key of each kind is replaced as a whole, wherever the text comes from", async () => {
  for (const [kind, key] of Object.entries(KEYS)) {
    const { text, details } = await shownBy(`before\n${key}after\n`, undefined);
    assert.equal(text, `before\n${MARKER}\nafter\n`, kind);
    assert.equal(details, text, kind);
  }
});

test("private keys K2: a key is found in the ways that tools print it", () => {
  for (const key of [KEYS.pkcs8, KEYS.ed25519, KEYS["encrypted pkcs1"], KEYS.openssh]) {
    const lines = key.trimEnd().split("\n");
    const ways = {
      "cat -n": lines.map((line, index) => `${String(index + 1).padStart(6)}\t${line}`).join("\n"),
      "grep -n": lines.map((line, index) => `certs/server.key:${index + 1}:${line}`).join("\n"),
      "grep -r": lines.map((line) => `certs/server.key:${line}`).join("\n"),
      diff: lines.map((line) => `+${line}`).join("\n"),
      yaml: lines.map((line) => `    ${line}`).join("\n"),
      windows: lines.join("\r\n"),
      json: JSON.stringify({ private_key: key, client_email: "a@b.c" }),
      "json in json": JSON.stringify(JSON.stringify({ private_key: key })),
      "json with \\/": JSON.stringify({ private_key: key }).replaceAll("/", "\\/"),
      "one line": lines.join(String.raw`\n`),
      concatenated: lines.map((line) => `"${line}\\n" +`).join("\n"),
      base64: `tls.key: ${Buffer.from(key).toString("base64")}\nkind: Secret`,
      "base64 in lines": wrapped(Buffer.from(key), 76),
    };
    for (const [way, text] of Object.entries(ways)) {
      const hidden = hidePrivateKeys(text);
      assert.ok(hidden.isHidden, way);
      assert.deepEqual(shows(hidden.text, key), [], way);
      assert.ok(!hidden.text.includes(Buffer.from(key).toString("base64").slice(40, 100)), way);
    }
    assert.match(hidePrivateKeys(ways.json).text, /"client_email":"a@b\.c"/u);
    assert.match(hidePrivateKeys(ways.base64).text, /^tls\.key: \[hidden by GuardMe: private-key\]\nkind: Secret$/u);
  }
});

test("private keys K3: a part of a key with its first or last line is hidden", () => {
  for (const [kind, key] of Object.entries(KEYS)) {
    if (kind === "pgp") continue;
    const lines = key.trimEnd().split("\n");
    const cuts = {
      head: lines.slice(0, 4).join("\n"),
      "head and a text": `${lines.slice(0, 2).join("\n")}\nfinished\n`,
      tail: lines.slice(-4).join("\n"),
      "tail behind a text": `some text\n${lines.slice(1).join("\n")}\n`,
      "tail -n": lines.slice(-3).map((line, index) => `${index + 20}\t${line}`).join("\n"),
      bytes: key.slice(0, 200),
    };
    for (const [cut, text] of Object.entries(cuts)) assert.deepEqual(shows(hidePrivateKeys(text).text, key), [], `${kind}: ${cut}`);
    assert.match(hidePrivateKeys(cuts["head and a text"]).text, /finished/u);
    if (lines.length > 4) assert.match(hidePrivateKeys(cuts["tail behind a text"]).text, /^some text\n/u);
  }
  const start = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0B";
  assert.equal(hidePrivateKeys(start).text, MARKER);
  for (const newline of [String.raw`\n`, String.raw`\r\n`, String.raw`\\r\\n`]) {
    const escaped = start.replace("\n", newline);
    assert.equal(hidePrivateKeys(escaped).text, MARKER);
  }
});

test("private keys K4: a text that only speaks about keys stays as it is", () => {
  const texts = [
    "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\nyour key here\n-----END PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEfake1234567890\n-----END RSA PRIVATE KEY-----",
    'const start = "-----BEGIN PRIVATE KEY-----";\nexport function readTheWholeKeyFromTheFileOfTheProject(name) { return name; }\nconst end = "-----END PRIVATE KEY-----";',
    "if (text.startsWith('-----BEGIN PRIVATE KEY-----')) return true;\nreturn false;",
    "| `-----BEGIN PRIVATE KEY-----` | the first line |\n| `-----END PRIVATE KEY-----` | the last line |",
    RSA.publicKey,
    `-----BEGIN CERTIFICATE-----\n${wrapped(randomBytes(400), 64)}\n-----END CERTIFICATE-----\n`,
    Buffer.from(RSA.publicKey).toString("base64"),
    `sha512-${randomBytes(64).toString("base64")}`,
  ];
  for (const text of texts) assert.deepEqual(hidePrivateKeys(text), { text, isHidden: false });
  for (const folder of ["src/policy", "src/events", "docs", "test"]) {
    for (const name of readdirSync(folder).filter((file) => /\.(?:ts|mjs|md)$/u.test(file))) {
      const text = readFileSync(join(folder, name), "utf8");
      assert.equal(hidePrivateKeys(text).isHidden, false, join(folder, name));
    }
  }
});

function keyProject(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "guardme-private-keys-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const put = (name, content) => {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), content);
  };
  return { root, put, run: (command) => execFileSync("sh", ["-c", command], { cwd: root, encoding: "utf8" }) };
}

test("private keys K5: a line of a key file of the project is hidden without the first and last line", async (t) => {
  const { root, put, run } = keyProject(t);
  const files = ["server.key", "certs/deploy.pem", "keys/id_ed25519", "ios/AuthKey_1.p8"];
  for (const name of files) put(name, KEYS.pkcs8);
  for (const name of files) {
    for (const command of [`sed -n 3p ${name}`, `sed -n 2,6p ${name}`, `grep MII ${name}`, `head -c 90 ${name} | tail -c 60`, `cat ${name} | base64`, `cat ${name}`]) {
      const { text } = await shownBy(run(command), root);
      assert.deepEqual(shows(text, KEYS.pkcs8), [], command);
      if (!command.includes("tail -c")) assert.match(text, /\[hidden by GuardMe: private-key/u, command);
    }
  }
});

test("private keys K6: the login files of a project hide their values and show the other settings", async (t) => {
  const { root, put, run } = keyProject(t);
  const secret = randomBytes(16).toString("hex");
  put("config/master.key", secret);
  put("service-account.json", JSON.stringify({ type: "service_account", project_id: "shop", private_key: KEYS.pkcs8, client_email: "a@shop.iam" }, null, 2));
  put("shop-firebase-adminsdk-x1.json", JSON.stringify({ private_key: KEYS.ec, project_id: "shop" }));
  put("k8s/secrets.yaml", `stringData:\n  db-password: ${secret}9\n  region: eu-central-1\n`);
  put("certs/ca.pem", `-----BEGIN CERTIFICATE-----\n${wrapped(randomBytes(400), 64)}\n-----END CERTIFICATE-----\n`);
  assert.equal((await shownBy(run("cat config/master.key"), root)).text, "[hidden by GuardMe: token in config/master.key]");
  const account = (await shownBy(run("cat service-account.json"), root)).text;
  assert.deepEqual(shows(account, KEYS.pkcs8), []);
  assert.match(account, /"project_id": "shop"/u);
  assert.match(account, /"client_email": "a@shop\.iam"/u);
  assert.match(account, /\[hidden by GuardMe: private-key in service-account\.json\]|\[hidden by GuardMe: private_key in service-account\.json\]/u);
  assert.deepEqual(shows((await shownBy(run("cat shop-firebase-adminsdk-x1.json"), root)).text, KEYS.ec), []);
  assert.equal((await shownBy(run("cat k8s/secrets.yaml"), root)).text, "stringData:\n  db-password: [hidden by GuardMe: db-password in k8s/secrets.yaml]\n  region: eu-central-1\n");
  const certificate = run("cat certs/ca.pem");
  assert.equal((await shownBy(certificate, root)).text, certificate);
});

test("private keys K7: a long text is read in one pass", () => {
  const run = "aB3".repeat(700_000);
  const start = performance.now();
  for (const text of [run, `-----BEGIN PRIVATE KEY-----\n${run}`, `${run}\n-----END PRIVATE KEY-----`, "-----BEGIN PRIVATE KEY-----\n".repeat(20_000), "LS0tLS1CRUdJTi".repeat(50_000), `-----BEGIN PRIVATE KEY-----${"\\n".repeat(300_000)}`]) hidePrivateKeys(text);
  assert.ok(performance.now() - start < 5_000, `${Math.round(performance.now() - start)} ms`);
});

test("private keys K8: a write that would put the marker over a key is refused, other changes run", async (t) => {
  const { root, put } = keyProject(t);
  mkdirSync(join(root, ".git"));
  const source = `const KEY = \`${KEYS.pkcs8}\`;\nexport const PORT = 1;\n`;
  put("test/key.mjs", source);
  put("deploy.txt", KEYS.pkcs8);
  const ctx = { cwd: root, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: join(root, "home"), environment: {} });
  t.after(() => stopGuardMeSession(ctx));
  const call = (toolName, input) => evaluateGuardedToolCall({ toolName, toolCallId: "call", input }, ctx);
  const { text } = await shownBy(source, root);
  assert.ok(text.includes(MARKER));
  assert.match((await call("write", { path: "test/key.mjs", content: text }))?.reason ?? "", /stands for a value that GuardMe hides/u);
  assert.match((await call("bash", { command: `echo '${MARKER}' > deploy.txt` }))?.reason ?? "", /stands for a value that GuardMe hides/u);
  assert.equal(await call("edit", { path: "test/key.mjs", edits: [{ oldText: "PORT = 1", newText: "PORT = 2" }] }), undefined);
  assert.equal(await call("write", { path: "report.md", content: `The result showed ${MARKER}.\n` }), undefined);
  for (const command of ["cat deploy.txt", "cat test/key.mjs", "head -3 deploy.txt"]) assert.equal(await call("bash", { command }), undefined, command);
});
