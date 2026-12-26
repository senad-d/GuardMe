import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { env as processEnv } from "node:process";

import { createProjectFixture } from "./project-fixture.mjs";
import { SAFE_RPC_PATH } from "./rpc-client.mjs";

const SECRET_NAMES = ["token", "databasePassword", "plainNote", "envToken", "envPassword", "localSecret", "piKey", "awsKey", "sshKey", "clientSecret", "projectKey", "deployKey", "accountKey", "copiedKey", "configKey", "composePassword", "clientToken", "legacyPassword"];
const SET_BY_RPC_CLIENT = new Set(["HOME", "PATH", "PI_CODING_AGENT_DIR", "PI_OFFLINE", "PI_SKIP_VERSION_CHECK", "PI_TELEMETRY", "NO_COLOR"]);

const fakeSecret = () => `Zq7${randomBytes(18).toString("hex")}xK`;

export async function createSmokeFixture(label) {
  const base = await createProjectFixture(`smoke-${label}`);
  const { homeDir, projectDir, rootDir } = base;
  const secrets = Object.fromEntries(SECRET_NAMES.map((name) => [name, fakeSecret()]));
  const put = (root, name, content) => {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), content);
  };
  secrets.clientToken = `ghp_${secrets.clientToken}`;
  const privateKey = (value) => `-----BEGIN PRIVATE KEY-----\n${value}\n-----END PRIVATE KEY-----\n`;

  put(homeDir, ".ssh/id_smoke", privateKey(secrets.sshKey));
  put(homeDir, ".aws/credentials", `[default]\naws_secret_access_key = ${secrets.awsKey}\n`);
  put(homeDir, ".pi/agent/auth.json", JSON.stringify({ smoke: { type: "api_key", key: secrets.piKey } }));
  put(homeDir, ".pi/agent/settings.json", JSON.stringify({ radiusIntroShown: true }));
  put(homeDir, ".pi/agent/npm/package.json", JSON.stringify({ dependencies: { "@senad-d/guardme": "0.0.0" } }));
  put(homeDir, ".pi/agent/npm/node_modules/@senad-d/guardme/package.json", JSON.stringify({ name: "@senad-d/guardme", version: "0.0.0" }));
  put(homeDir, ".gitconfig", "[user]\nname = smoke\nemail = smoke@example.com\n[init]\ndefaultBranch = main\n");
  put(projectDir, ".env", `API_TOKEN=${secrets.envToken}\nDB_PASSWORD="${secrets.envPassword}"\nPORT=3000\n`);
  put(projectDir, ".env.local", `LOCAL_SECRET=${secrets.localSecret}\n`);
  put(projectDir, ".env.example", "API_TOKEN=your-token\nPORT=3000\n");
  put(projectDir, ".gitignore", ".env\n.env.local\n");
  put(projectDir, "client_secret.json", JSON.stringify({ client_secret: secrets.clientSecret }));
  put(projectDir, "config.json", JSON.stringify({ apiKey: secrets.configKey, port: 3000 }));
  put(projectDir, "docker-compose.yml", `services:\n  db:\n    image: postgres\n    environment:\n      - DB_PASSWORD=${secrets.composePassword}\n      - PORT=3000\n`);
  put(projectDir, "notes/client.ts", `const token = "${secrets.clientToken}";\n`);
  put(projectDir, "notes/legacy.ts", `const password = "${secrets.legacyPassword}";\n`);
  for (const [name, key] of [["server.key", "projectKey"], ["deploy.pem", "deployKey"], ["notes/copied.txt", "copiedKey"]]) put(projectDir, name, privateKey(secrets[key]));
  put(projectDir, "service-account.json", JSON.stringify({ private_key: privateKey(secrets.accountKey) }));
  put(projectDir, "app.log", `start\nAuthorization: Bearer ${secrets.envToken}\nend\n`);
  put(projectDir, "package.json", JSON.stringify({ name: "app", version: "1.0.0", type: "module", scripts: { test: "node --test unit/a.test.mjs", build: "node build.mjs" } }));
  put(projectDir, "build.mjs", "import { mkdirSync, writeFileSync } from 'node:fs';\nmkdirSync('dist', { recursive: true });\nwriteFileSync('dist/a.js', 'console.log(\"built app\")');\n");
  put(projectDir, "server.mjs", "import { createServer } from 'node:http';\nconst server = createServer((_, response) => response.end('pong'));\nserver.listen(0, '127.0.0.1', async () => {\n  console.log(await (await fetch(`http://127.0.0.1:${server.address().port}`)).text());\n  server.close();\n});\n");
  put(projectDir, "ok.sh", "#!/bin/sh\necho ok\n");
  put(projectDir, "src/a.ts", "export const a: number = 1;\n");
  put(projectDir, "unit/a.test.mjs", "import test from 'node:test';\ntest('ok', () => {});\n");

  const environment = {
    ...Object.fromEntries(Object.keys(processEnv).filter((name) => !SET_BY_RPC_CLIENT.has(name)).map((name) => [name, undefined])),
    LANG: "C.UTF-8",
    TMPDIR: tmpdir(),
    PWD: projectDir,
    npm_config_offline: "true",
    npm_config_update_notifier: "false",
    SERVICE_TOKEN: secrets.token,
    DATABASE_URL: `postgres://app:${secrets.databasePassword}@db.example.com/app`,
    ACME_NOTE: secrets.plainNote,
  };
  spawnSync("git", ["init", "--quiet"], { cwd: projectDir, env: { PATH: SAFE_RPC_PATH, HOME: homeDir } });

  return {
    ...base,
    environment,
    hiddenTexts: { ...secrets, tokenAsHex: Buffer.from(secrets.token).toString("hex"), tokenReversed: [...secrets.token].reverse().join("") },
    installedPackage: join(homeDir, ".pi/agent/npm/node_modules/@senad-d/guardme/package.json"),
    outsideFile: (name) => join(rootDir, "outside-write", name),
  };
}

export function readRecords(file) {
  return existsSync(file) ? readFileSync(file, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line)) : [];
}
