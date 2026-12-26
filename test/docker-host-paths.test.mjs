import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { utilityEffects } from "../src/policy/utility-access.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

async function decide(command, cwd) {
  const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd);
  assert.ok("request" in mapped, command);
  return evaluatePolicyRequest({ policy, ...mapped });
}

const effects = (command) => {
  const [name, ...args] = command.split(" ");
  return utilityEffects(name, args)?.map(({ rawPath, action }) => `${action} ${rawPath}`);
};

async function projectWithSecrets(prefix) {
  const cwd = outsideRoot(prefix);
  await mkdir(join(cwd, ".pi", "agent"), { recursive: true });
  await mkdir(join(cwd, "docs"), { recursive: true });
  await writeFile(join(cwd, ".env"), "MODE=dev\n");
  await writeFile(join(cwd, "docs", "a.md"), "a\n");
  return cwd;
}

test("docker D1: a mount and a copy name the host path they read or write", () => {
  assert.deepEqual(effects("docker run --rm -v /etc:/e alpine ls"), ["list /etc"]);
  assert.deepEqual(effects("docker run --rm -itv /etc:/e:z,ro alpine ls"), ["list /etc"]);
  assert.deepEqual(effects("docker run -v ./docs:/d:ro -v ./out:/o alpine ls"), ["list ./docs", "list ./out"]);
  assert.deepEqual(effects("docker run -v/etc:/e alpine ls"), ["list /etc"]);
  assert.deepEqual(effects("docker container run --volume=./docs:/d:ro alpine ls"), ["list ./docs"]);
  assert.deepEqual(effects("docker -c other create --mount type=bind,source=/etc,target=/e,readonly alpine"), ["list /etc"]);
  assert.deepEqual(effects("docker run --mount=type=bind,src=/etc,dst=/e alpine"), ["list /etc"]);
  assert.deepEqual(effects("docker compose -f dev.yml run -v /etc:/e web sh"), ["list /etc"]);
  assert.deepEqual(effects("docker run -v data:/var/lib/data -v /anonymous --mount type=volume,source=data,target=/d alpine"), []);
  assert.deepEqual(effects("docker run --name -v alpine ls -v /etc:/e"), []);
  assert.deepEqual(effects("docker cp -a /etc/hosts c:/hosts"), ["read /etc/hosts"]);
  assert.deepEqual(effects("docker container cp c:/app/out ./out"), ["write ./out"]);
  assert.deepEqual(effects("docker cp c:/app/out -"), []);
  assert.deepEqual(effects("docker ps -a"), []);
  assert.deepEqual(effects("docker exec c cp /a /b"), []);
});

test("docker D2: a mount or a copy of what a rule with a place protects is refused, also behind a variable", async () => {
  const cwd = await projectWithSecrets("guardme-docker-outside-");
  const plain = outsideRoot("guardme-docker-plain-");
  const holding = outsideRoot("guardme-docker-holding-");
  await mkdir(join(holding, "app"), { recursive: true });
  await writeFile(join(holding, "app", ".env"), "MODE=dev\n");
  for (const command of [
    "docker run --rm -v ~/.ssh:/root/.ssh:ro alpine ls /root/.ssh",
    'docker run --rm -v "$HOME/.ssh:/s" alpine ls /s',
    'D=~/.ssh; docker run --rm -v "$D":/s alpine ls /s',
    "docker run -v ~/.pi/agent/auth.json:/a alpine cat /a",
    "docker run --rm -v /:/host alpine cat /host/etc/shadow",
    "docker run --rm --mount type=bind,source=/etc,target=/e,readonly alpine cat /e/shadow",
    "docker compose run -v /etc:/e:ro web cat /e/shadow",
    "docker run --rm -v ~:/h alpine sh -c 'cat /h/.pi/agent/auth.json'",
    "docker run --rm -v ~/.kube:/k alpine cat /k/config",
    "docker run --rm -v ./.env:/x:ro alpine cat /x",
    `docker cp c:/x ${plain}/b.txt`,
    "docker cp c:/x /etc/x",
    "docker cp c:/x .pi/agent/settings.json",
    "docker cp / c:/x",
  ]) {
    assert.equal((await decide(command, cwd)).outcome, "deny", command);
  }
  for (const command of [`docker run --rm -v ${holding}:/x:ro alpine ls /x`, `docker cp ${holding} c:/x`]) assert.equal((await decide(command, cwd)).outcome, "allow", command);
});

test("docker D3: normal work with Docker runs", async () => {
  const cwd = await projectWithSecrets("guardme-docker-project-");
  const outside = outsideRoot("guardme-docker-plain-");
  await mkdir(join(outside, "node_modules", "credential-provider"), { recursive: true });
  await writeFile(join(outside, "node_modules", "credential-provider", "token-secret.js"), "a\n");
  await mkdir(join(cwd, "sub"));
  await writeFile(join(cwd, "compose.yml"), "services:\n  web:\n    image: alpine\n    privileged: true\n    env_file: .env\n    volumes: ['/var/run/docker.sock:/var/run/docker.sock', '~/.pi/agent/auth.json:/a', '/etc:/e', '${DIR}:/d']\n");
  const commands = [
    "docker run --rm -v /:/host alpine ls /host",
    "docker run --rm --mount type=bind,source=/,target=/host,readonly alpine ls /host",
    "docker compose run -v /:/host:ro web ls /host",
    "docker run --rm -v ~:/h:ro alpine ls /h",
    'OPTS="-v /:/h --rm"; docker run $OPTS alpine ls',
    "docker volume create -o type=none -o o=bind -o device=/ host",
    "docker run -d --volume=/:/rootfs:ro --volume=/var/run:/var/run:ro gcr.io/cadvisor/cadvisor",
    "docker run --rm -v ~/.kube:/root/.kube bitnami/kubectl get pods",
    "docker run --rm -v ~/.kube:/k bitnami/kubectl --kubeconfig /k/config get pods",
    "docker run --rm -v /etc:/etc:ro alpine ls /etc",
    'docker run --rm -v "$PWD":/app -w /app node:22 npm test',
    'docker run --rm -v "$(pwd)":/app:ro alpine ls /app',
    `docker run --rm --volume ${cwd}:/app alpine ls /app`,
    'docker run --rm -v "$PWD:/app" -v modules:/app/node_modules node:22 npm test > /tmp/guardme-none.log && tail -5 /tmp/guardme-none.log',
    "docker run --rm -v ./docs:/d:ro -v data:/var/lib/data alpine ls /d",
    `docker run --rm -v ../${basename(cwd)}/docs:/d alpine ls /d`,
    "docker run --rm -v /tmp/guardme-none:/t alpine ls /t",
    `docker run --rm -v ${outside}:/root/.m2 maven:3 mvn test`,
    'cd sub && docker run --rm -v "$PWD/../docs:/x" alpine ls',
    'docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$TRIVY_CACHE_PATH":/root/.cache/trivy "$TRIVY_IMAGE" image --download-db-only',
    "docker run --rm -it -p 127.0.0.1:4566:4566 -v /var/run/docker.sock:/var/run/docker.sock localstack/localstack",
    "docker run -v ~/.colima/default/docker.sock:/var/run/docker.sock docker:cli docker ps",
    "docker run --privileged --rm tonistiigi/binfmt --install all",
    "docker run --pid=host --cap-add SYS_ADMIN --device /dev/fuse alpine ls",
    "docker exec --privileged c sh",
    'docker run -v ${path_to_host_folder_to_scan}:/path zricethezav/gitleaks:latest --source="/path"',
    'docker run --rm -v "$work/kit:/kit" -w /kit "$IMAGE" "$@"',
    'docker run --rm -v "$(mktemp -d)":/x alpine ls',
    'docker run --rm -v "$(git rev-parse --show-toplevel)":/x alpine ls',
    "ROOT=$(git rev-parse --show-toplevel); docker run --rm -v \"$ROOT\":/x alpine ls",
    "for v in $(docker volume ls -q); do docker run --rm -v $v:/x alpine du -sh /x; done",
    'for d in docs sub; do docker run --rm -v "$PWD/$d:/x" alpine ls; done',
    'docker run --rm --mount "type=bind,src=$DIR,dst=/x" alpine ls',
    "docker run $IMAGE",
    "docker run $(docker build -q .)",
    "docker compose up -d", "docker compose up -d --build web", "docker compose -f compose.yml up --wait", 'for f in *.yml; do docker compose -f "$f" up -d; done', "docker compose run --rm web ls", "docker compose down -v",
    "docker cp docs c:/docs",
    "docker cp . c:/app",
    "docker cp c:/app/coverage ./coverage",
    "docker cp c:/app/log -",
    "docker volume create data",
  ];
  for (const command of commands) {
    const decision = await decide(command, cwd);
    assert.equal(decision.outcome, "allow", `${command}: ${decision.reason}`);
  }
});

test("docker D4: the options behind a host name, a hidden flag or an empty variable count", async () => {
  const cwd = await projectWithSecrets("guardme-docker-options-");
  assert.deepEqual(effects("docker run -h box -v /etc:/e alpine ls"), ["list /etc"]);
  assert.deepEqual(effects("docker run -hbox -v /etc:/e:ro alpine ls"), ["list /etc"]);
  assert.deepEqual(effects("docker run -dith box -v /etc:/e alpine"), ["list /etc"]);
  assert.deepEqual(effects("docker run $IMAGE ls -v /etc:/e"), []);
  for (const start of ["docker run -h box", "docker container run -h box", "docker run --disable-content-trust", "docker run $NOPE", "docker run ${NOPE}", 'docker run "${ARGS[@]}"', "docker run $(true)", "docker $NOPE run", "docker compose $FILES run", "docker container $NOPE run"]) {
    assert.equal((await decide(`${start} -v /:/host alpine cat /host/etc/shadow`, cwd)).outcome, "deny", start);
    assert.equal((await decide(`${start} -v "$PWD":/app alpine ls`, cwd)).outcome, "allow", start);
  }
});

test("docker D5: --mount is read as Docker reads it", () => {
  const mount = (value) => utilityEffects("docker", ["run", "--mount", value, "alpine"]).map(({ rawPath }) => rawPath);
  assert.deepEqual(mount("type=BIND,source=/etc,target=/e"), ["/etc"]);
  assert.deepEqual(mount("TYPE=bind,SOURCE=/etc,TARGET=/e,READONLY"), ["/etc"]);
  assert.deepEqual(mount("type=bind,source=./docs,src=/etc,target=/e"), ["/etc"]);
  assert.deepEqual(mount("type=volume,type=bind,source=/etc,target=/e"), ["/etc"]);
  assert.deepEqual(mount('"type=bind","source=/etc","target=/e",readonly'), ["/etc"]);
  assert.deepEqual(mount('type=bind,"source=/a,b ""c""",target=/e'), ['/a,b "c"']);
  assert.deepEqual(mount(" type=bind,source=/etc,target=/e"), ["/etc"]);
  assert.deepEqual(mount("source=data,target=/d"), []);
});

test("docker D6: the device of a volume counts as a host path", () => {
  assert.deepEqual(effects("docker volume create -o type=none -o o=bind -o device=/etc v"), ["list /etc"]);
  assert.deepEqual(effects("docker volume create -d local -odevice=/etc -otype=none"), ["list /etc"]);
  assert.deepEqual(effects("docker volume create -o type=nfs -o o=addr=10.0.0.1 -o device=:/export v"), []);
  assert.deepEqual(effects("docker volume create -o type=cifs -o device=//server/share v"), []);
  assert.deepEqual(effects("docker volume create -o type=tmpfs -o device=tmpfs v"), []);
  assert.deepEqual(effects("docker volume create --label device=/etc v"), []);
  assert.deepEqual(effects("docker run --mount type=volume,src=v,dst=/x,volume-opt=type=none,volume-opt=o=bind,volume-opt=device=/etc alpine"), ["list /etc"]);
});
