import assert from "node:assert/strict";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { consoleExpressionReason, isHarmlessEnvName, isSecretEnvName, printedSecretVariable, scriptTracing, secretPrintReason } from "../src/policy/secret-env.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const ENVIRONMENT = { API_TOKEN: "synthetic", PGPASSWORD: "synthetic", SSHPASS: "synthetic", DATABASE_URL: "synthetic", TOKEN_FILE: "/run/token", HOME: "/home/agent", EMPTY_SECRET: "" };
const printed = (command) => printedSecretVariable(command, ENVIRONMENT)?.name;

test("secret values S1: a name says whether a variable usually holds a secret", () => {
  const secrets = [
    "NPM_TOKEN", "GITHUB_TOKEN", "GH_PAT", "ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "DOCKER_PASSWORD", "MYSQL_PWD", "SSH_PRIVATE_KEY",
    "BASIC_AUTH", "SESSION_COOKIE", "DATABASE_URL", "REDIS_URL", "MONGODB_URI", "DB_CONNECTION_STRING", "SENTRY_DSN", "api_key",
    "PROJECT_KEY_SECRET", "SUPABASE_SERVICE_ROLE_KEY", "RSA_PRIVATE_KEY", "STRIPE_SECRET_KEY", "INVITE_TOKEN", "NEXT_SECRET", "KEY", "SIGNING_KEYS",
    "PROJECT_API_KEY", "SITE_ADMIN_KEY",
    "PGPASSWORD", "SSHPASS", "DBPASS", "GITHUBTOKEN", "NPMTOKEN", "DBPASSWORD", "CLIENTSECRET", "SECRETKEY", "ACCESSKEY", "PRIVATEKEY", "dbPassword", "clientSecret", "accessToken", "db.password", "db-password", "spring.datasource.password",
  ];
  const plain = [
    "HOME", "PATH", "PWD", "OLDPWD", "USER", "NODE_ENV", "SSH_AUTH_SOCK", "AWS_ACCESS_KEY_ID", "GPG_KEY_ID", "TOKEN_FILE", "API_TOKEN_URL", "KEYCHAIN_PATH",
    "TOKENIZERS_PARALLELISM", "GIT_ASKPASS", "XAUTHORITY", "COOKIE_DOMAIN", "AUTH_MODE", "PUBLIC_URL", "API_URL", "MAX_TOKENS_FIELD", "PASSWORD_FIELD",
    "SONAR_PROJECT_KEY", "PROJECT_KEY", "MY_PROJECT_KEYS", "RSA_PUBLIC_KEY", "STRIPE_PUBLISHABLE_KEY", "RECAPTCHA_SITE_KEY", "SUPABASE_ANON_KEY", "sonar_project_key",
    "NEXT_PUBLIC_API_KEY", "NUXT_PUBLIC_TOKEN", "EXPO_PUBLIC_API_KEY", "VITE_STRIPE_KEY", "VITE_DATABASE_URL", "REACT_APP_TOKEN", "PUBLIC_API_TOKEN", "GATSBY_API_KEY",
    "PGPASSFILE", "COMPASS", "BYPASS", "SSH_ASKPASS", "MONKEY", "KEYBOARD", "publicKey", "tokenFile", "passwordField", "db.password.file", "authMode", "VSCODE_GIT_ASKPASS_NODE",
  ];
  assert.deepEqual(secrets.filter((name) => !isSecretEnvName(name)), []);
  assert.deepEqual(plain.filter(isSecretEnvName), []);
});

test("secret values S2: a command that prints a set secret is found in each spelling", () => {
  const prints = [
    "echo $API_TOKEN", 'echo "token: ${API_TOKEN}"', "printf '%s\\n' \"$API_TOKEN\"", "echo ${API_TOKEN:0:8}", "echo ${API_TOKEN#sk-}", "echo ${API_TOKEN:-none}",
    "echo $API_TOKEN | base64", "echo $API_TOKEN | head -c 8", "echo $API_TOKEN | cut -c1-4", "echo \"$API_TOKEN\" > /dev/stderr", 'echo "$API_TOKEN" >&2',
    'base64 <<< "$API_TOKEN"', 'cat <<< "$API_TOKEN"', "true && echo $DATABASE_URL", 'if true; then echo "x $API_TOKEN"; fi', "ls; echo $HOME $API_TOKEN",
    "echo $PGPASSWORD", "printenv PGPASSWORD", 'echo "$SSHPASS" | base64',
    "declare -p API_TOKEN", "typeset -p API_TOKEN", "printenv API_TOKEN", "printenv HOME API_TOKEN", "ls && printenv DATABASE_URL",
  ];
  assert.deepEqual(prints.filter((command) => printed(command) === undefined), []);
  assert.equal(printed("true && echo $DATABASE_URL"), "DATABASE_URL");
});

test("secret values S3: a test, a length, another use and an unset or plain variable stay as they are", () => {
  const silent = [
    "echo ${#API_TOKEN}", "echo ${API_TOKEN:+set}", "echo ${API_TOKEN+set}", '[ -n "$API_TOKEN" ] && echo set', "test -z \"$API_TOKEN\" || echo set", "echo '$API_TOKEN'",
    'curl -H "Authorization: Bearer $API_TOKEN" https://example.com', 'echo "$API_TOKEN" | wc -c', 'echo "$API_TOKEN" | docker login -u x --password-stdin',
    'echo "$API_TOKEN" > token.txt', 'echo "$API_TOKEN" >> "$TMPDIR/t"', "printf -v copy '%s' \"$API_TOKEN\"", 'gh auth login --with-token <<< "$API_TOKEN"',
    "echo $HOME", "echo $TOKEN_FILE", "echo $UNSET_TOKEN", "echo $EMPTY_SECRET", "echo API_TOKEN", "export API_TOKEN", "declare -p HOME", "npm test",
    "printenv HOME", "printenv TOKEN_FILE", "printenv UNSET_TOKEN", "printenv", "env",
  ];
  assert.deepEqual(silent.filter((command) => printed(command) !== undefined), []);
  const own = ["API_TOKEN=abc; echo $API_TOKEN", 'for API_TOKEN in a b; do echo "$API_TOKEN"; done', 'while read -r API_TOKEN; do echo "$API_TOKEN"; done < names.txt'];
  assert.deepEqual(own.filter((command) => printed(command) !== undefined), []);
  assert.equal(printedSecretVariable("echo $API_TOKEN", { HOME: "/home/agent" }), undefined);
});

test("secret values S5: whoever starts Pi can name more variables that hold a secret", () => {
  const environment = { ACME_LICENSE: "synthetic", SERVICE_URL: "synthetic", PLAIN: "x", GUARDME_SECRET_VARIABLES: "ACME_LICENSE, SERVICE_URL MISSING" };
  assert.equal(printedSecretVariable("echo $ACME_LICENSE", environment)?.name, "ACME_LICENSE");
  assert.equal(printedSecretVariable('printf "%s" "$SERVICE_URL"', environment)?.name, "SERVICE_URL");
  assert.equal(printedSecretVariable("echo $PLAIN $MISSING", environment), undefined);
  assert.equal(printedSecretVariable("echo $ACME_LICENSE", { ACME_LICENSE: "synthetic" }), undefined);
  assert.equal(printedSecretVariable("GUARDME_SECRET_VARIABLES= echo $ACME_LICENSE", environment)?.name, "ACME_LICENSE");
});

test("secret values S4: the guard refuses the print and says how to test the variable instead", async (t) => {
  const cwd = outsideRoot("guardme-secret-env-");
  process.env.GUARDME_TEST_API_TOKEN = "synthetic";
  t.after(() => { delete process.env.GUARDME_TEST_API_TOKEN; });
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const decide = async (command) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd);
    assert.ok("request" in mapped, command);
    return evaluatePolicyRequest({ policy, ...mapped });
  };
  for (const command of ["echo $GUARDME_TEST_API_TOKEN", 'npm test; echo "t=$GUARDME_TEST_API_TOKEN"', "echo $GUARDME_TEST_API_TOKEN | base64"]) {
    const decision = await decide(command);
    assert.deepEqual([decision.outcome, decision.hard, decision.matchedRules[0]?.category], ["deny", true, "hardDeny"], command);
    assert.match(decision.reason, /would print the value of \$GUARDME_TEST_API_TOKEN/u, command);
    assert.doesNotMatch(decision.reason, /synthetic/u, command);
  }
  for (const command of ['[ -n "$GUARDME_TEST_API_TOKEN" ] && echo set', "echo ${GUARDME_TEST_API_TOKEN:+set}", "echo $GUARDME_TEST_OTHER_TOKEN", "echo done"]) {
    assert.equal((await decide(command)).outcome, "allow", command);
  }
  assert.match(secretPrintReason({ name: "API_TOKEN", printer: "echo" }), /\[ -n "\$API_TOKEN" \] && echo set/u);
});

const shown = (command) => {
  const print = printedSecretVariable(command, ENVIRONMENT);
  return print ? [print.name, print.source ?? print.name, print.way ?? "print"].join(" ") : "silent";
};
const shows = (commands) => Object.fromEntries(commands.map((command) => [command, shown(command)]));
const all = (commands, result) => Object.fromEntries(commands.map((command) => [command, result]));

test("secret values S6: a secret that the call copies into another variable is found when the copy is printed", () => {
  const copies = [
    "x=$API_TOKEN; echo $x", 'x="$API_TOKEN"; printf \'%s\\n\' "$x"', "export x=$API_TOKEN; echo ${x:0:4}", "local x=${API_TOKEN}; echo $x", "readonly x=$API_TOKEN; echo $x",
    "printf -v x '%s' \"$API_TOKEN\"; echo \"$x\"", 'read -r x <<< "$API_TOKEN"; echo $x', 'for x in "$API_TOKEN"; do echo $x; done', "x=$API_TOKEN; echo $x | base64",
    'x=$API_TOKEN; base64 <<< "$x"', "x=$API_TOKEN; declare -p x", "x=$API_TOKEN; API_TOKEN=done; echo $x",
  ];
  assert.deepEqual(shows(copies), all(copies, "x API_TOKEN print"));
  assert.deepEqual(shows(["x=$API_TOKEN; y=$x; echo $y", "declare -n y=API_TOKEN; echo $y"]), all(["x=$API_TOKEN; y=$x; echo $y", "declare -n y=API_TOKEN; echo $y"], "y API_TOKEN print"));
  assert.deepEqual(shows(["n=API_TOKEN; echo ${!n}", "API_TOKEN=$API_TOKEN; echo $API_TOKEN"]), all(["n=API_TOKEN; echo ${!n}", "API_TOKEN=$API_TOKEN; echo $API_TOKEN"], "API_TOKEN API_TOKEN print"));
  const silent = [
    'x=$API_TOKEN; [ -n "$x" ] && echo set', 'x=$API_TOKEN; curl -H "A: $x" https://example.com', "x=${API_TOKEN:+set}; echo $x", "x=${#API_TOKEN}; echo $x", "x=$HOME; echo $x",
    "x=$API_TOKEN; echo done", 'x=$API_TOKEN; echo "$x" > token.txt', "n=HOME; echo ${!n}", "x=API_TOKEN; echo $x",
    'x=$(curl -sS -H "A: $API_TOKEN" https://example.com); echo "$x"', 'for x in $(curl -sS -H "A: $API_TOKEN" https://example.com); do echo $x; done',
    'x=`curl -sS -H "A: $API_TOKEN" https://example.com`; echo $x', 'x="code $(curl -o /dev/null -w "%{http_code}" -u "me:$API_TOKEN" https://example.com)"; echo $x',
  ];
  assert.deepEqual(shows(silent), all(silent, "silent"));
  assert.equal(shown('x="$(date) $API_TOKEN"; echo $x'), "x API_TOKEN print");
  assert.equal(shown('toString -v "$API_TOKEN"'), "silent");
  assert.match(secretPrintReason({ name: "x", printer: "echo", source: "API_TOKEN" }), /\$x, which this call sets from \$API_TOKEN.*\[ -n "\$API_TOKEN" \]/su);
});

test("secret values S7: a call that turns on tracing and uses a secret shows its value", () => {
  const traced = [
    'set -x; curl -H "A: $API_TOKEN" https://example.com', 'set -euxo pipefail; [ -n "$API_TOKEN" ] && echo set', "set -o xtrace; x=$API_TOKEN", 'set -o pipefail -x; : "$API_TOKEN"',
    "bash -xc 'curl -H \"A: $API_TOKEN\" https://example.com'", "sh -x -c 'test -n \"$API_TOKEN\"'", "bash -o xtrace -c ': $API_TOKEN'", 'set -x; npm test; echo "${API_TOKEN:-none}" > t.txt',
  ];
  assert.deepEqual(shows(traced), all(traced, "API_TOKEN API_TOKEN trace"));
  assert.equal(shown('set -x; x=$API_TOKEN; curl -H "A: $x" https://example.com'), "API_TOKEN API_TOKEN trace");
  const silent = [
    "set -x; ls", 'set -euo pipefail; curl -H "A: $API_TOKEN" https://example.com', 'set +x; curl -H "A: $API_TOKEN" https://example.com', "set -x; echo '$API_TOKEN'",
    "set -x; echo ${API_TOKEN:+set}", 'set -- -x "$API_TOKEN"', "bash -c ': $API_TOKEN' -x", 'bash run.sh -x "$API_TOKEN"', "set -x; echo $HOME",
  ];
  assert.deepEqual(shows(silent), all(silent, "silent"));
  assert.equal(shown('curl -H "A: $API_TOKEN" https://example.com'), "silent");
  assert.equal(printedSecretVariable('curl -H "A: $API_TOKEN" https://example.com', ENVIRONMENT, "bash -x")?.way, "trace");
  const starts = [
    ["bash -x run.sh", "", "bash -x"], ["sh -x ./run.sh", "", "sh -x"], ["bash -o xtrace run.sh", "", "bash -o xtrace"], ["bash --norc -x run.sh", "", "bash -x"],
    ["./run.sh", "#!/bin/bash -x\n", "bash -x"], ["./run.sh", "#!/usr/bin/env -S bash -eux\n", "bash -x"], ["./run.sh", "#! /bin/sh -x\n", "sh -x"],
    ["bash run.sh", "#!/bin/bash -x\n", undefined], ["./run.sh", "#!/bin/bash\n", undefined], ["./run.sh", "#!/usr/bin/env bash\n", undefined], ["sh run.sh -x", "", undefined],
    [". ./run.sh", "#!/bin/bash -x\n", undefined], ["./run.py", "#!/usr/bin/env python3 -x\n", undefined], ["bash -eo pipefail run.sh", "", undefined],
  ];
  for (const [invocation, content, tracer] of starts) assert.equal(scriptTracing(invocation, content), tracer, `${invocation} ${content}`);
  assert.match(secretPrintReason({ name: "API_TOKEN", printer: "set -x", way: "trace" }), /'set -x' makes the shell print each command with its values.*Leave tracing off/su);
});

test("secret values S8: a transfer tool that prints its request shows a secret in a header, a user or an address", () => {
  const requests = [
    'curl -v -H "Authorization: Bearer $API_TOKEN" https://example.com', 'curl -sv -H "Authorization: Bearer $API_TOKEN" https://example.com', 'curl --verbose -u "me:$API_TOKEN" https://example.com',
    'curl --trace-ascii - -H "A: $API_TOKEN" https://example.com', 'curl -H "A: $API_TOKEN" -v https://example.com', 'curl -o out.txt -v "https://example.com/?key=$API_TOKEN"',
    'curl -sSLv -d "token=$API_TOKEN" https://example.com', 'wget -d --header="A: $API_TOKEN" https://example.com', 'http -v GET example.com "Authorization:$API_TOKEN"',
  ];
  assert.deepEqual(shows(requests), all(requests, "API_TOKEN API_TOKEN request"));
  assert.equal(shown('h="Authorization: Bearer $API_TOKEN"; curl -v -H "$h" https://example.com'), "h API_TOKEN request");
  const silent = [
    'curl -sS -H "Authorization: Bearer $API_TOKEN" https://example.com', "curl -v https://example.com", 'curl -o v.txt -H "A: $API_TOKEN" https://example.com/v',
    'curl -H "A: $API_TOKEN" -o -v https://example.com', 'curl -X POST -d "v=$API_TOKEN" https://example.com', 'curl -sSfL -w "%{http_code}" -H "A: $API_TOKEN" https://example.com',
    'wget --header="A: $API_TOKEN" https://example.com', 'curl -H "A: $API_TOKEN" https://example.com -- -v', 'curl -v -H "Home: $HOME" https://example.com',
    'curl -ov.txt -H "A: $API_TOKEN" https://example.com', 'curl --user-agent -v -H "A: $API_TOKEN" https://example.com',
  ];
  assert.deepEqual(shows(silent), all(silent, "silent"));
  assert.match(secretPrintReason({ name: "API_TOKEN", printer: "curl", way: "request" }), /'curl' is set to print the request it sends.*without the verbose option/su);
});

test("secret values S9: a Terraform console takes its expressions from the text of the call, and none with 'nonsensitive'", () => {
  const refused = [
    "echo 'nonsensitive(var.password)' | terraform console", "terraform console <<< 'nonsensitive(local.key)'", "terraform console < expressions.txt", "cat expressions.txt | terraform console",
    'echo "$EXPRESSION" | tofu console', "terraform -chdir=infra console", "terragrunt console", "terragrunt run-all console", "printf '%s\\n' \"$1\" | terraform console -var-file=a.tfvars",
  ];
  assert.deepEqual(refused.filter((command) => consoleExpressionReason(command) === undefined), []);
  assert.match(consoleExpressionReason("echo 'nonsensitive(var.password)' | terraform console") ?? "", /'nonsensitive' in a 'terraform console' expression/u);
  assert.match(consoleExpressionReason("tofu console < expressions.txt") ?? "", /echo 'EXPRESSION' \| tofu console/u);
  const read = [
    "echo 'local.name' | terraform console", "printf 'local.name\\n' | terraform -chdir=infra console -var-file=a.tfvars", "terraform console <<< 'cidrsubnet(\"10.0.0.0/16\", 8, 2)'",
    "echo 'var.region' | tofu console", "terraform plan", "terraform output", "echo console", "terraform fmt console",
  ];
  assert.deepEqual(read.filter((command) => consoleExpressionReason(command) !== undefined), []);
});

test("secret values S10: the guard refuses a copy, a traced use and a printed request, and says what to do instead", async (t) => {
  const cwd = outsideRoot("guardme-secret-steps-");
  process.env.GUARDME_TEST_API_TOKEN = "synthetic";
  t.after(() => { delete process.env.GUARDME_TEST_API_TOKEN; });
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const decide = async (command) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd);
    assert.ok("request" in mapped, command);
    return evaluatePolicyRequest({ policy, ...mapped });
  };
  const refused = [
    ["x=$GUARDME_TEST_API_TOKEN; echo $x", /would print the value of \$x, which this call sets from \$GUARDME_TEST_API_TOKEN/u],
    ['set -x; curl -sS -H "A: $GUARDME_TEST_API_TOKEN" https://example.com', /'set -x' makes the shell print each command/u],
    ['curl -v -H "A: $GUARDME_TEST_API_TOKEN" https://example.com', /'curl' is set to print the request it sends/u],
    ["echo 'nonsensitive(var.password)' | terraform console", /'nonsensitive' in a 'terraform console' expression/u],
    ["terraform console < expressions.txt", /reads its expressions from a place GuardMe does not see/u],
  ];
  for (const [command, reason] of refused) {
    const decision = await decide(command);
    assert.deepEqual([decision.outcome, decision.hard, decision.matchedRules[0]?.category], ["deny", true, "hardDeny"], command);
    assert.match(decision.reason, reason, command);
    assert.doesNotMatch(decision.reason, /synthetic/u, command);
  }
  const allowed = [
    'x=$GUARDME_TEST_API_TOKEN; [ -n "$x" ] && echo set', 'curl -sS -H "A: $GUARDME_TEST_API_TOKEN" https://example.com', "set -x; ls", "curl -v https://example.com",
    "echo 'local.name' | terraform console",
  ];
  for (const command of allowed) assert.equal((await decide(command)).outcome, "allow", command);
});

test("secret values S11: a name says whether a listing of the environment may show the value", () => {
  const harmless = [
    "PATH", "HOME", "PWD", "OLDPWD", "USER", "SHELL", "LANG", "TERM", "EDITOR", "TZ", "NODE_ENV", "_", "Path", "LC_ALL", "XDG_CONFIG_HOME", "PI_OFFLINE", "pi_package_dir", "GUARDME_APPROVAL_MODE",
    "NVM_DIR", "npm_package_name", "npm_package_version", "TERM_SESSION_ID", "DOCKER_HOST", "AWS_REGION", "COMMAND_MODE", "HOMEBREW_PREFIX", "AUTH0_DOMAIN", "CONFIG_FILE", "NODE_PATH",
  ];
  const hidden = [
    "FOO", "HTTP_PROXY", "AWS_PROFILE", "NODE_OPTIONS", "PYTHONPATH", "NOT_XDG_VALUE", "MY_PI_SETTING", "API_URL", "PUBLIC_URL", "SLACK_WEBHOOK_URL", "REDIRECT_URI", "OTLP_ENDPOINT", "EXTRA_HEADER",
    "API_TOKEN", "pwd", "DATABASE_URL", "PI_DATABASE_URL", "PI_API_KEY", "GUARDME_PROBE_API_TOKEN", "XDG_SESSION_COOKIE", "LC_SECRET",
    "AWS_ACCESS_KEY_ID", "SSH_AUTH_SOCK", "TOKEN_FILE", "AUTH_MODE", "COOKIE_DOMAIN", "NEXT_PUBLIC_API_KEY", "SONAR_PROJECT_KEY", "VITE_STRIPE_KEY",
  ];
  assert.deepEqual(harmless.filter((name) => !isHarmlessEnvName(name)), []);
  assert.deepEqual(hidden.filter(isHarmlessEnvName), []);
});
