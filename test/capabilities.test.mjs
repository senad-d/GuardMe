import assert from "node:assert/strict";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { commandCapability } from "../src/policy/capabilities.ts";
import { classifyShellCommand } from "../src/policy/commands.ts";
import { evaluatePolicyRequest, isAgentAutomaticApprovalEligible } from "../src/policy/evaluate.ts";

const words = (text) => text.split(" ").filter(Boolean).map((value) => ({ value, dynamic: /^[$`]/u.test(value) }));
const verdict = (command) => {
  const [name, ...rest] = command.split(" ");
  return commandCapability(name, words(rest.join(" ")))?.kind ?? "ordinary";
};
const verdicts = (commands) => Object.fromEntries(commands.map((command) => [command, verdict(command)]));
const every = (commands, kind) => Object.fromEntries(commands.map((command) => [command, kind]));

const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

function decide(command, warned = false) {
  const classified = classifyShellCommand(command);
  const request = { toolName: "bash", action: classified.primaryAction, cwd: "/work/project", command, targets: [], riskHint: classified.risk };
  const first = evaluatePolicyRequest({ policy, request, commandClassification: classified });
  return warned && first.outcome === "coach"
    ? evaluatePolicyRequest({ policy, request, commandClassification: classified, warnedFingerprints: new Set([first.fingerprint]) })
    : first;
}

test("capabilities D1: a listing of the shell variables counts as a listing of the environment, an assignment and an option do not", () => {
  const listings = ["export", "export -p", "export $names", "set", "set $x", "declare", "declare -p", "declare -x", "typeset", "typeset -p"];
  const ordinary = ["export NAME=value", "export NAME", "export -n NAME", "set -e", "set -euo pipefail", "set -o", "set +x", "set -- a b", "set -- $x", "set -e $x", "declare -p NAME", "declare -f", "declare -F"];
  assert.deepEqual(verdicts([...listings, ...ordinary]), { ...every(listings, "environment"), ...every(ordinary, "ordinary") });
});

test("capabilities D2: a process listing with environments is refused, every other form is not", () => {
  const shown = ["ps e", "ps eww", "ps auxe", "ps axe", "ps wwe -p 1", "ps -E", "ps -fE", "ps -o pid,command e"];
  const ordinary = [
    "ps", "ps aux", "ps -ef", "ps -e", "ps -eo pid,etime,command", "ps -p 1 -o command", "ps -u steve", "ps -C node", "ps axo pid,comm", "ps -o etime= -p 1",
    "ps --sort=-pcpu", "ps --user steve", "ps -t pts/0", "ps faux", "ps -ejH",
  ];
  assert.deepEqual(verdicts([...shown, ...ordinary]), { ...every(shown, "deny"), ...every(ordinary, "ordinary") });
});

test("capabilities D3: no GitHub CLI form prints or hands out the stored token", () => {
  const refused = ["gh auth token", "gh auth token -h github.com", "gh auth status -t", "gh auth status --show-token", "gh auth status -h github.com -t", "gh auth git-credential get"];
  const ordinary = ["gh auth status", "gh auth status -h github.com", "gh pr list", "gh pr view 1 --json title -t x", "gh api user"];
  assert.deepEqual(verdicts([...refused, ...ordinary]), { ...every(refused, "deny"), ...every(ordinary, "ordinary") });
});

test("capabilities D4: Pi's credentials are refused, its packages and a new session need a person", () => {
  const refused = ["pi auth print-api-key --provider openai", "pi auth print-bearer-token --provider x", "pi auth login anthropic", "pi auth logout anthropic", "pi auth check --provider x --credentials", "pi --offline auth status"];
  const asked = [
    "pi", "pi -p hi", "pi --no-extensions -p hi", "pi --agent-dir /tmp/a -p hi", "pi --mode rpc", "pi --mode rpc --no-tools", "pi --no-tools", "pi -p --no-tools --tools bash hi",
    "pi install npm:tool", "pi remove npm:@senad-d/guardme", "pi uninstall npm:x", "pi update", "pi config", "pi mcp add x",
  ];
  const ordinary = [
    "pi --version", "pi -v", "pi --help", "pi list", "pi --list-models", "pi --list-models sonnet", "pi install --help", "pi --export s.jsonl out.html", "pi auth --help",
    "pi auth check --provider x", "pi auth check --provider x --json", "pi -p --no-tools hi", "pi -nt --print hi", "pi --mode json --no-tools hi", "pi --no-extensions -e . --offline --no-tools --no-session -p hi",
  ];
  assert.deepEqual(verdicts([...refused, ...asked, ...ordinary]), { ...every(refused, "deny"), ...every(asked, "review"), ...every(ordinary, "ordinary") });
});

test("capabilities D5: Compose prints its resolved file only as names or not at all", () => {
  const refused = ["docker compose config", "docker compose -f a.yml config", "docker --context x compose config", "docker compose config --format json", "docker compose convert", "docker-compose config", "docker compose config --environment", "docker compose config -q --environment"];
  const ordinary = ["docker compose config -q", "docker compose config --quiet", "docker compose -f a.yml config --services", "docker compose config --images", "docker compose up -d", "docker compose run app config", "docker run compose config", "docker ps", "docker-compose up"];
  assert.deepEqual(verdicts([...refused, ...ordinary]), { ...every(refused, "deny"), ...every(ordinary, "ordinary") });
});

test("capabilities D6: a filter or program that reads the environment counts as a listing of it", () => {
  const filter = (program, ...rest) => commandCapability("jq", [...rest, program].map((value) => ({ value, dynamic: false })))?.kind ?? "ordinary";
  for (const program of ["env", "env.HOME", "$ENV", "$ENV.PATH", "env|keys", "[env, 1]", "{a: env}", "\"\\(env.HOME)\""]) assert.equal(filter(program, "-n"), "environment", program);
  for (const program of [".env", ".environment", ".a.env.b", "{env: .x}", "{env}", "{name, env}", ".[] | select(.name == \"env\")", "has(\"env\")", ".[$env]"]) assert.equal(filter(program), "ordinary", program);
  assert.equal(commandCapability("jq", words("--arg env prod .[$env]")), undefined);
  assert.equal(commandCapability("jq", words("-f env")), undefined);
  const awk = (program, ...before) => commandCapability("awk", [...before, program, "file.txt"].map((value) => ({ value, dynamic: false })))?.kind ?? "ordinary";
  assert.equal(awk("BEGIN { print ENVIRON[\"HOME\"] }"), "environment");
  assert.equal(awk("{ print $1 }"), "ordinary");
  assert.equal(awk("{ print $1 }", "-v", "ENVIRON=1"), "ordinary");
  assert.deepEqual(verdicts(["npm run env", "npm run-script env", "npm --prefix app run env", "yarn env"]), every(["npm run env", "npm run-script env", "npm --prefix app run env", "yarn env"], "environment"));
  assert.deepEqual(verdicts(["npm run build", "npm test", "npm run env:check", "yarn build", "envsubst --variables $A"]), every(["npm run build", "npm test", "npm run env:check", "yarn build", "envsubst --variables $A"], "ordinary"));
  assert.equal(verdict("envsubst"), "review");
});

test("capabilities D7: the values of a cluster secret are refused, its name and other objects are not", () => {
  const refused = ["kubectl get secret x -o yaml", "kubectl get secrets -o json", "kubectl -n ns get secret,cm -o=jsonpath={.data}", "kubectl get secret/x -oyaml", "kubectl get secret x --template={{.data}}", "oc get secret x -o yaml"];
  const ordinary = ["kubectl get secrets", "kubectl get secret x -o name", "kubectl get secret -o wide", "kubectl get pods -o yaml", "kubectl get pods -n secret -o yaml", "kubectl get pod secret-reader -o yaml", "kubectl describe secret x", "kubectl apply -f get"];
  assert.deepEqual(verdicts([...refused, ...ordinary]), { ...every(refused, "deny"), ...every(ordinary, "ordinary") });
});

test("capabilities D8: a mode that lets every user write is refused in each spelling", () => {
  const refused = ["chmod 777 x", "chmod -R 777 .", "chmod 0777 x", "chmod 666 x", "chmod 1777 x", "chmod a+w x", "chmod o+w x", "chmod a=rwx x", "chmod ugo+rwx x", "chmod u+x,o+w x"];
  const ordinary = ["chmod +x run.sh", "chmod 755 run.sh", "chmod 644 x", "chmod 0750 x", "chmod u+w x", "chmod g+w,o-w x", "chmod -R u+rwX src", "chmod a+rx x", "chmod --reference=a b"];
  assert.deepEqual(verdicts([...refused, ...ordinary]), { ...every(refused, "deny"), ...every(ordinary, "ordinary") });
});

test("capabilities D14: Terraform, OpenTofu and Terragrunt show state and outputs only in the forms that hide sensitive values", () => {
  const shows = [
    "terraform output -json", "terraform output --json", "terraform output -raw name", "terraform output name", "terraform -chdir=infra output -json", "terraform output -no-color name",
    "terraform show -json", "terraform show -json plan.tfplan", "terraform show -no-color -json", "terraform state pull", "terraform -chdir=infra state pull",
    "tofu output -json", "tofu output name", "tofu show -json", "tofu state pull",
    "terragrunt output -json", "terragrunt run-all output -json", "terragrunt output vpc_id", "terragrunt show -json", "terragrunt state pull", "terragrunt --terragrunt-working-dir live output -raw name", "terragrunt output --terragrunt-non-interactive vpc_id",
  ];
  const hides = [
    "terraform output", "terraform output -no-color", "terraform -chdir=infra output", "terraform output -json=false", "terraform show", "terraform show plan.tfplan", "terraform state list",
    "terraform state show aws_s3_bucket.logs", "terraform plan -json", "terraform plan -out=plan.tfplan", "terraform validate -json", "terraform providers schema -json", "terraform version -json",
    "terraform fmt -check", "terraform init -backend=false", "terraform test", "terraform -version", "terraform", "tofu output", "tofu show", "tofu plan",
    "terragrunt output", "terragrunt plan", "terragrunt run-all plan", "terragrunt --terragrunt-working-dir live output", "terragrunt output --terragrunt-working-dir live", "terragrunt output --working-dir live",
  ];
  assert.deepEqual(verdicts([...shows, ...hides]), { ...every(shows, "deny"), ...every(hides, "ordinary") });
  for (const command of ["time terraform output -json", "cd infra && terraform output -json | jq .", "x=$(terraform output -raw name)", "bash -c 'terraform state pull'", "terraform show -json plan.tfplan > plan.json"]) {
    const decision = decide(command);
    assert.deepEqual([decision.outcome, decision.hard], ["deny", true], command);
  }
  assert.match(decide("terraform output -json").reason, /Run 'terraform output' alone/u);
  for (const command of ["terraform output", "cd infra && terraform validate && terraform plan -out=plan.tfplan", "terraform show plan.tfplan", "terraform state list"]) {
    assert.equal(decide(command).outcome, "allow", command);
  }
});

test("capabilities D9: a refused form stays refused inside a wrapper, a script line and a compound", () => {
  for (const command of ["timeout 5 ps e", "nohup ps -E &", "echo x; gh auth status -t", "xargs pi auth print-api-key < list.txt", "if true; then gh auth token; fi", "bash -c 'ps e'"]) {
    const decision = decide(command);
    assert.deepEqual([decision.outcome, decision.hard], ["deny", true], command);
  }
  for (const command of ["export NAME=value && echo ok", "ps aux | grep node", "gh auth status", "set -euo pipefail; ls", "docker compose config -q", "pi --version", "chmod +x run.sh"]) {
    assert.equal(decide(command).outcome, "allow", command);
  }
});

test("capabilities D15: a listing of the environment runs and is marked, wherever it stands in the call", () => {
  const listings = [
    "env", "env | sort", "printenv", "printenv -0", "printenv $NAME", "printenv | grep NODE", "export", "export -p", "true && export", "bash -c 'export -p'", "if true; then declare -p; fi", "command export",
    "set", "declare", "declare -x", "typeset", "typeset -p", "echo \"$(env)\"", "timeout 5 env", "nohup env &", "jq -n env", "jq -n '$ENV.PATH'", "awk 'BEGIN { print ENVIRON[\"HOME\"] }'", "npm run env", "yarn env",
    "node -e 'console.log(process.env)'", "python3 -c 'import os; print(os.environ)'", "ruby -e 'puts ENV.to_h'", "ls; env; ls",
  ];
  for (const command of listings) {
    assert.deepEqual([decide(command).outcome, classifyShellCommand(command).listsEnvironment], ["allow", true], command);
  }
  for (const command of ["env -0", "env NAME=value", "declare -p $NAME"]) {
    assert.deepEqual([decide(command).outcome, classifyShellCommand(command).listsEnvironment], ["coach", true], command);
  }
  const ordinary = ["printenv HOME", "printenv HOME PATH", "printenv --null HOME", "printenv HOME $NAME", "export NAME=value && echo ok", "env LABEL=x node app.js", "env -i node app.js", "set -euo pipefail; ls", "jq .name file.json", "ls", "echo env"];
  for (const command of ordinary) {
    assert.deepEqual([decide(command).outcome, classifyShellCommand(command).listsEnvironment], ["allow", undefined], command);
  }
  assert.deepEqual([decide("declare -p NAME").outcome, classifyShellCommand("declare -p NAME").listsEnvironment], ["coach", undefined]);
  assert.equal(decide("declare -x PATH=/synthetic/bin").outcome, "coach");
});

test("capabilities D10: a form that needs a person asks for this call only, and no agent retry stands in", () => {
  for (const command of ["pi -p hi", "timeout 60 pi -p hi", "pi remove npm:@senad-d/guardme", "envsubst < template.txt"]) {
    const first = decide(command);
    assert.deepEqual([first.outcome, first.reasonCode], ["coach", "inspection-review"], command);
    const asked = decide(command, true);
    assert.deepEqual([asked.outcome, asked.choices], ["needs-user-decision", ["allow-once", "deny-once"]], command);
    assert.equal(isAgentAutomaticApprovalEligible(asked), false, command);
  }
  const allowed = mergePolicyConfigs([sourcePolicyConfig("builtin", { ...createBuiltInDefaultPolicy(), allowCommands: [{ pattern: "pi -p hi" }] })]).config;
  const classified = classifyShellCommand("pi -p hi");
  const request = { toolName: "bash", action: classified.primaryAction, cwd: "/work/project", command: "pi -p hi", targets: [], riskHint: classified.risk };
  assert.equal(evaluatePolicyRequest({ policy: allowed, request, commandClassification: classified }).outcome, "coach");
});

test("capabilities D12: a release to a registry needs approval, a dry run and a read do not", () => {
  for (const command of ["npm publish", "npm publish --access public", "pnpm publish", "yarn npm publish", "bun publish", "cargo publish", "npm unpublish pkg", "npm access set status=public pkg", "npm token create", "npm owner add user pkg",
    "git push --delete origin old", "git push origin :old", "git push --mirror", "gh repo delete o/r", "gh secret set NAME -b x", "gh release delete v1", "gh api -X DELETE repos/o/r"]) {
    const decision = decide(command);
    assert.deepEqual([decision.outcome, decision.risk], ["coach", "dangerous"], command);
  }
  for (const command of ["npm publish --dry-run", "npm publish --dry-run --json", "cargo publish --dry-run", "npm pack", "npm access get status pkg", "npm token list", "npm owner ls pkg", "npm view pkg version",
    "git push", "git push origin main", "git push -u origin feature/x", "git push origin HEAD:main", "git push --tags", "gh repo view", "gh secret list", "gh release view v1", "gh api repos/o/r"]) {
    assert.equal(decide(command).outcome, "allow", command);
  }
});

test("capabilities D11: a deny rule that names the same form keeps its own label", () => {
  const decision = decide("chmod 777 /tmp/file");
  assert.deepEqual([decision.outcome, decision.matchedRules[0]?.category], ["deny", "denyCommands"]);
  assert.equal(decide("chmod -R 0777 .").matchedRules[0]?.category, "hardDeny");
});

test("capabilities D13: the built-in rules keep more credential stores from every tool and command", async () => {
  const { mapToolCallToPolicyRequest } = await import("../src/events/register-guard.ts");
  const { outsideRoot } = await import("./support/outside-root.mjs");
  const { join } = await import("node:path");
  const root = outsideRoot("guardme-credential-stores-");
  const { mkdir } = await import("node:fs/promises");
  await mkdir(join(root, "project"));
  const ruling = async (toolName, input) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName, input }, join(root, "project"));
    assert.ok("request" in mapped, JSON.stringify(input));
    const decision = evaluatePolicyRequest({ policy, ...mapped });
    return decision.outcome === "deny" ? decision.matchedRules[0]?.category : decision.outcome;
  };
  const stores = [
    "~/.pgpass", "~/.my.cnf", "~/.mylogin.cnf", "~/.config/rclone/rclone.conf", "~/.m2/settings.xml", "~/.m2/settings-security.xml", "~/.gradle/gradle.properties",
    "~/.claude.json", "~/.codex/auth.json", "~/.pi/agent/models.json", "~/.pi/agent/mcp-auth.json", "~/.boto", "~/.s3cfg", "~/.config/doctl/config.yaml", "~/.wrangler/config/default.toml", "~/.fly/config.yml",
    "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d/extra",
  ];
  for (const path of stores) {
    assert.equal(await ruling("read", { path }), "protectedCredentialPaths", path);
    assert.equal(await ruling("bash", { command: `cat ${path}` }), "protectedCredentialPaths", path);
    assert.equal(await ruling("bash", { command: `sort ${path}` }), "protectedCredentialPaths", path);
  }
  for (const path of ["/etc/passwd", "/etc/hosts", "~/.gitconfig", "~/.pi/agent/settings.json", "~/.pi/agent/mcp.json", "~/.m2/repository/a.pom", "~/.gradle/caches/a.bin"]) {
    assert.equal(await ruling("read", { path }), "allow", path);
    assert.equal(await ruling("bash", { command: `cat ${path}` }), "allow", path);
  }
});
