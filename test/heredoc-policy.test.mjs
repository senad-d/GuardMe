import assert from "node:assert/strict";
import test from "node:test";

import { createBuiltInDefaultPolicy, createEmptyPolicyConfig } from "../src/config/schema.ts";
import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { classifyShellCommand, commandRuleMatchCandidates, detectLocalScriptExecutions, extractExecutableCommandSegments, tokenizeShellCommand } from "../src/policy/commands.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { prepareShellHeredocs } from "../src/policy/heredocs.ts";

const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

function evaluate(command, selectedPolicy = policy) {
  const classified = classifyShellCommand(command);
  return evaluatePolicyRequest({
    policy: selectedPolicy, commandClassification: classified,
    request: { toolName: "bash", action: classified.primaryAction, cwd: process.cwd(), command,
      targets: classified.targetPaths.map((raw) => ({ kind: "path", raw })) },
  });
}

const diagnostic = [
  "node --input-type=module <<'NODE'",
  "import { classifyShellCommand } from './src/policy/commands.ts';",
  "const samples = [",
  "  `mkdir -p .task21-verification; curl --head https://nodejs.org`,",
  "  `git diff --check; shasum -a 256 apps/api/package.json`",
  "];",
  "for (const [index, sample] of samples.entries()) {",
  "  console.log(JSON.stringify({index, command: classifyShellCommand(sample)}));",
  "}",
  "NODE",
].join("\n");

test("quoted Node diagnostics are one interpreter segment, not JavaScript-shaped shell commands", () => {
  assert.equal(evaluate(diagnostic).outcome, "allow");
  const segments = extractExecutableCommandSegments(diagnostic);
  assert.equal(segments.length, 1);
  assert.equal(segments[0].commandName, "node");
  assert.deepEqual(detectLocalScriptExecutions(diagnostic), []);
  assert.ok(!commandRuleMatchCandidates(diagnostic).some((candidate) => /^(?:import|curl|mkdir|shasum|git)\b/u.test(candidate)));
});

test("quoted heredoc data is not expanded by the shell", () => {
  for (const delimiter of ["'DATA'", '"DATA"', "\\DATA", "D'AT'A"]) {
    const command = `cat <<${delimiter}\n$(aws s3 ls)\n\`gcloud projects list\`\n.env\nDATA`;
    assert.equal(evaluate(command).outcome, "allow", delimiter);
    assert.deepEqual(extractExecutableCommandSegments(command).map((segment) => segment.commandName), ["cat"]);
  }
  assert.equal(evaluate("node <<'JS'\nconsole.log(`literal $(aws s3 ls)`);\nJS").outcome, "deny"); // Existing interpreter cloud-literal guard remains conservative.
});

test("interpreter stdin retains credential environment and destructive-code checks", () => {
  for (const body of [
    "console.log(process.env);",
    "require('fs').readFileSync('.env');",
    "require('child_process').execSync('aws s3 ls');",
  ]) {
    assert.equal(evaluate(`node <<'JS'\n${body}\nJS`).outcome, "deny", body);
  }
  assert.equal(evaluate("node <<'JS'\nrequire('fs').rmSync('build', {recursive: true});\nJS").outcome, "coach");
  assert.equal(evaluate("python3 <<'PY'\nprint(1 + 1)\nPY").outcome, "allow");
  assert.equal(evaluate("python3 <<'PY'\nimport os\nprint(os.environ)\nPY").outcome, "deny");
});

test("shell heredocs and trailing commands remain executable policy segments", () => {
  assert.equal(evaluate("bash -s <<'SH'\npwd\ngit diff --check\nSH").outcome, "allow");
  assert.equal(evaluate("sh <<'SH'\naws s3 ls\nSH").outcome, "deny");
  assert.equal(evaluate("sh <<'SH'\nfind build -delete\nSH").outcome, "coach");
  assert.equal(evaluate("node <<'JS'\nconsole.log(1)\nJS\naws s3 ls").outcome, "deny");
  assert.equal(evaluate("node <<'JS'; aws s3 ls\nconsole.log(1)\nJS").outcome, "deny");
  assert.equal(evaluate("node <<'JS' > .env\nconsole.log(1)\nJS").outcome, "deny");
  assert.equal(evaluate("node <<'JS' < .env\nconsole.log(1)\nJS").outcome, "deny");
});

test("multiple quoted documents and tab stripping preserve boundaries", () => {
  assert.equal(evaluate("cat <<'A' <<'B'\nfirst\nA\nsecond\nB\ngit diff --check").outcome, "allow");
  assert.equal(evaluate("node <<-'JS'\n\tconsole.log(1);\n\tJS\ngit diff --check").outcome, "allow");
  assert.equal(evaluate("node 0<<'JS'\nconsole.log(1);\nJS").outcome, "allow");
  assert.equal(evaluate("cat <<'A'; node <<'B'\ntext\nA\nconsole.log(1);\nB").outcome, "allow");
  assert.equal(evaluate("cat <<'A'\ntext\nA\ncat <<'B'\ntext\nB\ncat .env").outcome, "deny");
});

test("unsupported and malformed heredocs fail closed with an explicit diagnostic", () => {
  for (const command of [
    "node <<'JS'\nconsole.log(1);", "node <<'JS'\nconsole.log(1);\n JS",
    "cat <<'EOF'", "cat <<EOF\n$(aws s3 ls)\nEOF", "cat <<EOF\n'$(aws s3 ls)'\nEOF",
    "cat <<'EOF' | sh\naws s3 ls\nEOF", "node 3<<'EOF'\nconsole.log(1);\nEOF",
    "node -- <<'EOF'\nconsole.log(1);\nEOF", "unknown-tool <<'EOF'\ntext\nEOF",
  ]) {
    const classified = classifyShellCommand(command);
    assert.equal(classified.hardDenied, true, command);
    assert.match(classified.reason, /heredoc/i, command);
    assert.equal(evaluate(command).outcome, "deny", command);
  }
});

test("delimiter escape handling and analysis-only body quoting preserve literal text", () => {
  const body = String.raw`console.log("it's quoted: \\ and '");`;
  const tokens = tokenizeShellCommand(["node <<'JS'", body, "JS"].join("\n"));
  assert.equal(tokens[tokens.indexOf("--eval") + 1], body);
  assert.equal(evaluate("cat <<''\nbody\n\npwd").outcome, "allow");
  assert.equal(evaluate(String.raw`cat <<"E\$F"` + "\nbody\nE$F").outcome, "allow");
  for (const command of [
    "cat <<'OPEN\nbody\nOPEN", 'cat <<"OPEN\rbody\nOPEN',
    String.raw`cat <<"BAD\q"` + "\nbody\nBADq",
    String.raw`cat <<\ `, "cat <<" + String.fromCodePoint(92),
  ]) {
    assert.match(prepareShellHeredocs(command).error, /heredoc/i, command);
  }
});

test("quoted shell strings and comments are not mistaken for heredoc openers", () => {
  for (const command of ["printf '%s' '<<EOF'", 'node -e "console.log(\'<<EOF\')"', "echo hello # <<'EOF'"]) {
    assert.equal(prepareShellHeredocs(command).command, command);
    assert.equal(prepareShellHeredocs(command).error, undefined);
  }
});

test("prefix assignments before a heredoc consumer keep the body inspectable", () => {
  for (const command of [
    "PATH=\"$PWD/node_modules/.bin:$PATH\" node --input-type=module <<'JS'\nconsole.log(1)\nJS",
    "FOO=1 BAR=\"a b\" python3 - <<'PY'\nprint(1)\nPY",
    "env FOO=1 node <<'JS'\nconsole.log(1)\nJS",
    "env A= B=two C=\"three four\" D='five six' node <<'JS'\nconsole.log(1)\nJS",
  ]) {
    assert.equal(evaluate(command).outcome, "allow", command);
  }
  assert.equal(evaluate("FOO=1 node <<'JS'\nconsole.log(process.env.HOME)\nJS").outcome, "deny");
  assert.equal(evaluate("FOO=1 bash <<'SH'\naws s3 ls\nSH").outcome, "deny");
  assert.match(prepareShellHeredocs("FOO=1 evil <<'X'\ndata\nX").error ?? "", /consumer/);
  assert.match(prepareShellHeredocs("env node <<'X'\ndata\nX").error ?? "", /consumer/);
});

test("prefix assignments inside command substitutions and before deny-ruled commands are matched", () => {
  assert.equal(evaluate("out=$(FOO=1 npm test)").outcome, "allow");
  assert.equal(evaluate("out=$(PATH=\"$PWD/node_modules/.bin:$PATH\" npm test 2>&1)").outcome, "allow");
  for (const command of ["FOO=1 sudo ls", "( FOO=1 sudo ls )", "A=1 B=2 git credential fill", "out=$(FOO=1 aws s3 ls)"]) {
    assert.equal(evaluate(command).outcome, "deny", command);
  }
});

const boundaryDocumentName = (id, description) => "shell boundaries before code: " + id + " " + description;

function observeBoundaryDocuments(command) {
  const documents = [];
  const prepared = prepareShellHeredocs(command, (document) => documents.push(document));
  return { documents, prepared };
}

const boundaryDocumentRulePolicy = (rules) => mergePolicyConfigs([
  sourcePolicyConfig("builtin", createBuiltInDefaultPolicy()),
  sourcePolicyConfig("local", { ...createEmptyPolicyConfig(), ...rules }),
]).config;

test(boundaryDocumentName("R30.1", "an unsupported double-quoted delimiter escape cannot publish a boundary"), () => {
  const command = "cat <<\"A\\'B\"\nplain data\nA'B\n";
  const { documents, prepared } = observeBoundaryDocuments(command);
  assert.match(prepared.error ?? "", /heredoc/i);
  assert.deepEqual(documents, []);
  const { hardDenied, inspectionError, reason } = classifyShellCommand(command);
  assert.deepEqual([hardDenied, inspectionError], [true, "syntax"]);
  assert.match(reason, /heredoc/i);
});

test(boundaryDocumentName("R30.2", "quote removal preserves header, original line endings and the next command"), () => {
  for (const rawMarker of ["'TAG'", "\\TAG"]) {
    const header = "cat <<  " + rawMarker;
    const delivered = "first\r\nsecond\n";
    const unit = header + "\n" + delivered + "TAG\n";
    const command = unit + "label-next";
    const { documents, prepared } = observeBoundaryDocuments(command);
    assert.equal(prepared.error, undefined);
    assert.deepEqual(documents, [{ start: 4, markerStart: 8, end: header.length, marker: "TAG", text: delivered }]);
    assert.deepEqual(prepared.ranges, [{ start: 0, end: unit.length }]);
    assert.deepEqual(prepared.bodies, [{ start: header.length + 1, end: unit.length }]);
    const next = extractExecutableCommandSegments(command).find(({ commandName }) => commandName === "label-next");
    assert.deepEqual(next?.argv, ["label-next"]);
    assert.equal(next.effectiveWords[0].start, unit.length);
    const result = evaluate(command, boundaryDocumentRulePolicy({ denyCommands: [{ pattern: "label-next", reason: "Synthetic next label" }] }));
    assert.deepEqual([result.outcome, result.reason], ["deny", "Synthetic next label"]);
  }
});

test(boundaryDocumentName("R30.3", "two documents notify in header order and keep the tab-stripping operator"), () => {
  const header = "cat <<'A' 0<<- 'B'";
  const prefix = header + "\nfirst\nA\n\tsecond\n\t\tthird\n\tB\n";
  const command = prefix + "next";
  const { documents, prepared } = observeBoundaryDocuments(command);
  assert.equal(prepared.error, undefined);
  assert.deepEqual(documents, [
    { start: 4, markerStart: 6, end: 9, marker: "A", text: "first\n" },
    { start: 10, markerStart: 15, end: header.length, marker: "B", text: "second\nthird\n" },
  ]);
  assert.deepEqual(prepared.bodies, [{ start: header.length + 1, end: prefix.length }]);
  const [carrier] = extractExecutableCommandSegments(command);
  assert.deepEqual(carrier?.invocation?.redirects.map(({ operator }) => operator), ["<<", "0<<-"]);
});

test(boundaryDocumentName("R30.4", "a later bad document publishes no callbacks, even with an exact grant"), () => {
  const first = "cat <<'FIRST'\ndata\nFIRST\n";
  for (const rest of ["cat <<'SECOND'\nmore\n", "cat <<SECOND\nmore\nSECOND\n"]) {
    const command = first + rest;
    const events = [];
    const { documents, prepared } = observeBoundaryDocuments(command);
    const classified = classifyShellCommand(command, (...event) => events.push(event));
    assert.deepEqual([documents, events, prepared.ranges, prepared.bodies], [[], [], undefined, undefined]);
    assert.match(prepared.error ?? "", /heredoc/i);
    assert.deepEqual([classified.inspectionError, classified.hardDenied], ["syntax", true]);
    assert.deepEqual(extractExecutableCommandSegments(command), []);
    const granted = boundaryDocumentRulePolicy({ allowCommands: [{ pattern: command }] });
    assert.equal(evaluate(command, granted).outcome, "deny");
  }
});

test(boundaryDocumentName("R30.5", "unsupported document routing fails specifically; quoted and comment text are data"), () => {
  for (const head of ["cat <<TAG", "label-tool <<'TAG'", "cat 3<<'TAG'", "printf label | cat <<'TAG'"]) {
    const command = head + "\nplain data\nTAG\n";
    const { documents, prepared } = observeBoundaryDocuments(command);
    const classified = classifyShellCommand(command);
    assert.match(prepared.error ?? "", /heredoc/i, head);
    assert.deepEqual([documents, classified.inspectionError, classified.hardDenied], [[], "syntax", true], head);
  }
  const harmless = "echo '<<TAG' # <<'TAG'\nnext";
  const { documents, prepared } = observeBoundaryDocuments(harmless);
  assert.deepEqual([documents, prepared.error, prepared.command], [[], undefined, harmless]);
  assert.deepEqual(extractExecutableCommandSegments(harmless).map(({ argv }) => argv), [["echo", "<<TAG"], ["next"]]);
});

test(boundaryDocumentName("R30.6", "only executable literal stdin reaches the inspector, without synthetic argv"), () => {
  for (const [head, body, isCode] of [["cat", "plain  label", false], ["sh -s", ": label  two", true], ["python3 -", "# label  two", true]]) {
    const prefix = head + " <<'DOC'\n" + body + "\nDOC\n";
    const command = prefix + "next";
    const events = [];
    const classified = classifyShellCommand(command, (...event) => events.push(event));
    assert.deepEqual(events, isCode ? [["stdin", body + "\n"]] : [], head);
    assert.deepEqual(classified.pathAccesses, [], head);
    const segments = extractExecutableCommandSegments(command);
    const carrier = segments.find(({ commandName }) => commandName === head.split(" ")[0]);
    assert.deepEqual(carrier?.argv, head.split(" "), head);
    const next = segments.find(({ commandName }) => commandName === "next");
    assert.equal(next?.effectiveWords[0]?.start, prefix.length, head);
  }
});
