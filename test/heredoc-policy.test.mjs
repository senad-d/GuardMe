import assert from "node:assert/strict";
import test from "node:test";

import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { classifyShellCommand, commandRuleMatchCandidates, detectLocalScriptExecutions, extractExecutableCommandSegments, tokenizeShellCommand } from "../src/policy/commands.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { prepareShellHeredocs } from "../src/policy/heredocs.ts";

const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

function evaluate(command) {
  const classified = classifyShellCommand(command);
  return evaluatePolicyRequest({
    policy, commandClassification: classified,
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
  assert.equal(evaluate("node <<'JS'\nconsole.log(`literal $(aws s3 ls)`);\nJS").outcome, "allow");
});

test("interpreter stdin retains credential environment and destructive-code checks", () => {
  for (const body of [
    "require('fs').readFileSync('/proc/self/environ');",
    "require('fs').readFileSync('.env');",
    "require('child_process').execSync('aws s3 ls');",
  ]) {
    assert.equal(evaluate(`node <<'JS'\n${body}\nJS`).outcome, "deny", body);
  }
  assert.equal(evaluate("node <<'JS'\nrequire('fs').rmSync('build', {recursive: true});\nJS").outcome, "coach");
  assert.equal(evaluate("python3 <<'PY'\nprint(1 + 1)\nPY").outcome, "allow");
  assert.equal(classifyShellCommand("python3 <<'PY'\nprint(1 + 1)\nPY").listsEnvironment, undefined);
  for (const command of ["node <<'JS'\nconsole.log(process.env);\nJS", "python3 <<'PY'\nimport os\nprint(os.environ)\nPY"]) {
    assert.deepEqual([evaluate(command).outcome, classifyShellCommand(command).listsEnvironment], ["allow", true], command);
  }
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

test("malformed heredocs fail closed and an unknown consumer asks once, with an explicit diagnostic", () => {
  for (const command of [
    "node <<'JS'\nconsole.log(1);", "node <<'JS'\nconsole.log(1);\n JS",
    "cat <<'EOF'", "cat <<EOF\n$(aws s3 ls)\nEOF", "cat <<EOF\n'$(aws s3 ls)'\nEOF",
    "cat <<'EOF' | sh\naws s3 ls\nEOF", "node 3<<'EOF'\nconsole.log(1);\nEOF",
    "node -- <<'EOF'\nrequire('fs').readFileSync('.env');\nEOF", "unknown-tool <<'EOF'\ncat .env\nEOF",
  ]) {
    const classified = classifyShellCommand(command);
    assert.equal(classified.hardDenied, true, command);
    assert.match(classified.reason, /heredoc/i, command);
    assert.equal(evaluate(command).outcome, "deny", command);
  }
  for (const command of ["node -- <<'EOF'\nconsole.log(1);\nEOF", "unknown-tool <<'EOF'\ntext\nEOF"]) {
    const classified = classifyShellCommand(command);
    assert.deepEqual([classified.hardDenied, classified.inspectionError, classified.review?.mode], [false, "source", "once"], command);
    assert.match(classified.reason, /heredoc/i, command);
    assert.equal(evaluate(command).outcome, "coach", command);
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
    "FOO=1 BAR=\"a b\" python3 - <<'PY'\nprint(1)\nPY",
    "env FOO=1 node <<'JS'\nconsole.log(1)\nJS",
    "env A= B=two C=\"three four\" D='five six' node <<'JS'\nconsole.log(1)\nJS",
  ]) {
    assert.equal(evaluate(command).outcome, "allow", command);
  }
  const searchPath = "PATH=\"$PWD/node_modules/.bin:$PATH\" node --input-type=module <<'JS'\nconsole.log(1)\nJS";
  const decision = evaluate(searchPath);
  assert.equal(decision.outcome, "allow", decision.reason);
  assert.equal(extractExecutableCommandSegments(searchPath)[0].programInspected, true);
  assert.equal(evaluate("FOO=1 node <<'JS'\nrequire('fs').readFileSync('.env')\nJS").outcome, "deny");
  assert.equal(classifyShellCommand("FOO=1 node <<'JS'\nconsole.log(process.env.HOME)\nJS").listsEnvironment, true);
  assert.equal(evaluate("FOO=1 bash <<'SH'\naws s3 ls\nSH").outcome, "deny");
  for (const command of ["FOO=1 evil <<'X'\ndata\nX", "env node <<'X'\ndata\nX"]) {
    assert.match(prepareShellHeredocs(command).doubt ?? "", /consumer/, command);
    assert.equal(evaluate(command).outcome, "coach", command);
  }
  assert.equal(evaluate("env node <<'X'\nrequire('fs').readFileSync('.env')\nX").outcome, "deny");
});

test("prefix assignments inside command substitutions and before deny-ruled commands are matched", () => {
  assert.equal(evaluate("out=$(FOO=1 npm test)").outcome, "allow");
  assert.equal(evaluate("out=$(PATH=\"$PWD/node_modules/.bin:$PATH\" npm test 2>&1)").outcome, "allow");
  for (const command of ["FOO=1 sudo ls", "( FOO=1 sudo ls )", "A=1 B=2 git credential fill", "out=$(FOO=1 aws s3 ls)"]) {
    assert.equal(evaluate(command).outcome, "deny", command);
  }
});


function inspectDocument(command) {
  const headers = [];
  const prepared = prepareShellHeredocs(command, (header) => headers.push(header));
  return { headers, prepared };
}

function decideDocument(command, rules) {
  const configured = mergePolicyConfigs([
    sourcePolicyConfig("builtin", { ...createBuiltInDefaultPolicy(), ...rules }),
  ]).config;
  return evaluatePolicyRequest({
    policy: configured,
    request: { toolName: "bash", action: "shell", cwd: process.cwd(), command, targets: [] },
  });
}

test("shell boundaries rework: R30.1 invalid delimiter escaping yields no inspection boundary", () => {
  const input = 'cat <<"NOT\\\'SUPPORTED"\nplain text\n';
  const { headers, prepared } = inspectDocument(input);
  assert.match(prepared.error ?? "", /unsupported heredoc delimiters/iu);
  assert.deepEqual(headers, []);
  const classified = classifyShellCommand(input);
  assert.deepEqual([classified.hardDenied, classified.inspectionError], [true, "syntax"]);
  assert.match(classified.reason, /heredoc/iu);
});

test("shell boundaries rework: R30.2 the literal span ends before the next independently checked label", () => {
  const delimiter = "L'AB'\\EL";
  const before = `cat << ${delimiter}\n`;
  const text = "line with CRLF\r\nline with LF\n";
  const unit = `${before}${text}LABEL\n`;
  const next = "echo 'next label'";
  const input = unit + next;
  const { headers, prepared } = inspectDocument(input);
  assert.equal(prepared.error, undefined);
  assert.deepEqual(headers, [{ start: 4, markerStart: 7, end: before.length - 1, marker: "LABEL", text }]);
  assert.deepEqual(prepared.ranges, [{ start: 0, end: unit.length }]);
  assert.deepEqual(prepared.bodies, [{ start: before.length, end: unit.length }]);
  assert.deepEqual(extractExecutableCommandSegments(input).map(({ argv }) => argv), [["cat"], ["echo", "next label"]]);
  const denied = decideDocument(input, {
    allowCommands: [{ pattern: input }],
    denyCommands: [{ pattern: next, reason: "Synthetic trailing label policy" }],
  });
  assert.deepEqual([denied.outcome, denied.reason], ["deny", "Synthetic trailing label policy"]);
});

test("shell boundaries rework: R30.3 headers keep order and tab stripping keeps each original operator", () => {
  const header = "cat <<'LEFT' 0<<- 'RIGHT'\n";
  const input = `${header}left value\nLEFT\n\t right value\n\tRIGHT\n`;
  const { headers, prepared } = inspectDocument(input);
  assert.equal(prepared.error, undefined);
  assert.deepEqual(headers.map(({ start, markerStart, end, marker, text }) => [
    start, input.slice(start, markerStart), input.slice(markerStart, end), marker, text,
  ]), [
    [4, "<<", "'LEFT'", "LEFT", "left value\n"],
    [13, "0<<- ", "'RIGHT'", "RIGHT", " right value\n"],
  ]);
  assert.deepEqual(prepared.bodies, [{ start: header.length, end: input.length }]);
  const [segment] = extractExecutableCommandSegments(input);
  assert.deepEqual(segment?.invocation.redirects.map(({ operator }) => operator), ["<<", "0<<-"]);
});

test("shell boundaries rework: R30.4 a later unfinished document prevents all callbacks and exact approval", () => {
  const input = "cat <<'FIRST'\nfirst value\nFIRST\ncat <<'SECOND'\nsecond value\n";
  const { headers, prepared } = inspectDocument(input);
  assert.deepEqual(headers, []);
  assert.match(prepared.error ?? "", /heredoc/iu);
  assert.deepEqual(extractExecutableCommandSegments(input), []);
  const denied = decideDocument(input, { allowCommands: [{ pattern: input }] });
  assert.equal(denied.outcome, "deny");
  assert.match(denied.reason, /heredoc/iu);
});

test("shell boundaries rework: R30.5 unsupported header routing is rejected or doubted, not confused with plain text", () => {
  const rejected = inspectDocument("cat 3<<'MARK'\ntext\nMARK\n");
  assert.match(rejected.prepared.error ?? "", /heredoc/iu);
  assert.deepEqual(rejected.headers, []);
  for (const [header, doubt] of [["cat <<MARK", /^$/u], ["label-tool <<'MARK'", /heredoc/iu], ["cat <<'MARK' | wc", /heredoc/iu]]) {
    const { headers, prepared } = inspectDocument(`${header}\ntext\nMARK\n`);
    assert.equal(prepared.error, undefined, header);
    assert.match(prepared.doubt ?? "", doubt, header);
    assert.deepEqual(headers.map(({ marker, text }) => [marker, text]), [["MARK", "text\n"]], header);
  }
  assert.match(inspectDocument("cat <<MARK\n$(echo text)\nMARK\n").prepared.doubt ?? "", /heredoc/iu);
  const plain = "printf '%s' '<<MARK' # <<'COMMENT'\n";
  assert.deepEqual(inspectDocument(plain), { headers: [], prepared: { command: plain, ranges: [], bodies: [] } });
});

test("shell boundaries rework: R30.6 only executable consumers inspect the exact document bytes", () => {
  for (const [argv, text, executable] of [
    [["wc", "-l"], "plain data\n", false],
    [["sh", "-s"], ": 'shell label'\n", true],
    [["python3", "-"], "# interpreter label\n", true],
  ]) {
    const unit = `${argv.join(" ")} <<'PAYLOAD'\n${text}PAYLOAD\n`;
    const input = `${unit}echo tail`;
    const observations = [];
    const classified = classifyShellCommand(input, (...source) => observations.push(source));
    assert.equal(classified.inspectionError, undefined);
    assert.deepEqual(observations, executable ? [["stdin", text]] : []);
    const segments = extractExecutableCommandSegments(input);
    assert.deepEqual(segments[0]?.argv, argv);
    const tail = segments.find(({ commandName }) => commandName === "echo");
    assert.equal(tail?.effectiveWords[0]?.start, unit.length);
  }
});
