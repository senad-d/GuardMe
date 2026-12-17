import assert from "node:assert/strict";
import test from "node:test";

import {
  classifyShellCommand, commandRuleMatchCandidates, commandSegmentRuleMatchCandidates,
  detectLocalScriptExecutions, detectPackageScriptExecutions, extractExecutableCommandSegments,
  runsCodeFromInput, segmentRunsCodeFromInput,
} from "../src/policy/commands.ts";
import { detectInterpreterScriptExecutions } from "../src/policy/interpreter-scripts.ts";

const name = (id, description) => "shell boundaries before code: " + id + " " + description;

function observe(command) {
  const events = [];
  const result = classifyShellCommand(command, (...source) => events.push(source));
  return { events, result };
}

function effects(classification) {
  return classification.pathAccesses.map(({ action, rawPath }) => action + ":" + rawPath).sort();
}

function stdinFor(command) {
  return extractExecutableCommandSegments(command).find(({ commandName }) => commandName === "sh")?.invocation?.stdin;
}

test(name("R66.5", "quoted separators and operators cannot consume the next line's command"), () => {
  const first = "label ';' '|' '>'";
  for (const gap of ["\n", ";\n", ";\n\n"]) {
    const command = first + gap + "next 'two words'";
    const segments = extractExecutableCommandSegments(command);
    assert.deepEqual(segments.map(({ argv }) => argv), [["label", ";", "|", ">"], ["next", "two words"]]);
    assert.deepEqual(segments.map(({ originalText }) => originalText), [first, "next 'two words'"]);
    assert.deepEqual(effects(classifyShellCommand(command)), []);
  }
});

test(name("R14.1", "a leading redirect keeps executable and operand; a file-only unit retains its write"), () => {
  const prefix = "> out.txt";
  const command = prefix + " cat in.txt";
  const [segment] = extractExecutableCommandSegments(command);
  assert.deepEqual(segment?.argv, ["cat", "in.txt"]);
  assert.ok(commandRuleMatchCandidates(command).includes("cat in.txt"));
  assert.deepEqual(effects(classifyShellCommand(command)), ["read:in.txt", "write:out.txt"]);
  assert.deepEqual(extractExecutableCommandSegments(prefix), []);
  assert.deepEqual(effects(classifyShellCommand(prefix)), ["write:out.txt"]);
});

test(name("R14.5", "outer file effects and the underlying executable survive existing boundaries"), () => {
  for (const unit of ["{ cat item.txt; }", "(cat item.txt)", "while false; do cat item.txt; done", "sh -c 'cat item.txt'"]) {
    const command = unit + " < in.txt > out.txt";
    const segments = extractExecutableCommandSegments(command);
    assert.deepEqual(segments.find(({ commandName }) => commandName === "cat")?.argv, ["cat", "item.txt"], command);
    assert.deepEqual(effects(classifyShellCommand(command)), ["read:in.txt", "read:item.txt", "write:out.txt"], command);
  }
});

test(name("R14.6", "fd effects are not path operands and quoted redirect values still are"), () => {
  for (const [suffix, expected] of [
    [" 2>&1 3>&2- 4>&-", ["read:item.txt"]],
    [" >& out.txt", ["read:item.txt", "write:out.txt"]],
    [" > '>'", ["read:item.txt", "write:>"]],
  ]) {
    const command = "cat item.txt" + suffix;
    const [segment] = extractExecutableCommandSegments(command);
    assert.deepEqual(segment?.argv, ["cat", "item.txt"], command);
    assert.ok(segment.invocation.redirects.every(({ target }) => target.role === "word"), command);
    assert.deepEqual(effects(classifyShellCommand(command)), expected, command);
  }
});

test(name("R12.1", "literal and empty here-strings deliver one final newline to the inspector"), () => {
  for (const [argument, expected] of [["': label  two'", ": label  two\n"], ["''", "\n"]]) {
    const command = "sh -s <<< " + argument;
    const { events, result } = observe(command);
    assert.deepEqual(events, [["stdin", expected]]);
    assert.deepEqual(effects(result), []);
    const [carrier] = extractExecutableCommandSegments(command);
    assert.deepEqual(carrier?.argv, ["sh", "-s"]);
  }
});

test(name("R12.2", "stdin selection ignores labels bound to another fd in either order"), () => {
  for (const suffix of ["0<<< ': main' 3<<< ': side'", "3<<< ': side' 0<<< ': main'"]) {
    const command = "sh -s " + suffix;
    assert.deepEqual([stdinFor(command), observe(command).events], ["here-string", [["stdin", ": main\n"]]]);
  }
  const other = "sh -s 3<<< ': side'";
  const { result, events } = observe(other);
  assert.deepEqual([stdinFor(other), events, result.review?.mode], ["none", [], "once"]);
});

test(name("R12.3", "stdin copies snapshot a binding before or after rebind; moves keep its program"), () => {
  for (const [routing, label] of [
    ["3<<< ': first' 0<&3 3<<< ': next'", "first"],
    ["3<<< ': first' 3<<< ': next' 0<&3", "next"],
    ["3<<< ': first' 0<&3-", "first"],
  ]) {
    const command = "sh -s " + routing;
    assert.deepEqual([stdinFor(command), observe(command).events], ["here-string", [["stdin", ": " + label + "\n"]]]);
  }
  const moved = observe("sh -s 3<<< ': first' 0<&3- 0<&3");
  assert.deepEqual([moved.result.inspectionError, moved.events], ["source", []]);
});

test(name("R12.4", "input replacement keeps file reads but inspects only the final source"), () => {
  const literal = observe("sh -s < first.txt < next.txt <<< ': label'");
  const file = observe("sh -s <<< ': label' < first.txt < next.txt");
  assert.deepEqual(literal.events, [["stdin", ": label\n"]]);
  assert.deepEqual([file.events, file.result.review?.mode], [[], "once"]);
  for (const { result } of [literal, file]) assert.deepEqual(effects(result), ["read:first.txt", "read:next.txt"]);
});

test(name("R12.5", "stdin pipe review is local and an overriding literal is inspected"), () => {
  const command = "printf label | sh -s; node --version";
  assert.equal(runsCodeFromInput(command), true);
  assert.equal(segmentRunsCodeFromInput("sh -s", command), true);
  assert.equal(segmentRunsCodeFromInput("node --version", command), false);
  const pipe = observe(command);
  assert.deepEqual([pipe.result.review?.mode, pipe.events], ["once", []]);
  const override = observe("printf label | sh -s <<< ': override'; node --version");
  assert.deepEqual([override.result.review, override.events], [undefined, [["stdin", ": override\n"]]]);
});

test(name("R12.7", "data consumers and explicit script files do not inspect literal stdin"), () => {
  for (const head of ["cat", "wc -l", "sh sample.sh", "python3 sample.py", "sh -s"]) {
    const executable = head === "sh -s";
    const command = head + " <<< ': label'";
    const { result, events } = observe(command);
    assert.equal(runsCodeFromInput(command), executable, command);
    assert.equal(segmentRunsCodeFromInput(command, command), executable, command);
    assert.deepEqual(events, executable ? [["stdin", ": label\n"]] : [], command);
    assert.equal(result.review, undefined, command);
  }
});

test(name("R12.8", "syntax-only and print modes are reader-specific, not guessed for interactive modes"), () => {
  for (const head of ["bash -n", "bash --help", "node -v", "python3 -V"]) {
    const command = head + " <<< '# label'";
    const { events, result } = observe(command);
    assert.deepEqual([runsCodeFromInput(command), events, result.review], [false, [], undefined], head);
  }
  for (const head of ["bash -in", "python3 -v"]) {
    const command = head + " <<< '# label'";
    assert.equal(runsCodeFromInput(command), true, head);
    assert.deepEqual(observe(command).events, [["stdin", "# label\n"]], head);
  }
});

test(name("R23.2", "wrapped path and basename deny views retain empty and operator data"), () => {
  const command = 'command ./bin/label-tool "<" > out.txt "" "two words"';
  const [segment] = extractExecutableCommandSegments(command);
  assert.deepEqual(segment?.argv, ["./bin/label-tool", "<", "", "two words"]);
  const deny = commandRuleMatchCandidates(command);
  assert.ok(deny.includes('./bin/label-tool "<" "" "two words"'));
  assert.ok(deny.includes('label-tool "<" "" "two words"'));
  assert.ok(segment.matchCandidates.includes('label-tool "<" "" "two words"'));
  assert.deepEqual(effects(classifyShellCommand(command)), ["write:out.txt"]);
});

test(name("R25.1", "shell command-string option selects the intact operand across an interleaved redirect"), () => {
  const { events, result } = observe("sh -c > out.txt ': label  two'");
  assert.deepEqual(events, [["shell", ": label  two"]]);
  assert.deepEqual(effects(result), ["write:out.txt"]);
});

test(name("R25.2", "inline code selects one value, not intervening redirects or subsequent arguments"), () => {
  const { events, result } = observe("< in.txt python3 -c > out.txt '# label  two' extra 'two words'");
  assert.deepEqual(events, [["inline", "# label  two"]]);
  assert.deepEqual(effects(result), ["read:in.txt", "write:out.txt"]);
});

test(name("R25.3", "empty shell and inline operands are distinct from missing required data"), () => {
  for (const [head, kind] of [["sh -c", "shell"], ["python3 -c", "inline"]]) {
    const empty = observe(head + " ''");
    assert.deepEqual([empty.events, empty.result.inspectionError], [[[kind, ""]], undefined], head);
    const missing = observe(head + " > out.txt");
    assert.deepEqual([missing.events, missing.result.inspectionError, missing.result.hardDenied], [[], "source", true], head);
  }
});

test("Node print mode does not hide any literal eval operand", () => {
  for (const [command, code] of [
    ["node -p -e 'process.env'", ["process.env"]],
    ["node -pe 'process.env'", ["process.env"]],
    ["node --print --eval='process.env'", ["process.env"]],
    ["node -e 'console.log(1)' -e 'console.log(process.env)'", ["console.log(1)", "console.log(process.env)"]],
    ["node -p 'process.env'", ["process.env"]],
  ]) {
    const { result, events } = observe(command);
    assert.equal(result.hardDenied, true, command);
    assert.deepEqual(events, code.map((text) => ["inline", text]), command);
  }
  assert.deepEqual(observe("node -p -e '1' -- -e 'not code'").events, [["inline", "1"]]);
});

test("common runtime options preserve file selection or print and exit", () => {
  for (const options of ["--experimental-vm-modules", "--watch", "--inspect", "--inspect=localhost:9229", "--new-flag", "--new-flag=example"]) {
    const command = `node ${options} sample.js`;
    assert.deepEqual(detectInterpreterScriptExecutions(command).map(({ rawPath }) => rawPath), ["sample.js"], command);
    assert.equal(classifyShellCommand(command).inspectionError, undefined, command);
  }
  for (const command of ["ruby -v", "php -v"]) {
    assert.equal(classifyShellCommand(command).inspectionError, undefined, command);
    assert.equal(runsCodeFromInput(command), false, command);
  }
  const ambiguous = classifyShellCommand("node -Z sample.js");
  assert.deepEqual([ambiguous.hardDenied, ambiguous.review?.mode], [false, "once"]);
});

test(name("R25.4", "attached and separated source positions exclude option-like script arguments"), () => {
  for (const command of ["node --eval='// label  two' extra", "node --eval '// label  two' extra"]) {
    assert.deepEqual(observe(command).events, [["inline", "// label  two"]]);
    assert.deepEqual(detectInterpreterScriptExecutions(command), []);
  }
  for (const command of ["python3 sample.py -c '# not source'", "python3 -- sample.py -c '# not source'"]) {
    assert.deepEqual(observe(command).events, []);
    assert.deepEqual(detectInterpreterScriptExecutions(command).map(({ rawPath }) => rawPath), ["sample.py"]);
  }
});

test(name("R25.5", "recognized option values are consumed, and a dynamic option fails closed"), () => {
  const known = observe("python3 --check-hash-based-pycs always -W default -c '# label'");
  assert.deepEqual([known.events, known.result.inspectionError], [[["inline", "# label"]], undefined]);
  const command = 'python3 "$FLAG" option-value -c "# label"';
  const unknown = observe(command);
  assert.deepEqual([unknown.events, unknown.result.inspectionError, unknown.result.hardDenied], [[], "source", true]);
  assert.deepEqual(detectInterpreterScriptExecutions(command), []);
});

test(name("R25.7", "local, package and interpreter selectors are insensitive to interleaved redirects"), () => {
  for (const [plain, redirected, selector, field, target, argv] of [
    ["./sample.sh 'two words'", "< in.txt ./sample.sh > out.txt 'two words'", detectLocalScriptExecutions, "rawPath", "./sample.sh", ["./sample.sh", "two words"]],
    ["npm run sample -- 'two words'", "npm run > out.txt sample < in.txt -- 'two words'", detectPackageScriptExecutions, "scriptName", "sample", ["npm", "run", "sample", "--", "two words"]],
    ["python3 sample.py 'two words'", "python3 < in.txt sample.py > out.txt 'two words'", detectInterpreterScriptExecutions, "rawPath", "sample.py", ["python3", "sample.py", "two words"]],
  ]) {
    assert.deepEqual([selector(plain).map((item) => item[field]), selector(redirected).map((item) => item[field])], [[target], [target]], plain);
    assert.deepEqual(extractExecutableCommandSegments(redirected)[0]?.argv, argv, plain);
    assert.deepEqual(observe(redirected).events, [], plain);
    assert.ok(commandSegmentRuleMatchCandidates(redirected).every((candidate) => !candidate.startsWith("out.txt")), plain);
  }
});

test("shell boundaries rework: R25 Bash single dash ends options before selection of a file", () => {
  const command = "bash - < input.txt 'script label.sh'";
  assert.equal(extractExecutableCommandSegments(command)[0]?.programSource.kind, "file");
  assert.deepEqual(detectLocalScriptExecutions(command).map(({ rawPath }) => rawPath), ["script label.sh"]);
  assert.equal(runsCodeFromInput(command), false);
  for (const stdin of ["bash -s - script.sh <<< ':'", "bash - <<< ':'"]) {
    assert.deepEqual(detectLocalScriptExecutions(stdin), []);
    assert.deepEqual(observe(stdin).events, [["stdin", ":\n"]]);
  }
});

test("shell boundaries rework: R25 existing runner file selection stays separate from non-file modes", () => {
  const file = "uv run --python 3.12 python3 > out.txt 'script label.py' -c extra";
  assert.deepEqual(detectInterpreterScriptExecutions(file).map(({ rawPath }) => rawPath), ["script label.py"]);
  for (const args of ["--help", "-c '# label'", "-"]) {
    assert.deepEqual(detectInterpreterScriptExecutions(`uv run python3 ${args}`), []);
  }
});

test(name("R25.selected-file", "a quoted operator-like filename remains the selected interpreter file"), () => {
  for (const command of ["python3 '<sample.py'", "python3 < in.txt '<sample.py' > out.txt"]) {
    const [segment] = extractExecutableCommandSegments(command);
    assert.deepEqual(segment?.argv, ["python3", "<sample.py"], command);
    assert.equal(segment?.programSource.kind, "file", command);
    assert.equal(segment.programSource.word.value, "<sample.py", command);
    assert.deepEqual(detectInterpreterScriptExecutions(command).map(({ rawPath }) => rawPath), ["<sample.py"], command);
    assert.deepEqual(observe(command).events, [], command);
  }
});

test(name("R25.rework", "only program operands with known word boundaries can require review"), () => {
  for (const invocation of ["sh -c", "python3 -c"]) {
    for (const operand of ['"$LABEL"', `"\${LABEL}"`]) {
      const command = `${invocation} ${operand}`;
      const { result, events } = observe(command);
      assert.deepEqual([result.inspectionError, result.review?.mode, result.hardDenied, events], [undefined, "once", false, []], command);
    }
    for (const operand of ["$LABEL", '"$@"']) {
      const command = `${invocation} ${operand}`;
      const { result, events } = observe(command);
      assert.deepEqual([result.inspectionError, result.review, result.hardDenied, events], ["source", undefined, true, []], command);
    }
  }
});

test(name("R23.backend", "effective denials do not turn a deeper prefix into a new exact grant"), () => {
  const command = 'command env LABEL=ok label-tool "two words"';
  const [segment] = extractExecutableCommandSegments(command);
  assert.ok(segment.matchCandidates.includes('label-tool "two words"'));
  assert.ok(!segment.allowCandidates.includes('label-tool "two words"'));
});

test(name("R12.backend", "a literal program with an incomplete connector cannot pass as empty"), () => {
  const { events, result } = observe("sh -s <<< 'echo label |'");
  assert.deepEqual(events, [["stdin", "echo label |\n"]]);
  assert.deepEqual([result.inspectionError, result.hardDenied], ["syntax", true]);
});


test(name("R67.merge", "native metadata skips only directly eligible occurrences during script selection"), () => {
  const command = "env -C staging ./label-bin wrapped; ./label-bin direct; sh -c './label-bin nested'";
  const scripts = detectLocalScriptExecutions(command, ["./label-bin"]);
  assert.deepEqual(scripts.map(({ invocation }) => invocation), ["./label-bin wrapped", "./label-bin nested"]);
});
