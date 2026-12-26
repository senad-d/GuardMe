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
    assert.deepEqual([result.hardDenied, result.listsEnvironment], [false, true], command);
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


test("child invocations before code: R66 labelled exec keeps literal argv, independent redirects and each script selection", () => {
  for (const [program, leadingArgs, selector, field, selected] of [
    ["./sample.sh", [], detectLocalScriptExecutions, "rawPath", "./sample.sh"],
    ["npm", ["run", "sample", "--"], detectPackageScriptExecutions, "scriptName", "sample"],
    ["python3", ["sample.py"], detectInterpreterScriptExecutions, "rawPath", "sample.py"],
  ]) {
    const direct = [program, ...leadingArgs, "'two  words'", "''", "< in.txt > out.txt"].join(" ");
    const wrapped = "command exec -cla ./label.sh -- " + direct;
    for (const command of [direct, wrapped]) {
      const [segment] = extractExecutableCommandSegments(command);
      assert.deepEqual(segment?.argv, [program, ...leadingArgs, "two  words", ""], command);
      assert.equal(segment.invocation.stdin, "data", command);
      assert.deepEqual(selector(command).map((script) => script[field]), [selected], command);
      const { result, events } = observe(command);
      assert.deepEqual([effects(result), events], [["read:in.txt", "write:out.txt"], []], command);
    }
  }
});

test("child invocations before code: R65 repeated invocations and redirect-only owners keep request-local IDs", () => {
  const twice = (unit) => [unit, unit];
  const command = [
    ...twice("printf '%s' $(cat sub.txt)"), ...twice("nice cat child.txt"), ...twice("> out.txt"),
    ...twice("./sample.sh"), ...twice("npm run sample"), ...twice("python3 sample.py"),
  ].join("; ");
  const snapshot = () => ({
    owners: extractExecutableCommandSegments(command).map(({ segmentId, commandName }) => [segmentId, commandName]),
    accesses: classifyShellCommand(command).pathAccesses.map(({ segmentId, rawPath }) => [segmentId, rawPath]),
    selectors: [detectLocalScriptExecutions, detectPackageScriptExecutions, detectInterpreterScriptExecutions]
      .map((select) => select(command).map(({ segmentId }) => segmentId)),
  });
  const first = snapshot();
  const [independent] = extractExecutableCommandSegments("cat independent.txt");
  assert.deepEqual({ first, independent: independent?.segmentId, repeated: snapshot() }, {
    first: {
      owners: [[0, "cat"], [1, "cat"], [2, "printf"], [3, "printf"], [4, "nice"], [5, "cat"], [6, "nice"], [7, "cat"],
        [10, "sample.sh"], [11, "sample.sh"], [12, "npm"], [13, "npm"], [14, "python3"], [15, "python3"]],
      accesses: [[0, "sub.txt"], [1, "sub.txt"], [5, "child.txt"], [7, "child.txt"], [8, "out.txt"], [9, "out.txt"]],
      selectors: [[10, 11], [12, 13], [14, 15]],
    },
    independent: 0,
    repeated: first,
  });
});

test("child invocations: R18 every find exec clause retains its own known operands beside placeholders", () => {
  const command = String.raw`find . -exec cat first.txt {} \; -exec cat second.txt {} \;`;
  const children = extractExecutableCommandSegments(command).filter(({ sourceKind }) => sourceKind === "find-exec");
  const result = classifyShellCommand(command);
  assert.deepEqual(children.map(({ segmentId, argv }) => [segmentId, argv]), [
    [1, ["cat", "first.txt", "{}"]], [2, ["cat", "second.txt", "{}"]],
  ]);
  assert.deepEqual(children.map(({ normalizedText }) => normalizedText), ["cat first.txt", "cat second.txt"]);
  assert.deepEqual(result.unresolvedChildren, [1, 2].map((segmentId) => ({ segmentId, kind: "arguments" })));
  assert.deepEqual(ownedEffects(result).slice(1), [
    [1, 0, "first.txt", "read"], [1, 1, ".", "read"],
    [2, 0, "second.txt", "read"], [2, 1, ".", "read"],
  ]);
});

test("R18 find/xargs: known find roots scope read-only child effects without resolving matches", () => {
  const cases = [
    ["-exec", "grep -l foo", "+"],
    ["-exec", "wc -l", "+"],
    ["-daystart -mtime 0 -exec", "wc -l", "+"],
    ["-noleaf -exec", "wc -l", "+"],
    ["-execdir", "cat", String.raw`\;`],
    ["-ok", "ls", String.raw`\;`],
    ["-exec", "echo", "+"],
    ["-exec", "head -n 2", "+"],
    ["-exec", "cat known.txt", "+"],
    ["-exec", "grep -l foo known.txt", "+"],
  ];
  for (const [option, command, terminator] of cases) {
    const raw = `find src ${option} ${command} {} ${terminator}`;
    const direct = classifyShellCommand(command + " src");
    const child = extractExecutableCommandSegments(raw).find(({ sourceKind }) => sourceKind === "find-exec");
    assert.ok(child, raw);
    assert.deepEqual([child.classification.kind, child.risk, child.action, child.targetPaths],
      [direct.kind, direct.risk, direct.primaryAction, direct.targetPaths], raw);
    assert.deepEqual(effects(child.classification), effects(direct), raw);
    assert.equal(child.argv.at(-1), "{}", raw);
    const wrapped = classifyShellCommand(raw);
    assert.deepEqual(wrapped.unresolvedChildren, [{ segmentId: child.segmentId, kind: "arguments" }], raw);
    assert.deepEqual([wrapped.inspectionError, wrapped.hardDenied, wrapped.review?.mode], [undefined, false, "once"], raw);
    assert.deepEqual(ownedEffects(wrapped).filter(([segmentId]) => segmentId === child.segmentId), ownedEffects(child.classification), raw);
  }
});

test("R18 find/xargs: a nested find retains a known delete alongside a reviewed runtime destination", () => {
  const command = "nice find dist -exec rm fixed.map {} +";
  const result = classifyShellCommand(command);
  const child = extractExecutableCommandSegments(command).find(({ commandName }) => commandName === "rm");
  assert.ok(child);
  assert.deepEqual(ownedEffects(result).filter(([segmentId]) => segmentId === child.segmentId), [[child.segmentId, 0, "fixed.map", "delete"]]);
  assert.deepEqual(result.unresolvedChildren, [{ segmentId: child.segmentId, kind: "destination" }]);
  assert.deepEqual([result.inspectionError, result.hardDenied, result.review?.mode], [undefined, false, "once"]);
});

test("R18 find/xargs: stdin-preserving GNU options retain the wc child and its known read", () => {
  const commands = [
    "ls src | xargs --show-limits wc -l known.txt",
    "find src -type f -print0 | xargs -0n1 wc -l known.txt",
    "find src -type f -print0 | xargs -0n 1 wc -l known.txt",
  ];
  for (const command of commands) {
    const child = extractExecutableCommandSegments(command).find(({ sourceKind }) => sourceKind === "wrapper");
    assert.deepEqual(child?.argv, ["wc", "-l", "known.txt"], command);
    const result = classifyShellCommand(command);
    assert.deepEqual(ownedEffects(result).filter(([segmentId]) => segmentId === child.segmentId), [[child.segmentId, 0, "known.txt", "read"]], command);
    assert.deepEqual([result.inspectionError, result.hardDenied, result.review?.mode], [undefined, false, "once"], command);
  }
});

test("R18 find/xargs: other unproven child sources still hard-deny", () => {
  for (const command of ["find src -exec cat {}", 'xargs cat "$FILE"', "xargs --arg-file=items.txt cat"]) {
    const result = classifyShellCommand(command);
    assert.deepEqual([result.inspectionError, result.hardDenied, result.review], ["source", true, undefined], command);
  }
});

test("R18 find/xargs: find predicate operands are not child action boundaries", () => {
  const command = "find src -name -exec -exec cat known.txt {} +";
  const children = extractExecutableCommandSegments(command).filter(({ sourceKind }) => sourceKind === "find-exec");
  assert.deepEqual(children.map(({ argv }) => argv), [["cat", "known.txt", "{}"]]);
  assert.deepEqual(effects(children[0].classification), ["read:known.txt", "read:src"]);
  assert.equal(classifyShellCommand(command).review?.mode, "once");
  assert.equal(classifyShellCommand("find src -unknown label -exec cat {} +").inspectionError, "source");
});

test("R18 find/xargs: an append needs a fixed program across wrappers", () => {
  for (const command of ["xargs python3", "xargs nice python3", "xargs nice", "xargs -I{} python3 -c {}"]) {
    const result = classifyShellCommand(command);
    assert.deepEqual([result.inspectionError, result.hardDenied, result.review], ["source", true, undefined], command);
  }
  const command = "xargs nice python3 sample.py";
  const child = extractExecutableCommandSegments(command).find(({ commandName }) => commandName === "python3");
  assert.equal(child?.programSource.kind, "file");
  const result = classifyShellCommand(command);
  assert.deepEqual([result.inspectionError, result.hardDenied, result.review?.mode], [undefined, false, "once"]);
});

test("R18 find/xargs: a one-item appended cp destination keeps the fixed source read", () => {
  for (const command of ["xargs -r -n 1 cp -- known.txt", "xargs -I{} cp -- known.txt {}"]) {
    const result = classifyShellCommand(command);
    const child = extractExecutableCommandSegments(command).find(({ commandName }) => commandName === "cp");
    assert.ok(child, command);
    assert.deepEqual(ownedEffects(result).filter(([segmentId]) => segmentId === child.segmentId), [[child.segmentId, 0, "known.txt", "read"]], command);
    assert.ok(result.unresolvedChildren.some(({ kind, segmentId }) => kind === "destination" && segmentId === child.segmentId), command);
    assert.deepEqual([result.inspectionError, result.hardDenied, result.review?.mode], [undefined, false, "once"], command);
  }
});

test("child invocations: R18 a projected package runner emits its child's program source once", () => {
  const { events, result } = observe("npx node -e '1 + 1'");
  assert.deepEqual([events, result.inspectionError], [[["inline", "1 + 1"]], undefined]);
  const [runner, child] = extractExecutableCommandSegments("npx node sample.js");
  assert.deepEqual(detectInterpreterScriptExecutions("npx node sample.js").map(({ segmentId }) => segmentId), [child.segmentId]);
  assert.notEqual(runner.segmentId, child.segmentId);
});

test("child invocations: R65 only units with effects or invocations reserve owner IDs", () => {
  const command = "exec -cl; LABEL=note; > out.txt; cat next.txt";
  assert.deepEqual(extractExecutableCommandSegments(command).map(({ segmentId }) => segmentId), [1]);
  assert.deepEqual(ownedEffects(classifyShellCommand(command)), [[0, 0, "out.txt", "write"], [1, 0, "next.txt", "read"]]);
});

test("child invocations: R18 forwarded stdin code is inspected without copying caller redirects", () => {
  for (const head of ["nice sh -s", "env -S 'sh -s'"]) {
    const command = `${head} <<< 'cat in.txt' > out.txt`;
    const { events, result } = observe(command);
    assert.deepEqual(events, [["stdin", "cat in.txt\n"]]);
    assert.deepEqual(ownedEffects(result), [[0, 0, "out.txt", "write"], [2, 0, "in.txt", "read"]]);
    assert.ok(commandRuleMatchCandidates(command).includes("cat in.txt"));
  }
});

test("child invocations: R18 a forwarded document checks the reader's startup prefix", () => {
  for (const [prefix, mode] of [["LABEL=checked", undefined], ["APP_STARTUP=unverified", "once"]]) {
    const command = `nice env ${prefix} sh -s <<< 'cat in.txt' > out.txt`;
    const { events, result } = observe(command);
    const reader = extractExecutableCommandSegments(command).find(({ commandName }) => commandName === "sh");
    assert.deepEqual([result.review?.mode, reader?.classification.review?.mode, result.hardDenied], [mode, mode, false], result.reason);
    assert.deepEqual(events, [["stdin", "cat in.txt\n"]]);
    assert.deepEqual(ownedEffects(result), [[0, 0, "out.txt", "write"], [2, 0, "in.txt", "read"]]);
  }
});

test("child invocations: R18 unsupported heredoc routing remains blocked", () => {
  const { events, result } = observe("nice sh -s <<'DOC'\n: note\nDOC\n");
  assert.deepEqual([result.inspectionError, result.hardDenied, events], ["syntax", true, []]);
});

test("child invocations: R18 split environment strings retain forwarded operands beside their program", () => {
  const command = "env -S 'cat first.txt' second.txt";
  const [, child] = extractExecutableCommandSegments(command);
  assert.deepEqual(child.argv, ["cat", "first.txt", "second.txt"]);
  assert.deepEqual(ownedEffects(classifyShellCommand(command)), [[1, 0, "first.txt", "read"], [1, 1, "second.txt", "read"]]);
  const unknown = classifyShellCommand(`${command} "$MORE"`);
  assert.deepEqual([unknown.inspectionError, unknown.unresolvedChildren], ["source", [{ segmentId: 1, kind: "arguments" }]]);
  const unknownProgram = classifyShellCommand('env --split-string= "$PROGRAM"');
  assert.deepEqual([unknownProgram.hardDenied, unknownProgram.inspectionError], [true, "source"]);
});

test("child invocations: R18 a watch shell string retains the child access", () => {
  const command = "watch 'cat note.txt'";
  const [, child] = extractExecutableCommandSegments(command);
  assert.deepEqual(child.argv, ["cat", "note.txt"]);
  assert.deepEqual(ownedEffects(classifyShellCommand(command)), [[1, 0, "note.txt", "read"]]);
});

test("child invocations: R18 watch groups select direct argv without rejoining words", () => {
  for (const options of ["--exec", "-x", "-tx", "-xtn 2 --", "-tn2 -x", "--interval=2 -tx"]) {
    const command = `watch ${options} python3 'script note.py' ''`;
    const [, child] = extractExecutableCommandSegments(command);
    assert.deepEqual(child?.argv, ["python3", "script note.py", ""], options);
    assert.deepEqual(detectInterpreterScriptExecutions(command).map(({ rawPath, segmentId }) => [rawPath, segmentId]), [["script note.py", 1]], options);
    assert.equal(classifyShellCommand(command).hardDenied, false, options);
  }
  for (const options of ["--exec", "-tx"]) {
    assert.deepEqual(ownedEffects(classifyShellCommand(`watch ${options} cat 'note text.txt' > out.txt`)),
      [[0, 0, "out.txt", "write"], [1, 0, "note text.txt", "read"]]);
  }
  assert.deepEqual(ownedEffects(classifyShellCommand("watch -tn 2 'cat note.txt'")), [[1, 0, "note.txt", "read"]]);
});

test("child invocations: R18 watch refuses an unverified execution mode", () => {
  for (const options of ["-tZx", '-t "$MODE"', '-xn "$INTERVAL"']) {
    const result = classifyShellCommand(`watch ${options} cat note.txt`);
    assert.deepEqual([result.hardDenied, result.inspectionError], [true, "source"], options);
  }
});

test("child invocations: R65 equal-spelling copy operands retain the action of the literal occurrence", () => {
  const cases = [
    [`nice cp "$ITEM" '$ITEM'`, "write", "arguments"],
    [`nice cp '$ITEM' "$ITEM"`, "read", "destination"],
  ];
  for (const [command, knownAction, kind] of cases) {
    const result = classifyShellCommand(command);
    assert.deepEqual(ownedEffects(result), [[1, 0, "$ITEM", knownAction]], command);
    assert.deepEqual(result.unresolvedChildren, [{ segmentId: 1, kind }], command);
    assert.deepEqual([result.hardDenied, result.inspectionError], [true, "source"], command);
  }
});

test("child invocations: R18 a grep pattern cannot erase a separate known read", () => {
  const cases = [
    ['nice grep "$LABEL=note.txt" note.txt', true],
    ['nice grep "$LABEL=other.txt" note.txt', true],
    ["nice grep '$LABEL=note.txt' note.txt", false],
    ['nice grep -r "$LABEL=."', true, "."],
  ];
  for (const [command, unresolved, target = "note.txt"] of cases) {
    const result = classifyShellCommand(command);
    assert.deepEqual(ownedEffects(result), [[1, 0, target, "read"]], command);
    assert.deepEqual(result.targetPaths, [target], command);
    assert.deepEqual([result.inspectionError, result.hardDenied, result.unresolvedChildren],
      unresolved ? ["source", true, [{ segmentId: 1, kind: "arguments" }]] : [undefined, false, undefined], command);
  }
});

test("child invocations: R18 grep option-file effects use their own argument occurrences", () => {
  const literal = classifyShellCommand("nice grep --file=patterns.txt note.txt");
  assert.deepEqual(ownedEffects(literal), [[1, 0, "note.txt", "read"], [1, 1, "patterns.txt", "read"]]);
  assert.deepEqual([literal.inspectionError, literal.hardDenied], [undefined, false]);
  for (const command of [`nice grep -f "$RULES" '$RULES'`, `nice grep --file="$RULES" '$RULES'`, `nice grep -f"$RULES" '$RULES'`]) {
    const result = classifyShellCommand(command);
    assert.deepEqual(ownedEffects(result), [[1, 0, "$RULES", "read"]], command);
    assert.deepEqual([result.inspectionError, result.hardDenied, result.unresolvedChildren],
      ["source", true, [{ segmentId: 1, kind: "arguments" }]], command);
  }
});

test("child invocations: R18 a head count cannot erase a separate known read", () => {
  const cases = [
    ['"$COUNT"', "'$COUNT'", "$COUNT", true],
    ['"$COUNT"', "note.txt", "note.txt", true],
    ["2", "'$COUNT'", "$COUNT", false],
  ];
  for (const option of ["-n", "--lines"]) {
    for (const [count, filename, target, unresolved] of cases) {
      const command = `nice head ${option} ${count} ${filename}`;
      const result = classifyShellCommand(command);
      assert.deepEqual(ownedEffects(result), [[1, 0, target, "read"]], command);
      assert.deepEqual(result.targetPaths, [target], command);
      assert.deepEqual([result.inspectionError, result.hardDenied, result.unresolvedChildren],
        unresolved ? ["source", true, [{ segmentId: 1, kind: "arguments" }]] : [undefined, false, undefined], command);
    }
  }
});

test("child invocations: R18 an unresolved tee destination cannot erase a separate known write", () => {
  const cases = [
    ['nice tee "$LABEL=note.txt" note.txt', ["note.txt"], true],
    ['nice tee "$LABEL=other.txt" note.txt', ["note.txt"], true],
    ["nice tee -a label=note.txt note.txt", ["label=note.txt", "note.txt"], false],
  ];
  for (const [command, paths, unresolved] of cases) {
    const result = classifyShellCommand(command);
    assert.deepEqual(ownedEffects(result), paths.map((path, index) => [1, index, path, "write"]), command);
    assert.deepEqual(result.targetPaths, paths, command);
    assert.deepEqual([result.inspectionError, result.hardDenied, result.unresolvedChildren],
      unresolved ? ["source", true, [{ segmentId: 1, kind: "destination" }]] : [undefined, false, undefined], command);
  }
});

test("child invocations: R18 a wrapped copy publishes both classified path actions", () => {
  const command = "nice cp in.txt out.txt";
  const [, child] = extractExecutableCommandSegments(command);
  assert.deepEqual(new Set(child.actions), new Set(["read", "write"]));
  assert.deepEqual(new Set(classifyShellCommand(command).actions), new Set(["shell", "read", "write"]));
});

test("child invocations: R51 exec argument-zero labels do not change package script routing", () => {
  const [plain] = detectPackageScriptExecutions("node --run sample");
  const [labelled] = detectPackageScriptExecutions("command exec -a --chdir -- node --run sample");
  const [directory] = detectPackageScriptExecutions("env -C staging exec -a label -- node --run sample");
  assert.deepEqual([plain, labelled, directory].map(({ scriptName, changesDirectory }) => [scriptName, changesDirectory]),
    [["sample", undefined], ["sample", undefined], ["sample", true]]);
});

function ownedEffects({ pathAccesses }) {
  return pathAccesses.map(({ segmentId, accessId, rawPath, action }) => [segmentId, accessId, rawPath, action]);
}

test("child invocations before code: R65 repeat operands and redirects without reusing IDs", () => {
  const command = "cat item.txt item.txt <> item.txt > item.txt; cat next.txt";
  const segments = extractExecutableCommandSegments(command);
  const perOwner = segments.map(({ classification }) => ownedEffects(classification));
  const items = [[0, 0, "item.txt", "read"], [0, 1, "item.txt", "read"], [0, 2, "item.txt", "read"],
    [0, 3, "item.txt", "write"], [0, 4, "item.txt", "write"]];
  const next = [[1, 0, "next.txt", "read"]];
  assert.deepEqual({ perOwner, aggregate: ownedEffects(classifyShellCommand(command)) }, {
    perOwner: [items, next], aggregate: [...items, ...next],
  });
});

test("child invocations before code: R18 ordinary child reads and writes keep their owner and both redirect scopes", () => {
  for (const [child, action] of [["cat item.txt", "read"], ["touch item.txt", "write"]]) {
    const body = child + " < inner.txt";
    const direct = body + "; printf sibling > outer.txt";
    const wrapped = "nice sh -c '" + body + "' > outer.txt; printf sibling";
    const result = classifyShellCommand(wrapped);
    const segments = extractExecutableCommandSegments(wrapped);
    const carrier = segments.find(({ commandName }) => commandName === "nice");
    const selected = segments.find(({ commandName }) => commandName === child.split(" ")[0]);
    const accesses = ownedEffects(result).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    assert.deepEqual({ paths: effects(result), owners: [carrier?.segmentId, selected?.segmentId], accesses }, {
      paths: effects(classifyShellCommand(direct)), owners: [0, 2],
      accesses: [[0, 0, "outer.txt", "write"], [2, 0, "item.txt", action], [2, 1, "inner.txt", "read"]],
    }, child);
    assert.deepEqual([...result.targetPaths].sort(), ["inner.txt", "item.txt", "outer.txt"]);
  }
});

test("child invocations before code: R18 retain once-only child sources, effects, review and errors across aggregate priority", () => {
  const mixed = "nice sh -c 'cat wrapped.txt'; printf '%s' $(sh -c 'cat dollar.txt') `sh -c 'cat tick.txt'`; cat < <(sh -c 'cat process.txt'); touch ../sibling.txt";
  const expectedSources = ["dollar", "process", "tick", "wrapped"].map((label) => "cat " + label + ".txt");
  const expectedEffects = ["read:dollar.txt", "read:process.txt", "read:tick.txt", "read:wrapped.txt", "write:../sibling.txt"];
  const reviewed = "sh -s < input.txt";
  const failed = "sh -s 0<&8";
  const withReview = observe(mixed + "; nice sh -c '" + reviewed + "'");
  const withError = observe(mixed + "; nice sh -c '" + failed + "'");
  const summarize = ({ result, events }) => ({ paths: effects(result), events: events.map(([kind, text]) => kind + ":" + text).sort(),
    review: result.review?.mode, error: result.inspectionError, hard: result.hardDenied });
  const events = (source) => [...expectedSources, source].sort().map((text) => "shell:" + text);
  assert.deepEqual([summarize(withReview), summarize(withError)], [
    { paths: [...expectedEffects, "read:input.txt"].sort(), events: events(reviewed), review: "once", error: undefined, hard: false },
    { paths: expectedEffects, events: events(failed), review: undefined, error: "source", hard: true },
  ]);
});

test("child invocations before code: R18 retain unknown arguments and destinations on the child with known actions", () => {
  const cases = [
    ["xargs cat known.txt", "cat", "arguments"],
    [String.raw`find . -exec cat known.txt {} \;`, "cat", "arguments"],
    ['nice cp known.txt "$DESTINATION"', "cp", "destination"],
  ];
  const unknown = cases.map(([command, executable, kind]) => {
    const result = classifyShellCommand(command + "; cat sibling.txt");
    const child = extractExecutableCommandSegments(command).find(({ commandName }) => commandName === executable);
    const known = result.pathAccesses.find(({ rawPath, action }) => rawPath === "known.txt" && action === "read");
    return [kind, result.inspectionError, result.hardDenied,
      Number.isInteger(child?.segmentId) && result.unresolvedChildren?.some((item) => item.segmentId === child.segmentId && item.kind === kind),
      Number.isInteger(child?.segmentId) && known?.segmentId === child.segmentId, result.targetPaths.includes("sibling.txt")];
  });
  const literal = classifyShellCommand("nice cp known.txt open.txt; cat sibling.txt");
  assert.deepEqual({ unknown, literal: [literal.inspectionError, literal.hardDenied, effects(literal)] }, {
    unknown: cases.map(([, , kind]) => kind === "arguments"
      ? [kind, undefined, false, true, true, true]
      : [kind, "source", true, true, true, true]),
    literal: [undefined, false, ["read:known.txt", "read:sibling.txt", "write:open.txt"]],
  });
});

test("package scripts P1: a script started without 'run' and the scripts of an install are found", () => {
  const scripts = (command) => detectPackageScriptExecutions(command).map(({ packageManager, scriptName, rawPath }) => `${packageManager} ${scriptName} ${rawPath}`);
  assert.deepEqual(scripts("yarn build"), ["yarn build package.json"]);
  assert.deepEqual(scripts("pnpm lint:fix"), ["pnpm lint:fix package.json"]);
  assert.deepEqual(scripts("bun dev"), ["bun dev package.json"]);
  assert.deepEqual(scripts("yarn --cwd app build"), ["yarn build app/package.json"]);
  for (const command of ["npm install", "npm ci", "npm i left-pad", "pnpm add left-pad", "bun install", "yarn", "yarn --frozen-lockfile", "npm rebuild"]) {
    assert.deepEqual(scripts(command).map((script) => script.split(" ")[1]), ["install", "prepare"], command);
  }
  assert.deepEqual(scripts("npm pack").map((script) => script.split(" ")[1]), ["pack", "prepare"]);
  assert.deepEqual(scripts("npm publish").map((script) => script.split(" ")[1]), ["publish", "prepublishOnly", "pack", "prepare"]);
  assert.deepEqual(scripts("npm version patch"), ["npm version package.json"]);
  assert.deepEqual(scripts("npm restart"), ["npm restart package.json"]);
  for (const command of ["npm ci --ignore-scripts", "npm install --ignore-scripts", "yarn why x", "pnpm dlx cowsay", "pnpm exec tsc", "bun index.ts", "bun ./scripts/x.mjs", "npm outdated", "yarn workspace app build", "npm --version"]) {
    assert.deepEqual(scripts(command), [], command);
  }
  assert.deepEqual(scripts("npm run build"), ["npm build package.json"]);
  assert.deepEqual(scripts("yarn run build"), ["yarn build package.json"]);
});
