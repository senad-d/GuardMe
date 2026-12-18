import assert from "node:assert/strict";
import test from "node:test";

import { classifyShellCommand, extractExecutableCommandSegments, tokenizeShellCommand } from "../src/policy/commands.ts";

// These are lexical inputs, never commands sent to a tool or interpreter.
const name = (id, description) => "shell boundaries before code: " + id + " " + description;
const moduleUrl = new URL("../src/policy/shell-words.ts", import.meta.url);

async function wordRoles() {
  try {
    return await import(moduleUrl.href);
  } catch (error) {
    if (error.code !== "ERR_MODULE_NOT_FOUND" || error.url !== moduleUrl.href) throw error;
    assert.fail("The planned shell-words.ts word-roles module does not exist yet");
  }
}

function word(value, start, end, dynamic = false) {
  return { value, role: "word", start, end, dynamic };
}

function redirect(value, start = 0) {
  return { value, role: "redirect", start, end: start + value.length, dynamic: false };
}

test(name("R66.1", "split removes only the redirect pair and retains empty and quoted data"), async () => {
  const { splitInvocation } = await wordRoles();
  // label '' '>' > out "$two words"
  const before = [word("label", 0, 5), word("", 6, 8), word(">", 9, 12)];
  const target = word("out", 15, 18);
  const suffix = word("$two words", 19, 31, true);
  const tokens = [...before, redirect(">", 13), target, suffix];
  const result = splitInvocation(Object.freeze(tokens));
  assert.deepEqual(result, { words: [...before, suffix], redirects: [{ operator: ">", target }], stdin: "none" });
});

test(name("R66.2", "equal decoded values retain occurrence-specific certainty and exact slices"), () => {
  const command = "command label '$LABEL' \"$LABEL\" ''";
  const [segment] = extractExecutableCommandSegments(command);
  assert.deepEqual(segment?.argv, ["label", "$LABEL", "$LABEL", ""]);
  assert.deepEqual(segment.effectiveWords.map(({ value, start, end, dynamic, role }) => [value, command.slice(start, end), dynamic, role]), [
    ["label", "label", false, "word"], ["$LABEL", "'$LABEL'", false, "word"],
    ["$LABEL", '"$LABEL"', true, "word"], ["", "''", false, "word"],
  ]);
  assert.equal(segment.originalText, command);
});

test(name("R66.3", "only a whole adjacent unquoted fd digit is descriptor syntax"), async () => {
  const { splitInvocation } = await wordRoles();
  for (const [command, spelling, argv] of [
    ["label 2> out.txt", "2>", ["label"]],
    ["label 2 > out.txt", ">", ["label", "2"]],
    ["label '2'> out.txt", ">", ["label", "2"]],
    ["label a2> out.txt", ">", ["label", "a2"]],
  ]) {
    assert.deepEqual(tokenizeShellCommand(command), [...argv, spelling, "out.txt"], command);
    const [segment] = extractExecutableCommandSegments(command);
    const start = command.indexOf(">") + 1 - spelling.length;
    const targetStart = command.indexOf("out.txt");
    const words = [word("label", 0, 5)];
    if (argv.length > 1) words.push(word(argv[1], 6, command.slice(6, start).trimEnd().length + 6));
    const split = splitInvocation([...words, redirect(spelling, start), word("out.txt", targetStart, command.length)]);
    assert.deepEqual(segment?.invocation, split, command);
    assert.deepEqual(segment.argv, argv, command);
  }
});

test(name("R66.4", "longest redirect tokens agree across operator reader, splitter and extraction"), async () => {
  const { readRedirectOperator, splitInvocation } = await wordRoles();
  const table = [
    ["<", "in.txt", "data", ["read:in.txt"]], ["<>", "in.txt", "data", ["read:in.txt", "write:in.txt"]],
    ["<<<", "label", "here-string", []], ["<&", "-", "unknown", []],
    [">", "out.txt", "none", ["write:out.txt"]], [">>", "out.txt", "none", ["write:out.txt"]],
    [">|", "out.txt", "none", ["write:out.txt"]], [">&", "out.txt", "none", ["write:out.txt"]],
    [">&", "2", "none", []], [">&", "2-", "none", []], [">&", "-", "none", []],
    ["0>&", "-", "unknown", []], ["<&", "8", "unknown", []],
    ["0>", "out.txt", "unknown", ["write:out.txt"]], ["2<", "in.txt", "none", ["read:in.txt"]],
    ["0<<", "header", "data", []], ["<<-", "header", "data", []],
  ];
  for (const [operator, target, stdin, accesses] of table) {
    const isDocument = operator.endsWith("<<") || operator === "<<-";
    const rawTarget = isDocument ? "'" + target + "'" : target;
    const header = (isDocument ? "cat" : "label") + " " + operator + " " + rawTarget;
    const start = header.indexOf(operator);
    const nextIndex = start + operator.length;
    const command = isDocument ? header + "\nvalue\nheader\n" : header;
    assert.deepEqual(readRedirectOperator(command, start), { token: operator, nextIndex }, operator);
    const parsed = splitInvocation([word(isDocument ? "cat" : "label", 0, start - 1), redirect(operator, start), word(target, nextIndex + 1, header.length)]);
    const [segment] = extractExecutableCommandSegments(command);
    assert.equal(parsed.stdin, stdin, command);
    assert.deepEqual(segment?.invocation, parsed, command);
    const result = classifyShellCommand(command);
    assert.deepEqual(result.pathAccesses.map(({ action, rawPath }) => action + ":" + rawPath).sort(), accesses, command);
  }
  // A file output with no descriptor must replace fd 1, not fd 2.
  for (const operator of [">", ">>", ">|", ">&"]) {
    const [segment] = extractExecutableCommandSegments("label 1<<< value " + operator + " out.txt 0<&1");
    assert.equal(segment?.invocation?.stdin, "unknown", operator);
  }
  assert.equal(readRedirectOperator("label", 0), undefined);
});

test(name("R14.2", "invalid role pairs and complete operator tokens are rejected"), async () => {
  const { readRedirectOperator, splitInvocation } = await wordRoles();
  for (const tokens of [
    [redirect(">")], [redirect("<"), redirect(">", 2), word("out", 4, 7)],
    [redirect(">>>"), word("out", 4, 7)], [redirect("><"), word("out", 3, 6)],
  ]) assert.equal(typeof splitInvocation(tokens).error, "string");
  for (const operator of [">>>", "<<<>"]) assert.equal(typeof readRedirectOperator(operator, 0)?.error, "string");
  for (const command of ["label >", "label < > out.txt", "label 'unclosed", "label >>> out.txt"]) {
    const result = classifyShellCommand(command);
    assert.deepEqual([result.inspectionError, result.hardDenied], ["syntax", true], command);
  }
});

test(name("R14.3", "unsupported fd syntax is rejected, never confused with a quoted word"), async () => {
  const { splitInvocation } = await wordRoles();
  for (const descriptor of ["12", "{letter}"]) {
    const operator = descriptor + ">";
    assert.equal(typeof splitInvocation([redirect(operator), word("out.txt", operator.length + 1, operator.length + 8)]).error, "string");
    const seen = [];
    const result = classifyShellCommand("sh " + operator + " out.txt <<< ': label'", (...source) => seen.push(source));
    assert.deepEqual([result.inspectionError, result.hardDenied, seen], ["syntax", true, []]);
    const [quoted] = extractExecutableCommandSegments("label '" + descriptor + "'> out.txt");
    assert.deepEqual(quoted?.argv, ["label", descriptor]);
    assert.equal(quoted.invocation.redirects[0]?.operator, ">");
  }
});

test(name("R66.merge", "combined output binds both output descriptors and does not consume an adjacent numeral"), async () => {
  const { readRedirectOperator } = await wordRoles();
  assert.deepEqual(readRedirectOperator("&> out.txt", 0), { token: "&>", nextIndex: 2 });
  for (const fd of [1, 2]) {
    const command = `label ${fd}<<< sample 2&> out.txt 0<&${fd}`;
    const [segment] = extractExecutableCommandSegments(command);
    assert.deepEqual(segment?.argv, ["label", "2"]);
    assert.deepEqual(segment.invocation.redirects.map(({ operator }) => operator), [`${fd}<<<`, "&>", "0<&"]);
    assert.equal(segment.invocation.stdin, "unknown");
  }
});


test("child invocations before code: R51 exec options select the program and stop before its arguments", async () => {
  const { execProgramIndex } = await wordRoles();
  assert.equal(typeof execProgramIndex, "function", "the word-roles contract must expose execProgramIndex");
  for (const [args, index] of [
    [["sample", "-a", "forwarded"], 0],
    [["-a", "label", "--", "sample", "-x"], 3],
    [["-cl", "sample"], 1],
    [["-cla", "label", "sample"], 2],
    [["-clalabel", "sample"], 1],
    [["-a", "", "sample"], 2],
    [["-a", "-label", "sample"], 2],
    [["--", "-sample"], 1],
  ]) assert.equal(execProgramIndex(args), index, JSON.stringify(args));
});

test("child invocations before code: R51 distinguish exec with no program from malformed and dynamic boundaries", async () => {
  const { execProgramIndex } = await wordRoles();
  assert.equal(typeof execProgramIndex, "function", "the word-roles contract must expose execProgramIndex");
  for (const args of [[], ["-cl"], ["-a", ""], ["-a", "--"], ["--"]]) {
    assert.equal(execProgramIndex(args), undefined, JSON.stringify(args));
  }
  for (const args of [["-a"], ["-z", "sample"], ["--", ""], [""]]) {
    assert.equal(execProgramIndex(args), "unknown", JSON.stringify(args));
  }

  const noProgram = "exec -cla '' -- > out.txt";
  const classification = classifyShellCommand(noProgram);
  assert.equal(classification.inspectionError, undefined);
  assert.deepEqual(extractExecutableCommandSegments(noProgram), []);
  assert.deepEqual(classification.pathAccesses.map(({ action, rawPath, segmentId, accessId }) =>
    [action, rawPath, segmentId, accessId]), [["write", "out.txt", 0, 0]]);

  for (const command of [
    'exec "$OPTION" sample', 'exec -a "$LABEL" sample', 'exec -a$LABEL sample',
    'command exec -a label -- "$PROGRAM"', 'exec -z sample', "exec -a", "exec -- ''",
  ]) {
    const result = classifyShellCommand(command);
    assert.equal(result.hardDenied, true, command);
    assert.ok(result.inspectionError, command);
  }
});
