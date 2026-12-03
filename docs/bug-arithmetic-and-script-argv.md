# Bugs: `$((...))` splits the command, and a script's argument list loses its quotes

Found 2026-12-03 in Mission (project snote, re-runs 2 and 3). Reported against 0.4.3; fixed for 0.4.4 (unreleased). This note is the brief for fixing both. Read `docs/bug-unquoted-substitution-split.md` and `docs/bug-unshare-and-redirect-rules.md` first: the same tokenizer and wrapper code, and the same style of fix and test.

## Bug 1: arithmetic expansion `$((...))` splits the outer command

### What happens

`consumeUnquotedSubstitution` (`src/policy/commands.ts:945`) keeps an unquoted `$(...)` inside the current word, but skips `$((` on purpose (`command[state.index + 2] !== "("`). An arithmetic expansion then goes through the normal tokenizer: `$`, `(`, `(` become tokens of their own and the closing `))` ends the segment (`splitCommandSegments`, `src/policy/commands.ts:2017`).

Observed with `extractExecutableCommandSegments` on 0.4.3:

| Command | Segments (sourceKind, commandName, text) |
| --- | --- |
| `echo $((1+2)) done` | top-level `echo`: `echo "$" "(" "(" 1+2` (the word `done` is gone) |
| `sleep $((RANDOM % 5)); ls` | top-level `sleep`: `sleep "$" "(" "(" RANDOM % 5`, then `ls` |
| `x=$((a*b)) && rm -rf build` | top-level, commandName **`a*b`**: `"x=$" "(" "(" a*b`, then `rm -rf build` |
| `kill $(( $(cat pid) + 0 ))` | substitution `cat pid`; top-level `kill "$" "(" "(" "$(cat pid)" + 0` |

### Why it matters

1. A command named `a*b` asks for approval and offers to save a nonsense rule (`a* *`), the same harm as the `-o *` case of the substitution bug.
2. Arguments after `))` leave the outer segment, so they escape that command's path and action checks.
3. Read-only commands (`echo`, `sleep`, `seq`, `head -n $((n+1))`) ask for approval they should not need.

### Fix direction

- In `consumeUnquotedSubstitution`, read an unquoted `$((` up to its balanced `))` into the current word, the way `$(` is read. A word holding only arithmetic is a value, never a command name: `x=$((a*b))` is an assignment, and `x=$((a*b)) && rm -rf build` has the one command `rm -rf build`.
- Command substitutions inside the arithmetic must still be extracted and classified as `substitution` segments: `kill $(( $(cat pid) + 0 ))` keeps the segment `cat pid`. Reuse `readBalancedParenthesizedSubcommand` rather than a second parser.
- `$((` inside double quotes is already one word; keep it that way.
- Out of scope unless it falls out for free: the arithmetic command `(( i++ ))`, `let`, and the legacy `$[...]`. Say in the note which of these you left.
- Remove any workaround that only existed for the split (search `harmless-segments.ts` and `temp-variables.ts` for code that expects the `"$" "(" "("` tokens), as the substitution fix did.

### Tests (in `test/command-classifier.test.mjs`, next to `an unquoted substitution stays inside the outer command's segment`)

- `echo $((1+2)) done` is one top-level `echo` segment that keeps `done`.
- `x=$((a*b)) && rm -rf build`: no segment's commandName is `a*b`; `rm -rf build` is still a delete.
- `kill $(( $(cat pid) + 0 ))`: a `substitution` segment `cat pid` and one top-level `kill` segment.
- `head -n $((n+1)) file.txt` needs no approval (read-only).
- No segment's commandName starts with `$`, `(` or an arithmetic operator for any of the commands above.

## Bug 2: a script's argument list loses its quotes

### What happens

When an approved script spawns a process (`subprocess.run([...])`, `child_process.spawn(cmd, [...])`), `analyzeInterpreterScript` turns the call into a shell command with `subprocessCommand` (`src/policy/interpreter-scripts.ts:444`). It joins the literal list elements with plain spaces (`return [...program, ...rest].join(" ")`, line 457). An element that contains a space becomes several words.

Repro (Python script `probe.py`):

```python
import subprocess, sys
subprocess.run(["/usr/bin/xvfb-run", "-a", "-n", "110", "-s", "-screen 0 1280x900x24 -nolisten tcp", "/usr/bin/python3", sys.argv[1]], check=True)
```

`analyzeInterpreterScript(content, "python", "probe.py").commands[0].command` on 0.4.3:

```text
/usr/bin/xvfb-run -a -n 110 -s -screen 0 1280x900x24 -nolisten tcp /usr/bin/python3 $ARG
```

The `xvfb-run` wrapper (`XVFB_RUN_OPTIONS_WITH_VALUES`, `src/policy/commands.ts`) then takes `-screen` as the value of `-s` and `0` as the wrapped command. The live dialog (Mission, tester-eve, 2026-12-02) showed:

```text
Target: /usr/bin/xvfb-run -a -n 110 -s -screen 0 1280x900x24 -nolisten tcp /usr/bin/python3 $ARG $ARG $ARG $ARG
Blocked part: 0 1280x900x24 -nolisten tcp /usr/bin/python3 "$ARG" "$ARG" "$ARG" "$ARG"
Saves: 0 1280x900x24 -nolisten tcp /usr/bin/python3 "$ARG" "$ARG" "$ARG" "$ARG" (this exact command)
```

### Why it matters

1. The wrapped command is checked as `0 …` instead of `python3 …`: the wrong command is judged, and the saved rule is meaningless.
2. Any list element with a space (a path with a space, a `-c` script, `--server-args=...`) is split the same way, so later elements shift into the wrong positions for every wrapper and option parser.

### Fix direction

- Quote each element that needs it before joining. `joinTokensAsCommand` / `tokenNeedsShellQuoting` (`src/policy/commands.ts:2935`, `:1947`) already do this for wrapper output; export one of them and reuse it in `subprocessCommand` instead of writing a second quoting function.
- Keep `$ARG` unquoted for computed elements: it must still read as one unknown word.
- The string form (`subprocess.run("xvfb-run -s '...' ...", shell=True)`, `exec("...")`) is already shell text; leave it as it is.
- Check the other `join(" ")` in the same file (`src/policy/interpreter-scripts.ts:138`) for the same problem and fix it only if it builds a command from separate argument values.

### Tests (in the existing interpreter-script test file; find it with `grep -l analyzeInterpreterScript test/`)

- The Python repro above gives a command whose wrapped command is `/usr/bin/python3 $ARG`, with `-s` taking the one value `-screen 0 1280x900x24 -nolisten tcp`.
- The same list through Node `spawn("/usr/bin/xvfb-run", ["-a", "-s", "-screen 0 1280x900x24", "node", "x.mjs"])`.
- A list element with a path containing a space stays one argument, and its path checks still see the whole path.
- A computed element is still `$ARG`.

## Done when

- Both repros give the expected segments and commands, shown before and after in this note.
- `npm run validate`, `npm run lint` and `npm run format:check` pass. Report the test counts.
- A `## Fix` section is added to this note (cause, change, tests), and `CHANGELOG.md` has one line per bug under the next unreleased version.
- Security stays equal or better: no command that asked before passes now unless it is one of the read-only cases above, and every substituted or wrapped command is still classified.

## Fix

**Arithmetic.** The unquoted tokenizer used to exclude `$((` from its balanced-parenthesis reader. It now consumes the expansion into the current word only when the inner closing parenthesis is followed by the outer `)`. The separate subcommand scanner still inspects the expression for executable substitutions. `head` skips its leading count options when collecting filenames; otherwise even a correctly tokenized `-n $((n+1))` was denied as an unresolved path.

| Input | Segments after the fix (compare the 0.4.3 table above) |
| --- | --- |
| `echo $((1+2)) done` | top-level `echo "$((1+2))" done` |
| `sleep $((RANDOM % 5)); ls` | top-level `sleep "$((RANDOM % 5))"`; top-level `ls` |
| `x=$((a*b)) && rm -rf build` | top-level `rm -rf build` (delete); no executable in the assignment |
| `kill $(( $(cat pid) + 0 ))` | substitution `cat pid`; top-level `kill "$(( $(cat pid) + 0 ))"` |

No arithmetic-split workaround remained in `harmless-segments.ts` or `temp-variables.ts`. The arithmetic command `(( i++ ))`, `let`, and `$[...]` are unchanged.

**Script argv.** Joining raw words with spaces lost the boundary after `-s`. List calls and interpreter invocation labels now use the wrapper token formatter. Computed argv elements remain `$ARG`. String-form commands stay shell text; if options can enable a shell but its mode cannot be determined, list calls are flagged for review.

| Repro | Extracted command after the fix | Wrapped segment |
| --- | --- | --- |
| Python `subprocess.run` above | `/usr/bin/xvfb-run -a -n 110 -s "-screen 0 1280x900x24 -nolisten tcp" /usr/bin/python3 $ARG` | `/usr/bin/python3 "$ARG"`, not `0 1280x900x24 ...` |
| Node `spawn` above | `/usr/bin/xvfb-run -a -s "-screen 0 1280x900x24" node x.mjs` | `node x.mjs` |

**Regression tests.** `test/command-classifier.test.mjs` checks segment boundaries and nested classification. `test/policy-evaluate.test.mjs` verifies the built-in policy allows `head -n $((n+1)) file.txt` but still denies a protected filename in the same position. `test/interpreter-scripts.test.mjs` checks both wrappers, path operands with spaces, computed and empty elements, and shell-text calls.
