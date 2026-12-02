# Bug: an unquoted `$(...)` splits the outer command in two

Found 2026-12-02 in Mission (project snote, objective 3, agent tester-john). Fixed in 0.4.2.

## What happens

```sh
ps -g $(head -n 1 /tmp/x/forge.pid) -o pid,ppid,stat,comm
```

`extractExecutableCommandSegments` returns:

| sourceKind | segment | commandName |
| --- | --- | --- |
| substitution | `head -n 1 /tmp/x/forge.pid` | `head` |
| top-level | `ps -g "$" "(" head -n 1 /tmp/x/forge.pid` | `ps` |
| top-level | `-o pid,ppid,stat,comm` | `-o` |

The substitution is found correctly. The outer command is not: everything after the closing `)` becomes its own segment, and its first argument is taken as the command name.

## Why it matters

1. The approval dialog shows `Blocked part: -o pid,ppid,stat,comm` and offers `Saves: -o * (every -o command)`. Saving that rule allows nothing useful and teaches users to accept nonsense rules.
2. The outer command is checked without its trailing arguments. Arguments after the `)` (paths, `-delete`, `--force`, redirections' targets) escape the outer command's path and action checks.
3. A read-only command such as `ps` or `ls` asks for approval it should not need.

## Cause

`tokenizeShellCommand` (`src/policy/commands.ts`) emits `$`, `(` and `)` as separate tokens:

```json
["ps","-g","$","(","head","-n","1","/tmp/x/forge.pid",")","-o","pid,ppid,stat,comm"]
```

`splitCommandSegments` (same file) treats `)` as a segment boundary, so the outer command ends at the `)`. Quoted substitutions (`"$(...)"`) stay one token and are not affected (see the comment above `test "$(./hello.sh)" = hello` in the same file). `withoutSubstitutionAssignment` in `src/policy/harmless-segments.ts` patches only the `x=$(...)` case.

## Fix direction

For the top-level segment, replace an unquoted `$ ( ... )` token run with one placeholder token, the way a quoted substitution is kept as one token, so the outer command keeps its arguments after the `)`. The substitution's own command is already extracted as a `substitution` segment and stays checked. Apply the same to backticks if they split the same way.

## Check

Add a test in `test/` that asserts, for the command above:

- exactly two segments: `head -n 1 /tmp/x/forge.pid` (substitution) and `ps -g <placeholder> -o pid,ppid,stat,comm` (top-level, commandName `ps`);
- no segment whose commandName starts with `-`;
- in `find $(cat dir.txt) -delete`, `-delete` stays on the `find` segment, so its delete check still sees it.

Repro: `node --experimental-strip-types` on a script that imports `extractExecutableCommandSegments` from `./src/policy/commands.ts` and prints each segment's `sourceKind`, `originalText` and `commandName`.

## Fix (0.4.2)

`tokenizeShellCommand` reads an unquoted `$(...)` (balanced, not `$((`) or a backtick substitution into the current word (`consumeUnquotedSubstitution` in `src/policy/commands.ts`), the same token a quoted substitution gives. The outer segment keeps every argument after the `)`:

| sourceKind | segment | commandName |
| --- | --- | --- |
| substitution | `head -n 1 /tmp/x/forge.pid` | `head` |
| top-level | `ps -g "$(head -n 1 /tmp/x/forge.pid)" -o pid,ppid,stat,comm` | `ps` |

`extractExecutableShellSubcommands` still finds the substituted command and classifies it as before. `find $(cat dir.txt) -delete` is now a `delete`. Backticks split the same way when they held `;` (``echo `ls; rm x` y`` gave a top-level ``rm "x`" y``) and are fixed too. `withoutSubstitutionAssignment` (`harmless-segments.ts`) and the bare `d=$ ( mktemp` branch in `temp-variables.ts` handled the old split and were removed. Arithmetic `$((...))` is unchanged and still splits.

Test: `an unquoted substitution stays inside the outer command's segment` in `test/command-classifier.test.mjs`.
