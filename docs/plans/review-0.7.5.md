# Review guide for 0.7.5

Written on 2026-12-25 for the review of everything that was uncommitted on `main` since the release of 0.7.4 (`8ad8bd1`). The owner committed that state as `dd64ce5` on the same day. The work after that commit is listed in `open-tasks.md` under "Order of work", and this guide is not kept up for it.

The tree holds three kinds of change that it does not keep apart: the shell-reader work of 2026-12-24, the gap review of 2026-12-25, and comment removals with the version bump to 0.7.5. Section 4 names the files of each area.

## 1. Size

| What | Number |
| --- | --- |
| Tracked files changed | 71, with 5,457 lines added and 1,491 removed |
| New files | 59: 13 source files (3,727 lines), 15 test files (3,108 lines), 28 change notes, 3 plan documents |
| Tests | 646 in 46 files before, 853 in 60 files now |
| Largest files | `src/policy/commands.ts` with 5,016 lines, `src/events/register-guard.ts` with 3,183 lines |

## 2. What changes for an agent

The numbers come from a replay of recorded agent commands: 12,959 different bash commands from 1,577 Pi sessions on this machine. The whole guard ran on the 7,376 commands whose folder still exists, with the built-in rules, no project rules and no person to answer. A command counts as stopped when it is refused or when it would ask.

### 2.1 Against 0.7.4, the released version

| Outcome | Commands |
| --- | --- |
| Runs on both | 6,282 |
| Stopped on both | 747 |
| Stopped on 0.7.4, runs now | 339 |
| Ran on 0.7.4, stopped now | 8 |

The 339 that run now:

- 265 name a file pattern behind a reading command, such as `wc -l src/*.ts` and `rg -n TODO docs/*.md`. 0.7.4 refused every such pattern.
- 21 are a `find` that feeds a reading command.
- 25 hold a value or a command substitution that 0.7.4 could not resolve, such as a loop variable.
- 14 are heredoc forms.
- 13 are `cut`.
- 1 is another form.

The 8 that are stopped now: 2 start a Pi session with tools, 2 are `terraform output -json`, 2 are inline code (one deletes files, one starts a command with a computed argument), 1 reads a file with a credential-like name, and 1 reads Pi's `models.json`.

### 2.2 Against 0.7.3, the version that Mission pins

| Outcome | Commands |
| --- | --- |
| Runs on both | 6,581 |
| Stopped on both | 554 |
| Ran on 0.7.3, stopped now | 201 |
| Stopped on 0.7.3, runs now | 40 |

A run of all three versions on the same commands shows where the 201 come from. 0.7.4 stopped 495 commands that ran on 0.7.3. This change lets 302 of them run again, keeps 193 stopped and adds the 8 of section 2.1. The 201 by today's reason:

| Code | Reason | Commands | Note |
| --- | --- | --- | --- |
| N1 | A reading command names a file pattern that matches no file | 89 | 69 of the 89 ran without an error when they were recorded, so their files are gone since. 15 printed "No such file" at that time, and 5 ended with another error. Open as U1. |
| N2 | `xargs` or `find -exec` gets files that GuardMe cannot list | 33 | Of the 77 recorded calls with `xargs` or `find -exec`, 25 run and 34 are stopped for this reason. Listed as U2. |
| N3 | A test file or a script that the call runs holds a command that GuardMe stops | 22 | 15 are test files. A text in a test counts as code. Listed as F71. |
| N4 | The command name comes from a variable, such as `"$ROOT/node_modules/.bin/tsc"` | 14 | Listed as U5. |
| N5 | The call reads a file with `secret`, `token` or `credential` in its name | 11 | 7 of them through `xargs`. Listed as U3. |
| N6 | GuardMe cannot resolve the arguments of a command inside `$(…)` or behind a wrapper | 13 | |
| N7 | Other reasons | 19 | The 8 of section 2.1 are among them. |

### 2.3 Calls that need a person

These calls ask one question per call when a person is there. In `agent` mode, which Mission uses, nobody answers, so each of them is refused at every attempt. 0.7.4 ran all of them without a question.

| Code | Call | Way out that the refusal names |
| --- | --- | --- |
| P1 | A new Pi session with tools: `pi -p …`, `pi --mode rpc` | A session with `--no-tools` and `-p` |
| P2 | A change of Pi's packages: `pi install`, `pi remove`, `pi update`, `pi config`, `pi mcp` | None |
| P3 | `envsubst` | None |
| P4 | An archive GuardMe cannot read that is unpacked into a project folder with files: `curl … \| tar xz` | Unpack into a new folder, or save the archive and unpack it in the next call |
| P5 | A program handed to another program that GuardMe cannot read: `PAGER="$X" git log`, `awk "NR <= $n" file`, `sed -n "$script" file` | Write the program in full, pass awk values with `-v name=value` |
| P6 | A copy or an archive of a folder with more than 20,000 files: `cp -r big out`, `tar -czf big.tgz big` | Name the folders that are needed |

Recorded commands that meet P1 to P6: 2 of 7,376, both P1.

Refused without a question, with or without a person: `terraform output -json`, an archive of a folder that holds a protected file (`tar -czf a.tgz .` in a project with `.env`), and a script that the same call writes and then runs (`printf '…' > t.sh && sh t.sh`).

### 2.4 Time

One check takes 15 to 16 ms per command in two runs of the replay. It took about 5 ms on 0.7.3 and on 0.7.4. Where the added time goes is not measured.

Hiding adds time to each tool result, not to the check. The search for env files takes 0.5 ms for a typical project and up to 34 ms for the largest of 50 local repositories. Searching a result for 30 values takes 0.1 ms, measured on 54,216 recorded results.

## 3. Decisions of the owner

On 2026-12-25 the owner decided that all five ship as built. Each entry keeps the cost and the option that was not taken.

- **Y1 Archive of a folder that holds a protected file.** `tar -czf a.tgz .` and `zip -r a.zip .` are refused in a project with `.env`. The refusal names the file, and `--exclude=.env` lets the call run. A plain copy runs (`cp -r docs out`, `rsync -a ./ out/`). This reverses a part of the owner's record R9, "a project rule covers its own folder and files, not the project folder". Reason: an archive holds the content of `.env` under a name that no rule protects. After `tar -cf a.tar .`, the call `grep -a KEY a.tar` prints it. Recorded commands stopped: 0. Not taken: let archives run. Decided: the refusal stays.
- **Y2 Calls that need a person end in a refusal in agent mode.** See P1 to P6. P1 was decided earlier in this work. In agent mode a dangerous command such as `git push --force`, `terraform apply` or `gh repo delete` passes on an unchanged retry in a later turn, while P4 to P6 never pass. Not taken: let P4 to P6 pass on a retry like those. Decided: it stays for this release, because no recorded command has these forms. The first Mission runs on the new version are watched for P5 and P6 (T2 in `open-tasks.md`).
- **Y3 Terraform forms that print values.** `terraform output -json`, `terraform output NAME`, `-raw`, `show -json` and `state pull` are refused, also for `tofu` and `terragrunt`. `terraform output` alone runs and hides sensitive outputs. Requirement R4 of audit 12 allows a refusal or a question. The hiding of secret values does not cover these outputs, because they are no environment variables. Recorded commands stopped: 2. Not taken: a question to a person. Decided: the refusal stays.
- **Y4 What the hiding of secret values skips.** A value under 8 characters, a plain word of letters under 16 characters and the path of an existing file are not hidden. A variable listed in `GUARDME_SECRET_VARIABLES` is always hidden. Measured on 54,216 recorded tool results: 0 false hits for 30 random values, 0.005 ms per result. Not taken: hide shorter values and accept false hits in tool output. Decided: the limits stay.
- **Y5 Release with the open refusals N1 to N6.** They are older than this change, and `open-tasks.md` lists them. Not taken: close the forms behind N2, N4 and N5 first, which stop 58 recorded commands. Decided: the release comes first. 0.7.3 and 0.7.4 are open to every way around a rule that this change closes, and this version stops 331 fewer recorded commands than 0.7.4.

Decided earlier in this work and built as decided: a new Pi session with tools asks on every call, a script that the same call writes and runs is refused instead of asked, and secret values are hidden in tool results.

Added after these decisions, on the owner's word "Now, into 0.7.5": the secret values of the project's env files are hidden in tool results too. It is the first step of the direction in `open-tasks.md` under "Order of work". One question of that plan belongs to this release, and the owner decided it on 2026-12-25:

- **Q1** GuardMe reads `.env` and `.env.*` in the folder of the session and below it before each tool result, to know which values to hide. The values stay in memory. It refuses no command and asks nothing. Not taken: a setting that switches this reading off. Decided: it stays as built.

## 4. Reading order

Start at `evaluateGuardedToolCall` (`src/events/register-guard.ts:196`) and `judgeToolCall` (`:225`). Every area below passes through them. Each area lists where to read first, its tests and its change notes in `.changeset/`. The user-facing text of each area is in `docs/POLICY.md`.

**A. How a command line is split.** Comments, quotes, brackets, loop bodies and functions are read as bash reads them. A form that bash versions read differently is refused.

- Read: `src/policy/commands.ts`: `followBlocks` `:1045`, `collectExpandableFunctions` `:1115`, `lexShellCommand` `:1412`, `shellTokenizer` `:1440`, `consumeShellComment` `:1559`, `consumeSubstitution` `:1600`, `consumeWordGroup` `:1651`, `readSubstitution` `:1719`, `compareBraceEnd` `:1830`, `oldPairEnd` `:1840`.
- Tests: `test/command-classifier.test.mjs`, `test/policy-evaluate.test.mjs`.
- Notes: `hidden-commands`, `word-groups`, `brace-ends`, `loop-bodies`, `functions-that-surely-ran`.

**B. Path rules for every word.** `zeroAccessPaths`, `denyPaths` and `protectedCredentialPaths` hold for every word of every command, behind a folder change, behind a file pattern and behind a loop variable.

- Read: `src/policy/evaluate.ts`: `namedPathDenial` `:175`, `folderContentsDenial` `:195`, `unclassifiedArgumentDenial` `:210`, `reachedPathDenial` `:228`, `zeroAccessArgumentDenial` `:1248`. `src/policy/shell-target-facts.ts`: `shellArguments` `:100`, `namesInEnteredFolders` `:157`, `segmentFolders` `:189`, `climbingNames` `:432`. `src/policy/shell-patterns.ts` (new): `writeOutReadPatterns` `:118`. `src/policy/paths.ts`: `policyPatternMatcher` `:268`. `src/events/register-guard.ts`: `putLoopValues` `:2462`.
- Tests: `test/policy-evaluate.test.mjs` (R1 to R25), `test/path-policy.test.mjs`, `test/shell-patterns.test.mjs`, `test/shell-usability.test.mjs`.
- Notes: `zero-access-paths-every-command`, `path-rules-every-word`, `process-environment-every-word`, `folder-changes`, `file-patterns`, `fewer-refusals-for-ordinary-work`.

**C. Folders, archives and links.** A call that takes a folder whole, unpacks an archive or makes a link is judged file by file at the place each file lands.

- Read: `src/policy/archive-contents.ts` (new): `archiveCall` `:47`, `extractedPaths` `:423`, `listArchive` `:685`. `src/policy/utility-access.ts` (new): `rsyncCall` `:52`, `copyCall` `:114`, `linkCall` `:185`. `src/policy/recursive-search.ts`: `walkTree` `:126`, `copiedTargets` `:259`, `expandTreeAccess` `:297`. `src/policy/call-links.ts` (new): `linkSpot` `:51`, `linkFollower` `:158`. `src/events/register-guard.ts`: `linksOfCall` `:2550`, `targetsBehindLinks` `:2619`, `reachedPaths` `:2696`, `archiveListing` `:2837`.
- Tests: `test/archive-contents.test.mjs`, `test/archive-reach.test.mjs`, `test/utility-access.test.mjs`, `test/call-links.test.mjs`, `test/invocation-effects.test.mjs`.
- Notes: `archives-and-folders`, `links-of-a-call`, `file-effects`.

**D. Programs handed to another program.** A command inside `git rebase --exec`, `PAGER=…`, `awk system()`, a sed script or an awk program is judged like a command of the call.

- Read: `src/policy/exec-carriers.ts` (new): `carriedCalls` `:29`, `unreadProgramSettings` `:46`. `src/policy/sed-script.ts` (new): `readSedScript` `:34`. `src/policy/awk-program.ts` (new): `readAwkProgram` `:162`. `src/policy/commands.ts`: `withCarriedCommands` `:383`, `sedClassification` `:2554`. `src/events/register-guard.ts`: `carriedCommandRequests` `:779`, `inspectSedScriptFile` `:1135`, `inspectAwkProgramFile` `:1173`.
- Tests: `test/exec-carriers.test.mjs`, `test/sed-script.test.mjs`, `test/awk-program.test.mjs`.
- Notes: `carried-commands`, `handed-programs`, `sed-scripts`.

**E. Scripts and code files.** Code that a script or a code file starts is inspected like code that the call names. A file that the same call writes is refused before it runs. Package scripts started without `run` and install scripts are inspected.

- Read: `src/events/register-guard.ts`: `inspectLocalScriptsBeforeExecution` `:714`, `contentWrites` `:736`, `writtenBeforeRun` `:768`, `inspectScriptsOfCommand` `:798`, `inspectCodeOfCommand` `:828`, `codeFileGate` `:916`, `inspectScriptsStartedBy` `:1594`, `inspectPackageScriptAt` `:1808`. `src/policy/commands.ts`: `impliedPackageScriptExecutions` `:508`.
- Tests: `test/nested-scripts.test.mjs` (N1 to N10), `test/interpreter-scripts.test.mjs`.
- Notes: `scripts-that-a-script-starts`, `package-scripts-lifecycle`.

**F. Secrets.** More commands that print inherited secrets are refused. The value of each secret variable and each secret value of the project's env files is hidden in what every tool returns.

- Read: `src/policy/capabilities.ts` (new): `commandCapability` `:16`. `src/policy/secret-env.ts` (new): `printedSecretVariable` `:57`, `scriptTracing` `:207`, `consoleExpressionReason` `:242`. `src/policy/secret-values.ts` (new): `hiddenValues` `:32`, `envFileValues` `:49`, `hideValues` `:121`. `src/policy/secret-files.ts` (new): `envFilesOf` `:31`, `projectFileValues` `:55`. `src/events/register-redaction.ts` (new): `hideShownValues` `:22`, `hideSecretValues` `:31`. `src/events/register-guard.ts`: `withoutSecretPrint` `:387`. `src/config/schema.ts` for the built-in rules.
- Tests: `test/capabilities.test.mjs`, `test/secret-env.test.mjs` (S1 to S10), `test/secret-values.test.mjs` (V1 to V10), `test/e2e/guardme-rpc.e2e.mjs` (the value of a secret variable and of an env file through real Pi).
- Notes: `secrets-in-output`, `secrets-in-one-call`, `hidden-secret-values`, `hidden-env-file-values`, `default-rules`, `pi-sessions-and-packages`.

**G. Approvals and `find`.** GuardMe asks only when an approval can release the call. A `find` that feeds a reading command is listed and judged file by file.

- Read: `src/events/register-guard.ts`: the dry run in `evaluateGuardedToolCall` `:196`, `handleEvaluatedDecision` `:457`. `src/policy/listed-files.ts` (new): `writeOutListedFiles` `:87`.
- Tests: `test/tool-guard.test.mjs` (R18 find/xargs), `test/shell-usability.test.mjs`.
- Notes: `ask-only-what-an-approval-releases`, `find-full-path-approval`.

**H. Mapped tools.** A tool mapped with `guardedTools` is judged in the folder that its input names.

- Read: `src/events/register-guard.ts`: `inToolFolder` `:310`.
- Tests: `test/mapped-tool-folder.test.mjs`.
- Note: `mapped-tool-folder`.

**I. No change of behavior.** 14 source files change only by removed comment lines. The same holds for `.github/workflows/publish.yml`, `.pi/mission.yaml`, `dev-shims/`, `scripts/check-format.mjs` and `trivy_scan.sh`. `package.json` and `package-lock.json` carry version 0.7.5. These changes were in the tree and are not part of the work described here.

## 5. Places that deserve the closest look

- **R1** `src/policy/listed-files.ts:247` runs `/usr/bin/find` during a check, with arguments from the agent's command. The allowed tests are in `FIND_FLAGS` and `FIND_TESTS` (`:19` to `:34`). Check that no test with an effect can pass (`-exec`, `-delete`, `-fprint`, `-ok`) and that every start folder lies inside the project (`:245`).
- **R2** `src/events/register-guard.ts:196` judges a call twice when the first pass would ask. An error there asks for a call that is refused anyway, or refuses a call that an approval would release.
- **R3** `src/policy/commands.ts:1840` copies the reader of bash 3.2 for `${…}`. The evidence is a run of random programs in bash 3.2.57 and bash 5.3.20, and its scripts are outside the repository (S3 in `open-tasks.md`).
- **R4** `src/policy/secret-values.ts` changes what the model sees. A false hit replaces ordinary text with a marker. See Y4. `src/policy/secret-files.ts` reads the env files of the project before each tool result. Check that it reads nothing else, that it keeps the values in memory only, and that a file it cannot read never stops a result (`readEnvFile`).
- **R5** `src/policy/shell-target-facts.ts:432` looks up a name behind `..` or behind an unknown variable in every folder above the project and in the home folder. `cd out; sort ../src/*` is refused when a folder `src` with a `.env` file exists above the project, and `curl "$API/NAME"` is refused when a folder `NAME` next to the project holds a protected file. See F48 in `open-tasks.md`.
- **R6** Two files carry every area: `commands.ts` and `register-guard.ts`. The Sonar gate has not seen them at this size.

## 6. What is not verified

- **V1** The end-to-end tests on Linux. The rest of what CI runs passed in a Linux container on arm64 with Node 22.23.5, bash 5.2.15, GNU find 4.9.0, git 2.39.5 and a fresh `npm ci`: the type check, 849 of 849 tests, the package check and the format check. CI runs the TUI end-to-end test on the first push. The RPC end-to-end test, which holds the check of hidden secret values through real Pi, runs in no workflow.
- **V2** Node 22.19.0 and 24.24.0, the versions of CI and of the publish job. Local runs used Node 26.10.0.
- **V3** bash 4 and bash 5.0 to 5.2 for the random programs (S2).
- **V4** Pi other than 1.9.1. Mission uses 1.10.0, and the hiding of secret values depends on what a `tool_result` handler may return.
- **V5** Mission's live scenarios with this version (T2).
- **V6** The Sonar quality gate.
- **V7** Windows.

The Linux run found two new tests that failed there and passed on macOS. Both were faults of the test and are fixed: `test/shell-patterns.test.mjs` (bash 4 and later read `{01..02}` as `01 02`) and R25 in `test/policy-evaluate.test.mjs` (the first folder of a home path is `/home` on Linux, which was also the name of the fixture's home folder).

## 7. Checks

All of these pass on this tree on macOS.

```bash
npm run validate
```

```bash
npm run format:check
```

```bash
npm run test:e2e
```

## 8. Commit plan

The work cannot be cut into commits by area without splitting single files by hand, because `commands.ts`, `register-guard.ts`, `tool-guard.test.mjs` and `policy-evaluate.test.mjs` carry every area. The plan below commits whole files. The pre-commit hook in `.githooks` runs `npm run lint` and `test/policy-evaluate.test.mjs` on the working tree, so it passes for every commit of the plan. It is not active in this clone, because `core.hooksPath` is not set.

- **C1** Code, tests and change notes.

```bash
git add src test .changeset
```

```bash
git commit -m "feat: judge every file, script and handed program of a shell call"
```

- **C2** User documentation.

```bash
git add README.md SECURITY.md docs/POLICY.md docs/DIAGRAMS.md docs/STRUCTURE.md docs/VALIDATION.md specs/spec-architecture.md
```

```bash
git commit -m "docs: describe the checks of 0.7.5"
```

- **C3** Plans. They are not part of the npm package.

```bash
git add docs/plans
```

```bash
git commit -m "docs: add open tasks, Mission follow-up and review guide"
```

- **C4** Comment removals outside `src`.

```bash
git add .github/workflows/publish.yml .pi/mission.yaml dev-shims scripts/check-format.mjs trivy_scan.sh
```

```bash
git commit -m "chore: remove comments that repeat the code"
```

- **C5** Release. `CHANGELOG.md` already holds 35 entries under 0.7.5 that cover the 28 change notes. The release commit of 0.7.4 removed the notes it had folded in, and this one does the same.

```bash
git rm -q .changeset/*.md
```

```bash
git add CHANGELOG.md package.json package-lock.json
```

```bash
git commit -m "chore(release): v0.7.5"
```

The release of 0.7.4 went through a branch `release/v0.7.4` and a pull request. No branch exists for this work.

## 9. After the release

- Mission pins 0.7.3. Raise the pin (T1) and check Mission's live scenario with the new refusal texts (T2). Section 2.2 is what Mission's agents will meet.
- The suggestions for Mission are M1 to M14 in `pi-mission-follow-up.md`.
- The direction after the release is in `open-tasks.md` under "Order of work": hide protected values, then let the operating system refuse, in place of single fixes. The owner adopted it on 2026-12-25. The limits of hiding H1 to H5 are there too.
