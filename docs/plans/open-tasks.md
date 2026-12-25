# Open tasks after the shell-reader work of 2026-12-24 and 2026-12-25

This list holds what is left after the work on `zeroAccessPaths`, file patterns, folder changes, word brackets and `${...}`, and after the gap review of 2026-12-25. Each task names one command that shows it, the place in the code, and what done means. The codes are the ones used during that work. Since 2026-12-25 the work follows the direction under "Order of work", and the tasks are no longer closed one by one.

Closed tasks are not listed. `CHANGELOG.md` under 0.7.5 and `docs/POLICY.md` hold what they changed, and the last section names their codes. A task that was closed in part keeps its code and holds only what is left.

Every fix starts with a test that fails before it, in `test/policy-evaluate.test.mjs` for a decision and in `test/tool-guard.test.mjs` for the whole guard flow.

## Order of work

On 2026-12-25 the owner adopted a new direction in place of the groups G2 to G8. GuardMe stops predicting from the text of a command what it will read or write. It enforces at two places where the result is exact, and keeps a short list for the rest.

- **L1 Hide instead of refuse.** What a tool returns never shows a protected value, whatever the command looks like. 0.7.5 does this for secret variables (`src/policy/secret-values.ts`, `src/events/register-redaction.ts`, `docs/POLICY.md` under "Secret values in what a tool returns"). Next are the values inside protected files.
- **L2 Let the operating system refuse.** The bash tool runs in a sandbox. It may write in the project and the temp folders only, and it cannot read the credential stores of the home folder. This is the owner's boundary model of 2026-11-09, enforced by the system instead of by reading commands.
- **L3 A short list of actions** that no file rule covers: cloud CLIs, force push, `terraform apply`, a new Pi session.

What was measured on 2026-12-25:

- Of 7,376 recorded commands, 755 are stopped at the first attempt. 336 of them name no protected file: GuardMe cannot read the command. About 130 of the 336 name a script or a file that is gone since the recording. 105 more print the environment.
- Of 10 one-line programs that read `.env` with a file name built in code, 7 pass, such as `python3 -c "print(open('.e'+'nv').read())"`. So the 336 refusals stop no agent that wants the file.
- In the macOS sandbox with a profile of 7 lines, 9 of 9 reads of a protected file failed, among them these programs. A write outside the project failed, and work inside the project ran. The sandbox adds 9 ms per command.
- Pi 1.9.1 lets an extension change a bash command before it runs (`tool_call` with a mutable `input`), and it offers a bash tool with a `spawnHook` for the command, the folder and the environment.

The steps, in order. Each step ends with a replay of the recorded commands and a count of what changed.

| Step | What | Done means |
| --- | --- | --- |
| 1 | Release 0.7.5 | T1. The owner commits and publishes. |
| 2 | L1 for files | Built on 2026-12-25 for the env files in and below the folder of the session, in 0.7.5 (`src/policy/secret-files.ts`). The programs that pass the text reading print a marker instead of a value, checked with real programs and through real Pi. Of 54,216 recorded tool results none holds one of 100 random values, and the check takes 0.4 ms per result with 100 values. The search for env files takes 0.5 ms for a typical project and up to 34 ms for the largest of 50 local repositories. No command is refused or asked more than before. Left: H4, and the stores of the home folder, which L2 covers. |
| 3 | Refusals without a job | A command that GuardMe cannot read and that names no protected file runs when it only reads. A command that prints the environment runs with the values hidden. The owner decides first (Q2, Q3), with the counts of the replay: up to 336 and 105 recorded stops. |
| 4 | L2 | The bash tool runs in the sandbox on macOS and on Linux. Linux is tested first, because nothing is measured there. Where no sandbox exists, GuardMe says so at the start of the session and keeps reading commands as today. A write that GuardMe cannot resolve runs, because the system refuses it outside the allowed folders. |
| 5 | Take out what L1 and L2 replace | The prediction of writes, the reading of scripts and code for file access, and the refusal of forms that the shell reader cannot read. The owner decides per part (Q4). |

Questions for the owner, each at its step:

- **Q1** (step 2) Decided on 2026-12-25: GuardMe reads the env files of the project itself to know which values to hide, with no setting that switches the reading off. The values stay in memory and are written nowhere. Left open: the false hits are measured with random values and with the values of template files only. A measurement with the owner's real env files needs the owner's word.
- **Q2** (step 3) "Refuse what GuardMe cannot read" is the deny-first rule of this project. Step 3 ends it for reads.
- **Q3** (step 3) For `env` and `printenv`: hide the values of the variables that are named like a secret, as today, or hide every value except a list of harmless names.
- **Q4** (step 5) The owner decided on 2026-11-09 that GuardMe inspects interpreter scripts before they run. With L1 and L2 the system stops what a script does. The inspection stops only what it can read: 7 of 10 programs passed it.

Limits of the direction:

- L2 cannot tell a tool that uses a file from an agent that shows it. Denying `.env` to every process would break `npm test` in a project that loads it. So L2 covers writes and the stores of the home folder, and L1 covers the secrets of the project.
- L1 misses output that a command changes before it prints it (H1), and a value that a program sends over the network without showing it. ProtectMe reads command texts too.
- macOS marks `sandbox-exec` as deprecated, and it still ships. Linux needs bubblewrap or Landlock, and neither is tested. Windows has no such sandbox.
- A container runtime is a way out of the sandbox (F61).

The tasks in sections 2 to 6 are no work list any more. They record forms that GuardMe refuses without need or does not read, and they are the test cases for steps 3 and 4. After step 3 the forms that only read run. After step 4 the forms that write run inside the allowed folders and fail outside. These stay tasks of their own: T1, T2, F7, F9, F61, F62, F67, F69 and F73.

What hiding does not cover:

- **H1** A value that a command changes in another way before it prints it: reversed, as hex, split over lines, encrypted.
- **H2** The output that Pi shows while a command still runs. A program that drives Pi over RPC gets it as `tool_execution_update` with the value in it. An extension cannot change that event. See M14 in `docs/plans/pi-mission-follow-up.md`.
- **H3** The output of a command that a person types with `!`.
- **H4** A secret in another file than an env file in or below the folder of the session: an env file above that folder, such as the root of a repository when the session runs in a subfolder, a key file, or another file that a rule protects. Also a secret under a key that is not named like one, such as a webhook address in `SLACK_WEBHOOK_URL`. Done: the env files between the folder of the session and the root of its repository are read too.
- **H5** A part that a program takes out of a value, such as one field of a JSON value. The password of an address is found.

## 1. Release

The review of the whole change, the replay of recorded commands against 0.7.3 and 0.7.4, and the five decisions of the owner from 2026-12-25 are in `docs/plans/review-0.7.5.md`.

- **T1** Release this work, then raise the GuardMe version that Mission pins. Until then Mission runs 0.7.3, which is open to every form closed here.
- **T2** With the new pin, add the closed forms to Mission's live scenario `models-json-guard` and check its `after` texts. Refusals are worded differently per version. Watch the first Mission runs for two kinds of call that agent mode refuses at every attempt: a program handed to another program that GuardMe cannot read, and a copy or an archive of a folder with more than 20,000 files (P5 and P6 in `docs/plans/review-0.7.5.md`).

## 2. Ways around a rule without a question

- **F47** A folder change inside a sourced file is not followed. `. ./enter.sh; cat one.txt` reads a file under `denyPaths` when `enter.sh` holds `cd closed`. The same goes for `shopt -s cdable_vars; v=closed; cd v`. Place: `startFolders` in `src/policy/shell-target-facts.ts`. Done: the name counts from the folders that the sourced file can enter, or the call is refused.
- **F78** A script or code that a call hands to another program is inspected. Left:
  - A program named in a settings file that the call does not point to: the config of a repository reached with `git -C` or `--git-dir` (83 recorded calls use `-C`), a tmux config (`tmux -f`, `source-file`), an npm config file (`--userconfig`, `npm_config_userconfig`). A question for the npm file would stop the 3 recorded install tests that set it.
  - `export HOME=DIR` before a later `git` call. A changed `HOME` counts only as a prefix of the git call.
  - A command typed with `tmux send-keys` into a program that runs in the window, such as a Python prompt.
  - `docker run`, `make`, `just` and other build tools run what their files say.
- **F79** Code that a shell script or a code file starts is inspected. Left:
  - **F79b** A file that a package script starts is not opened: `npm run build` with `"build": "./build.sh"` or `"build": "python3 x.py"`. Measured on the local repositories: of 578 package scripts 243 start a file, and 240 of those run today. With the files opened like in a direct call, 65 of the 240 would be stopped, 36 of them with a refusal that no approval lifts: 17 `test` scripts, 11 `check` scripts, 10 `smoke` scripts and 6 `dev` scripts among them. Most hold code GuardMe cannot read to its end, such as a command that the code puts together. With only a refused command or a protected file counting, 10 would be stopped: 4 `test` scripts for texts in test files (**F71**), 3 scripts that write to a place a variable names, 2 release scripts that call a cloud CLI, and 1 script that reads the `.env` of another project. Done: F71 is closed first. Then the files of a package script are opened, and only a refused command or a protected file stops the call. The test `nested scripts N7` in `test/nested-scripts.test.mjs` holds today's behavior.
  - A code file that is not there when the call starts is passed over, because the script may build it first.
  - `python3 -m MODULE` is not followed, in a direct call either. `node --run NAME` behind `NAME=value` or inside `if` in a shell script is not followed.
- **F80** Found on 2026-12-25, older than this work. The line-by-line reader of script files drops a line that starts with `NAME=value` before a command, or with `then`, `else`, `do`, `{` or `(`. Such a line is not judged in a shell script outside the project and the scratch folders: `sh ~/tools/x.sh` with the line `X=1 cat ~/.ssh/id_rsa` runs, and the same line without `X=1` is refused. It is not judged in a file that `write` or `edit` puts down with insecure edits off either: `X=1 sudo ls` passes. A script of the project is judged as a whole when it runs, so it is not affected. Place: `shellLineLooksEvaluable` and `isPlainShellAssignment` in `src/policy/script-content.ts`. Done: a line is dropped only when it holds nothing but assignments or keywords. Count the writes of the recorded sessions that become refused first.
- **F81** A script, a program or a code file that the same call writes is refused before it runs. Left:
  - A program GuardMe does not read can rewrite the file: `npm run build && node dist/cli.js`, `python3 make.py && python3 made.py`, `patch x.py < fix.diff && python3 x.py`, `git apply fix.diff && python3 x.py`. A refusal here would stop every build followed by a run.
  - **F83** The older review still asks for a call that only changes the mode of a shell script, touches it or removes it: `chmod +x x.sh && ./x.sh`, `sh x.sh && rm x.sh`. Of the 9 recorded commands that meet it, 7 are of this kind. In `agent` mode a retry passes it, and the script is inspected as it is. Done: a mode change, a `touch` and a removal are no write there either, and `R67.4` is tested through the whole guard.
- **F84** Found on 2026-12-25, in 0.7.4 too. A program copied into the project runs under its new name, without the rules for its old name: `cp /usr/bin/env ./e` in one call and `./e` in the next prints the environment, where `env` and `/usr/bin/env` are refused. The same holds for other system programs that a rule refuses by name, such as `printenv`. A program of the project needs no allow rule and is not inspected, because GuardMe cannot read it. Place: `nativeExecutableTokens` in `src/policy/shell-target-facts.ts` and `isNativeExecutableSegment` in `src/policy/evaluate.ts`. Since 2026-12-25 the value of a secret variable is hidden in the output of such a program, so this way to read the environment is closed. The copy still runs without the other rules for its old name. Done: a program of the project that is a copy of a system program is judged under the name of that program, or a copy of a program from outside the project into it is refused. None of the 12,952 recorded commands starts a program of the project.
- **F17** A search pattern that becomes several names, such as `rg {x,FILE}`, is checked for `zeroAccessPaths` only.

## 3. The shell reader

- **S1** Compare the whole `$(...)` with the copy of bash 3.2's reader (`oldPairEnd` in `src/policy/commands.ts`), as is done for `${...}`. Today single rules cover it: a `case`, a bracket in `${...}`, a comment that ends with a backslash, and the older ones for arithmetic and word brackets. The comparison needs bash 3.2's rule for a comment inside `$(...)`, which differs by place: at the start of a substitution between double quotes a `#` is no comment for it, behind a space it is.
- **S2** Run the random programs in bash 4 and in bash 5.0 to 5.2. Only bash 3.2.57 and bash 5.3.20 were run. The agents' containers have their own bash version.
- **S3** Put the random-program check into the repository. It runs programs with marked commands in two bash versions and through GuardMe, and reports each command that ran unseen while GuardMe allows the program. Its scripts lie outside the repository (see the end of this file).
- **S4** Bash goes on with the next line after an error inside an array assignment: `x=( ; "a` + new line + `CMD` + new line + `")` runs `CMD` in bash 3.2 and 5.3. Nothing runs unseen today, because GuardMe blocks every array assignment (F52). Whoever opens F52 has to refuse an operator inside the brackets.

## 4. Commands that are refused or blocked without need

- **F51** GuardMe does not know `[[ ... ]]` as one command and reads `&&`, `||`, `(`, `<` and `>` in it as shell operators. `[[ -n "$a" && -n "$b" ]] && echo ok` is blocked, `[[ $a == b || $c == d ]]` and `[[ $x < $y ]]` are refused.
- **F52** An array assignment such as `a=(1 2 3)` is blocked as an unknown command. See S4 before opening it.
- **F56** A function header with a backslash and a new line in it, `fun\` + new line + `ction g { CMD; }; g`, is not read as a definition, so the call is blocked as an unknown command. Place: `unquotedValue` in `src/policy/commands.ts`, which takes a word with such a line break for a quoted one.
- **F48** Behind `cd sub`, a name with `..` is also judged from the project folder. `cd src && rm ../dist/x.js` and `cd src && cd ../docs` are refused as paths outside the project.
- **F49** A `cd` inside `( ... )` counts for the commands behind the brackets. `(cd closed && ls); cat one.txt` is refused. It also doubles the folders with every such line, which costs time in long scripts.
- **F86** Listed as L2 before. Three forms that bash runs right are refused since 2026-12-25: `"$${x}"` between double quotes, `${x/(a)/b}` without quotes inside `$(...)`, and `${ command; }` on bash 5.3. The first two need a comparison of both bash readings (S1).
- `coproc CMD` and `a+=1 CMD` are blocked as an unknown command, and `a[0]=1 CMD` is refused.
- For a project directly in the home folder, `cd src; npx eslint ..` is refused, and `cd src && npx eslint ..` works.

## 5. Smaller ones

- **F50** The question before a delete of files that git tracks looks in the project folder only. `cd src && rm -rf deep` asks nothing.
- **F7** A call with two things to approve asks three times instead of twice. Place: `askNowAfterAnApproval` in `src/events/register-guard.ts`.
- **F8** An approval never releases `file` behind `find -exec` or `xargs`, although GuardMe lists it with `cat` and `wc`.
- **F9** In agent mode 9 of 3,231 recorded commands are told to retry, although the retry is always refused.
- **F12** The names behind `zip -x` are read as files, so `zip -r a.zip . -x .env` is refused.

## 6. After the gap review of 2026-12-25

- **F60** A mapped tool with two paths is judged with one action. `lsp_navigation` with `rename_file` (`filePath`, `newFilePath`) passes as an edit of both, so `noDeletePaths` does not stop a rename of `package-lock.json`. Place: `extractToolPathValues` and `toolContractToAction` in `src/events/register-guard.ts`. Done: with `newFilePath` in the input, the other path counts as a move.
- **F61** `docker *` is allowed, and the daemon gives root on the host: `docker run -v /:/host …`. Audit 12 lists it as B2, phase `privilege-gates`. Only `docker compose config` is closed.
- **F62** Terraform, OpenTofu and Terragrunt are refused in the forms that print sensitive values. Left:
  - A local state file is read like any file: `cat terraform.tfstate`. No built-in rule covers `*.tfstate`. 39 recorded commands name `tfstate`, most of them as a pattern to leave out, so a path rule needs a count first.
  - A value that the provider does not mark as sensitive is shown by `terraform state show` and `terraform show`.
- **F63** GuardMe reads sed scripts. Left for awk: an awk program can write a file with a computed name and start a computed command, also from `awk -f FILE`. GuardMe reads `print > "name"` and `system("text")` in the program of the call only. Audit 12 lists it as B16.
- **F64** GuardMe reads what an archive holds and judges a folder that a call takes whole file by file. Left:
  - A list of names in a file is not followed: `tar -T`, `rsync --files-from`. `gzip -r` is judged for the folder it names only.
  - An archive GuardMe cannot read (`.tar.xz`, `.tar.bz2`, `.7z`, a pipe) runs without a check when it lands in a new or empty folder or outside the project.
  - A folder with more than 20,000 entries is not checked to its end. A copy or an archive of it needs a person. A move or a removal is refused only for a rule that names a place inside it, and else falls back on the older scan of 4,096 entries.
  - `zip -x` is not followed, so a `zip -r` of a folder with a protected file is refused (see **F12**).
  - Audit 12 plans the same ground as R50 and R53 with the contracts `utility-effects` and `recursive-targets`. `TreePlan` and `expandTreeAccess` carry these names. The search plan (`kind: 'search'`) and the changed return value of `utilityEffects` are not built.
- **F65** `readOnlyPaths` and `noDeletePaths` hold for the commands GuardMe knows to change files. A default-allowed command with an output file it does not know still writes: `xxd a b`, `openssl req -out FILE`, `ffmpeg … FILE`, `go build -o FILE`, `rsvg-convert -o FILE`. Done: each default-allowed command with an output option is listed in `src/policy/utility-access.ts`, or an unknown command that names a file under such a rule asks.
- **F66** A secret variable that a call copies, traces or sends in a printed request is refused. Left: the older print check reads a variable inside `$(…)` as printed. `echo "$(curl -H "Authorization: Bearer $API_TOKEN" …)"` is refused, and the same call with the result in a variable runs.
- **F67** A tool that `guardedTools` does not map is outside GuardMe, also a tool of an MCP server. `/guardme diagnostics` does not list the active tools that are not guarded. Done: the Diagnostics screen names them.
- **F68** `make` runs the recipes of a Makefile that GuardMe does not inspect, while the scripts of `package.json` are inspected. Audit 12 lists the content side as B42.
- **F69** `pi -p --no-tools …` and `pi --mode json --no-tools …` run without a question, because a session without tools that prints and ends can change nothing. This rests on what `--no-tools` and the modes do in Pi. Check it with each Pi release that changes its flags.
- **F70** `bun -e` and `deno eval` are not read as inline code. Audit 12 lists it as B21 and B52.
- **F71** Texts in a test file count as code. A test that holds `"require('child_process').execSync('sudo ls')"` as data is refused when an agent runs the file with `node --test FILE`. `npm test` is not affected, because a package script does not inspect the files that `node` gets.
- **F72** `printenv HOME` is refused and `echo $HOME` runs. `jq '.env' file.json` is refused as a reference to a `.env` file.
- **F73** `kill` and `pkill` are allowed for every process of the user, also Pi and its orchestrator.
- **F77** A path behind a link that the same call makes is judged where the link leads. Left:
  - A read behind a link GuardMe cannot read is not judged: `ln -s "$DIR" out && sort out/keys.env`.
  - A copy of a link whose source only a variable names is not followed: `cp -R "$L" out && echo x > out/file`. A refusal here would stop every `cp -r "$SRC" dir` that is followed by an edit in `dir`.
  - An archive GuardMe cannot read can bring a link into a new folder, and a later command of the same call can write through it. A refusal here would stop `curl … | tar xz -C tool && chmod +x tool/bin/x`.
  - After a program GuardMe does not read, a link to a file that does not exist yet is counted only where nothing was at its place: `npm run clean; ln -s docs/new.md dist; cp x dist` writes when `dist` was a folder.
  - A relative path in code is checked for GuardMe's own files and git hooks only, with or without a link. `cpio -pl` is blocked as an unknown command, and `pax -rwl` asks a person.
- **F75** `mv FILE .` is refused in a project that holds `.env`, `.git` or a lockfile. The folder a file is moved into gets the action of the move, so the scan for protected names runs over the whole project. Place: `protectedMutationDescendantTargets` in `src/events/register-guard.ts`. Done: the folder a move or a copy lands in is left out of that scan. The file it lands on is judged by the file-by-file check.
- **F76** `rm -rf node_modules` and `mv node_modules old` are refused, with no approval, when a package has a folder or a file with `credential`, `secret` or `token` in its name, such as `@aws-sdk/credential-provider-env`. Place: `isProtectedDiscoveryEntry` in `src/events/register-guard.ts`, which counts these words for a removal. Done: a removal counts the exact names of secret files only, as the file-by-file check does.

Left after the usability pass of 2026-12-25, counted on the recorded commands whose folder still exists (747 of 7,376 are stopped):

- **U1** A reading command with a file pattern that matches no file is refused, because a file that an earlier command of the call creates would not be judged. 95 recorded commands get this refusal. 74 of them ran without an error when they were recorded, so their files are gone since, and 16 printed "No such file" at that time.
- **U2** 34 of the 77 recorded calls with `xargs` or `find -exec` are still refused: inside `$(…)`, behind `cd`, from `git ls-files` or `rg --files`, with a folder outside the project, or beside a program GuardMe does not know to only read. A folder outside the project is refused by the rule of the full-path decision.
- **U3** 8 `find` calls are refused for a file in a folder named `secrets` or a file named `dev.secret.tfvars`. `rg -n TEXT .` over the same folder runs. The words `secret`, `token` and `credential` count for a file that a call reads by name, and the list of `find` is judged like typed names.
- **U4** 20 heredocs are refused for another reason than the `;`: a consumer GuardMe does not know, or a heredoc inside `$(…)`.
- **U5** 19 command names from a variable (`"$repo/node_modules/.bin/tsc"`) and `case` patterns read as command names, 11 redirect names with `$$` or a counter, and 11 `trap 'rm -rf "$tmp"' EXIT` behind `&&`.
- **U6** A loop variable is not read as a place to write (`cp "$f" "$f.bak"`, `> "$f.log"`). No recorded command has this form.
- **U7** Counted on the 158 shell scripts of the local repositories, not on recorded commands: `sh FILE` is refused for 153 of them, and for 149 with a rule that allows every command. 0.7.3 refused 148. Reasons with every command allowed: 43 heredocs with an unquoted end word, 32 command substitutions with a variable, 29 redirect names GuardMe cannot resolve, 11 cloud CLI calls, 10 command names from a variable. Agents reach these scripts through `npm run NAME`, which does not open them (**F79b**).

The suggestions for Mission are in `docs/plans/pi-mission-follow-up.md`.

## Limits that stay

These are in `docs/POLICY.md` and are no tasks: code that an agent runs (`python3 -c`, `node file.js`, `npm test`), names read from a file, aliases, and code that the shell runs later from a text (`let "a[$(x)]"`, `PS4`). A variable in the arguments of a command behind a wrapper stays refused (`nice printf '%s' "$NOTE"`), because the audit contract R18 keeps it.

## Where the details are

The full record with every command form before and after, the requirements and their tests is a local note, outside the repository:

`~/Library/Application Support/Claude/side-session-notes/local_6dc84970-de87-409e-9236-a2c35aa428d0/guardme-zero-access-paths.md`

The scripts of the checks lie next to it in `guardme-tools/`: the random programs (`parsefuzz6.mjs`), the comparison of `oldPairEnd` with the real bash 3.2 (`old43src.mjs`), the single changes to the code that a test has to catch (`mut43.mjs`), the comparison of decisions for recorded commands and scripts (`corpus.mjs`, `cmp43.mjs`, `sd43.mjs`), and the real Pi sessions (`mklive43.py`). They hold absolute paths of the machine they were written on.

## Closed and taken out of this list

Closed on 2026-12-25: F1, F10, F11, F13, F74, F82, F85, group G1 and T3. The groups G2 to G8 were dropped on the same day for the direction under "Order of work". Closed in part, with what is left above: F12, F62, F63, F64, F65, F66, F77, F78, F79 and F81. F5 no longer shows: the suite passes with the plain `$TMPDIR` of macOS.
