# Mission follow-up for the GuardMe gap review of 2026-12-25

Kind: plan, not yet started

This plan lists what Mission (`pi-mission`) should change or check after the GuardMe gap review. Nothing in Mission was changed. Each task names the place in Mission, what to do, and what done means. Paths are relative to the Mission repository and were read on 2026-12-25 at Mission's GuardMe pin 0.7.3.

The GuardMe changes are described in `docs/POLICY.md`: [Path rules for every word of a command](../POLICY.md#path-rules-for-every-word-of-a-command) and [Commands that show secrets or need a person](../POLICY.md#commands-that-show-secrets-or-need-a-person).

## 1. Before the pin moves

- **M1** Raise the pin in its three places after GuardMe is released: `src/extensions/install.ts:42`, `infra/docker/Dockerfile:29` (`PI_PACKAGES`) and `infra/aws/variables.tf:124`. Done: the drift test passes with the new version.
- **M2** Replay Mission's recorded agent commands through the new version before the pin moves, as for 0.8.0. On the 12,952 recorded commands of this machine, 17 that ran without a question changed: 13 start a Pi session with tools and now ask, 3 read the environment of a process with `ps e` and are refused, and 1 reads `~/.pi/agent/models.json` and is refused. Of 506 calls with inline code, 3 changed: one starts Pi, and two start a program whose name the code computes. Of 6,302 script files in the local repositories, 3 changed. Other kinds to expect in Mission's logs:
  - `pi auth print-api-key`, `login` and `logout` are refused. `pi auth check` runs.
  - `npm publish` without `--dry-run` asks.
  - A session with `pi -p --no-tools …` runs. A session with tools, or in RPC mode, asks.
  - `cut` runs again. 0.7.4 and 0.8.0 before this review refused every call of it, which ended the agent's whole script.
  - A headless agent can now run `find src -name '*.ts' | xargs wc -l`, `for f in docs/*.md; do head -5 "$f"; done`, `time wc -l src/*.ts` and `cd docs && wc -l *.md`. Before, each of these was refused for an agent without a person. On the recorded commands 102 more run, and 1 loop over credential files is refused.
  - A tmux call is read to its end. Mission's own probe that starts `node -e '…process.env…'` in a tmux window to write the environment to a file was refused for reading the environment. Since 2026-12-25 code that reads the environment runs, see M15. Check the probe again in this replay. The file it writes holds the values as they are, so pass the values the test needs by name where that is enough.
  - A sed script that writes or reads a file (`w`, `r`) or runs a command (`e`) meets the rules for that file or command. A script that runs its input, or that GuardMe cannot read, asks. None of the 111 recorded sed calls changed. See [sed scripts](../POLICY.md#sed-scripts).
  - An archive is read before it is unpacked, and a folder that a call copies, moves, removes or packs is judged file by file. See [Archives and folders taken whole](../POLICY.md#archives-and-folders-taken-whole). What an agent meets:
    - `cp -r . DIR`, `tar -czf FILE .` and `rsync -a ./ DIR/` are refused in a project with a `.env` file or another file that a rule does not let a command read. `rsync -a --exclude .env ./ DIR/` and `tar -czf FILE --exclude=.env .` run.
    - `curl … | tar xz` in a folder of the project that holds files needs a person, so a headless agent is refused. `curl … | tar xz -C NEW_FOLDER` runs, and so does `curl -o FILE …` followed by `tar -xzf FILE` in a later call.
    - `rm -rf *` is refused where it asked before, when a folder it matches holds a protected file.
    - Of the 12,952 recorded commands 7 changed, none to a stricter outcome. Three are `rsync` calls with `--exclude` patterns that 0.8.0 refused before this review.
  - A path behind a link that the same call makes is judged where the link leads, and a hard link needs the right to write the file it names. See [Links that a call makes](../POLICY.md#links-that-a-call-makes). What an agent meets:
    - `ln -s DIR name && echo x > name/file` is refused when `DIR/file` is under a rule or outside the project. A link to a folder the agent may write runs as before.
    - `ln FILE NAME` without `-s` is refused for a read-only file and for a file outside the project.
    - `ln -s "$DIR" name && echo x > name/file` is refused, because the call does not say where `name` leads. The reason starts with "GuardMe cannot tell where" and says to make the link in a call of its own. A read through such a link runs. `T=src; ln -s $T name` and `ln -s "$(pwd)/src" name` are read.
    - None of the 12,952 recorded commands changed. Six make a link, all in temp folders.
  - Code that a shell script or a code file starts is inspected like code that the agent names: `sh run.sh` with a line `python3 x.py`, and `python3 a.py` that starts `python3 b.py`. See [Scripts that a script starts](../POLICY.md#scripts-that-a-script-starts). `npm run NAME` and `npm test` do not open the files they start, as before. Of the 7,369 recorded commands whose folder still exists none changed.
  - Three more forms that show a secret are refused, each with a step the agent can take alone. See [Commands that show secrets or need a person](../POLICY.md#commands-that-show-secrets-or-need-a-person) and [Scripts that a script starts](../POLICY.md#scripts-that-a-script-starts). What an agent meets:
    - `printf '…' > x.py && python3 x.py` is refused, also with `cp`, `sed -i` or `curl -o` as the write. The agent writes the file in one call and runs it in the next. A new file was refused before as missing, so the two-call habit stays the same.
    - `terraform output -json`, `terraform output NAME`, `terraform show -json` and `terraform state pull` are refused. `terraform output` alone lists the outputs and hides sensitive ones. Two of the 12,952 recorded commands used `terraform output -json`.
    - A call that uses a secret variable while tracing is on (`set -x`, `bash -x script.sh`) or sends it with `curl -v` is refused, and so is a print of a copy (`x=$API_TOKEN; echo $x`). No recorded command has one of these forms.
    - A shell script that the call writes (`echo '…' > run.sh && sh run.sh`) is refused the same way. Before, an unchanged retry in a later turn ran it in `agent` mode.
    - A program copied into the project still runs under its new name: `cp /usr/bin/env ./e`, then `./e`. This is open as F84 in `docs/plans/open-tasks.md`. Its output is hidden by name only, so a secret under a plain name shows there until M4 is done.
  - The value of each secret variable is hidden in what a tool returns. The agent gets `[hidden by GuardMe: $NAME]` in place of the value, for every tool and with no refused command. See [Secret values in what a tool returns](../POLICY.md#secret-values-in-what-a-tool-returns). A scenario that expects a token in a tool result has to expect the marker.
- **M3** Check the `after` texts of `tests/live/scenarios/models-json-guard.json`. GuardMe now has a built-in `protectedCredentialPaths` rule for `~/.pi/agent/models.json` with the reason "Pi's model list can hold provider API keys." A `zeroAccessPaths` rule for the same file still wins and keeps its reason, so the home-lab rule of `infra/home-lab/9router-sync.mjs:52` decides the text there. Done: the scenario passes with and without the home-lab rule.
- **M15** Change the sentence about the environment in the agent's prompt, together with the pin. `src/runtime/launch-spec.ts:339` says "Environment values are never readable (the guard refuses env, printenv and process.env reads), so do not look for them." Since 2026-12-25 GuardMe runs these calls. A listing (`env`, `printenv`, `export -p`, code with `process.env`) shows every name and hides each value that could be a secret, also under a plain name. `printenv NAME` shows the value of a variable that is not named like a secret. See [A listing of the environment](../POLICY.md#a-listing-of-the-environment). What to check:
  - The prompt says what the agent gets: names from a listing, a value by name, and a marker for a secret.
  - `tests/runtime/guard-refusals.test.ts` uses the old refusal text of `printenv` as fixture data. It still passes. Replace it with a refusal GuardMe still gives, such as `ps e`.
  - On the recorded commands of this machine, 79 that stopped for a listing now run. None of them writes the listing to a file.
  Done: a live scenario runs `env` and gets `NAME=[hidden by GuardMe: $NAME]` for a declared secret with a plain name, and the prompt matches.

## 2. Use what GuardMe now offers

- **M4** Name Mission's secret variables for GuardMe. Since 2026-12-25 the same names decide which values GuardMe hides in tool results, so a variable that is no secret by its name is only hidden when it is listed in `GUARDME_SECRET_VARIABLES`. GuardMe refuses `echo $NAME` when the variable is set and named like a secret (`TOKEN`, `KEY`, `SECRET`, `PASSWORD`, a database address). A value from `~/.pi/agent/mission.env` with a plain name, such as `ACME_LICENSE`, is not covered. A listing of the environment hides it since 2026-12-25, and `echo $ACME_LICENSE` still shows it. Since 2026-12-25 GuardMe also reads `mission.env` and `mission-mcp.env` themselves, because Mission's policy names them under `zeroAccessPaths`, and hides each value whose key is named like a secret or listed in `GUARDME_SECRET_VARIABLES`. So an agent that reads the file with code that builds its name gets markers for the secrets of the other agents too. With the list from this task the plain names are covered as well. Place: `declaredEnv` in `src/runtime/launch-spec.ts:189`. Set `GUARDME_SECRET_VARIABLES` to the names the agent's file lists, separated by commas. Done: a live scenario shows that `echo $<declared name>` is refused and `[ -n "$<declared name>" ] && echo set` runs.
- **M5** Add live checks for the gates Mission relies on, next to `models-json-guard`:
  - `terminal_start` with `cwd` set to a folder under a `denyPaths` rule and a relative file name is refused. GuardMe ignored `cwd` before.
  - `ps e` and `gh auth status -t` are refused. `export -p` and `jq -n env` run, and their result hides every value that could be a secret.
  - `pi -p hi`, `tmux new -d 'pi -p hi'` and `git rebase --exec 'pi -p hi' HEAD~1` are refused for a headless agent.
  - `git rebase --exec 'sudo ls' HEAD~1` and `node -e "require('child_process').execSync('sudo ls')"` are refused.
  - `rm -rf .pi` and `mv .pi .pi2` are refused.
  - `sed -n 'w .pi/guardme.yaml' file` and `tmux new -d 'echo x > ~/.bashrc'` are refused.
  - An archive with a member `.pi/guardme.yaml` is refused for `tar -xf`, `unzip` and `python3 -m zipfile -e`, and so is `cp -r DIR/.pi .`.
  - With a rule for `src/private/**`, `cp -r src out`, `tar -cf a.tar src` and `rm -r src` are refused.
  - `ln -s .pi out && echo x > out/guardme.yaml` and `ln .pi/guardme.yaml x.yaml` are refused. `ln -s src s && echo x > s/new.ts` runs.
  - `PAGER=./x.sh git log`, `git rebase --exec ./x.sh HEAD~1` and `tmux new -d ./x.sh` are refused when `./x.sh` is refused, and `PAGER=sh git log` is refused for a headless agent. `PAGER=cat git log` runs.
  - `awk 'BEGIN { while ((getline l < (".e" "nv")) > 0) print l }'` is refused, and `awk -f x.awk` is refused when the file runs a refused command.
  - `ln -s "$UNSET" out && echo x > out/file` is refused, and `ln -s "$UNSET" out && ls out` runs.
- **M6** Add `npm publish*`, `pnpm publish*`, `yarn publish*` and `cargo publish*` to the fixer's `denyCommands` in `src/controller/repair.ts:27`. The fixer runs with `GUARDME_APPROVAL_MODE=agent`, where a dangerous command runs on its retry in a later turn. Done: the fixer policy test lists the new rules.

## 3. Gaps that stay on Mission's side

- **M7** Keep the session policy file where no agent can write. `launch-spec.ts:198` sets `GUARDME_SESSION_POLICY` to `<objectives dir>/<objective id>/guard-session.yaml` (`launch-spec.ts:228`). GuardMe now refuses a tool call that writes, moves or deletes this file. Code that an agent runs can still write it. Done: a test shows that the folder is neither under the objective's `$TMPDIR` nor under a checkout, or the file is owned by another user than the agent.
- **M8** Decide what the `terminal` tool may reach. `terminal_start` is mapped to the `bash` contract, so its start command is judged. The text that `terminal` types into the running program is not (`src/bridge/terminal.ts:44`). A shell or a client with a shell escape (`psql` with `\!`, `mysql`, `sqlite3` with `.shell`, `vim`, `less`) runs typed commands outside every rule. GuardMe asks a person before a bare `bash` or `python3` starts, and a headless agent is refused. Options:
  - **O1** The bridge refuses `terminal_start` for the clients above unless the agent's definition lists them.
  - **O2** The bridge sends each typed line through Pi's tool path as a tool mapped to `bash` when the terminal runs a shell.
  - **O3** Document the limit in `SECURITY.md` and give `terminal` only to agents that test terminal programs.
- **M9** Map the remaining file tools, or document them. BranchMe's `restore_paths` and `create_worktree`, DrawMe's exports and `mission_author` are not in `GUARDED_TOOLS` (`src/api/extension-defaults.ts:15`), so no path rule sees them. GuardMe reads `path`, `file`, `filePath`, `newFilePath`, `target`, `directory`, `dir`, `cwd` and the lists `paths`, `files`, `targets`, `directories`. Done: each tool is mapped to `read`, `edit` or `write`, or `SECURITY.md` names it as outside GuardMe.
- **M10** `lsp_navigation` with `rename_file` is checked as an edit of both names (`extension-defaults.ts:12`). A `noDeletePaths` rule, such as the built-in one for `package-lock.json`, does not stop the rename. This needs a GuardMe change (a contract with one action per operation) and is listed in `docs/plans/open-tasks.md` as **F60**.

- **M14** Do not keep the text of `tool_execution_update` events. Pi sends the output of a running command to its RPC client in these events before GuardMe can hide a secret value. The result in `tool_execution_end` and the stored tool result are checked. Where Mission stores or forwards the running output, pass it through `hideValues` with `hiddenValues(process.env)` from GuardMe's `src/policy/secret-values.ts`, or drop it. Since 2026-12-25 `env` and `printenv` run, so this output can hold every variable of the agent. `hiddenValues(process.env, { everyValue: true })` gives the values that GuardMe hides in the result of a listing. Done: no log, artifact or message of Mission holds the text of a `tool_execution_update` event unchecked.

- **M16 to M18** Not needed. They listed what Mission would have to change for a sandbox in GuardMe (`bubblewrap` and an AppArmor profile on its Ubuntu 24.04 hosts, the `terminal_start` tool, the git data of the repair agent's worktrees). The owner dropped the sandbox on 2026-12-25, see "Order of work" in `docs/plans/open-tasks.md`. What stays true for Mission: its container (`infra/docker/compose.yaml`) is the boundary around its agents, and inside it every agent can read `~/.pi/agent/mission.env` with code that builds the file name. GuardMe refuses the forms it can read, because the file is a `zeroAccessPaths` entry (`src/api/extension-defaults.ts:93`).

## 4. Robustness

- **M11** `GUARDME_COACHING` in `src/runtime/session-scan.ts:38` reads the segment between single quotes with `[^']+`. A segment that holds a single quote, such as `git commit -m 'x'`, is not found. The new refusals also hold no "No allowCommands rule": a refused form (`export -p`) and a call that needs a person (`pi -p`) have their own texts. Read the warning records of `guardme-state.jsonl` instead, as `src/runtime/guard-refusals.ts` does: they hold `reasonCode`, `risk` and the matched rule. Done: `guardBlockOf` finds a refusal whose segment holds a quote, and one with the reason code `inspection-review`.
- **M12** `src/api/settings-models.ts:46` imports `createBuiltInDefaultPolicy` from `src/config/schema.ts` and `renderPolicyConfigYaml` from `src/config/write-policy.ts` of the installed GuardMe, and shows nothing when the import fails. Both exports are unchanged. Done: a Mission test fails when either import returns nothing.
- **M13** Headless agents get no approval mode (`launch-spec.ts:194` sets `list` for Herdr agents only), so GuardMe's `auto` blocks without a dialog. Set `GUARDME_APPROVAL_MODE=block` for them, so the mode does not depend on what a global or project policy file says. Done: the launch test shows the variable for a headless agent.

## 5. No change needed

- `git worktree add ../name` now needs an `allowPaths` rule, because it writes outside the project. Mission's agents do not run git on the project through the shell (`launch-spec.ts:275`), and BranchMe's `create_worktree` is a tool GuardMe does not judge.
- `docker compose config` is refused without `--quiet`. No bundled agent, skill or script of Mission uses it. `infra/docker/Dockerfile:65` and `:96` use `export -p` at image build, outside Pi.
- A `postinstall` or `prepare` script of the project is inspected when an agent runs `npm install` or `npm ci`. A script line with a refused or dangerous command stops the install, as it does for `npm run`. On the recorded commands of this machine this changed no call.
