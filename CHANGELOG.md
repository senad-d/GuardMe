# Changelog

## 0.8.0 - Unreleased

- Apply path rules from each possible working directory, including when inspecting scripts after a folder change.
- Enforce `zeroAccessPaths` across shell commands, including unknown commands and recursive content searches.
- Check the files matched by supported shell patterns. A pattern that may name a hidden secret (`cat .e*`) stays refused.
- Ask once for a call that GuardMe cannot check, where it was refused for good before. One approval, or one identical retry in `agent` mode, releases it. This goes for a program GuardMe cannot read (`source "$X"`, `"$CMD" foo`, `curl URL | sh`, a script of more than 256 KB), a file list it cannot read (`ls | xargs cat`), a redirect to an unknown name (`echo x > "$OUT"`), entering a folder outside the project (`cd ../other && npm test`) or one that the call does not name (`cd "$dir"`), and a script that is not there (`node dist/cli.js`). Refused for good stay reads of secrets, your own rules, a stop of Pi, a change of GuardMe itself, a write outside the project, a shell syntax error, and the inspection limit.
- Refuse a command that the call itself puts into a variable or a substitution when the same command is refused in plain text: `S=sudo; $S ls`, `"$(echo sudo)" ls`, `${S:-sudo} ls`, `for c in sudo; do $c ls; done`, `X='sudo ls'; eval "$X"`. No approval and no retry releases it. A program with another name still asks once (`T=node; $T x.js`).
- Replace the default `readOnlyPaths` rule `**/.pi/**` with one rule for each file and folder that Pi or GuardMe loads (`guardme*`, `settings.json`, `mcp.json`, `SYSTEM.md`, `APPEND_SYSTEM.md`, `agent/`, `agents/`, `extensions/`, `skills/`, `prompts/`, `themes/`, `npm/`, `git/`). An agent can write other files below `.pi`, such as notes and logs. A new `noDeletePaths` rule `**/.pi` keeps the folder itself. If you rely on the old rule, add `**/.pi/**` to your policy file.
- Ask once for `export PATH=…`. The default rule moved from `denyCommands` to `dangerousCommands`. If you rely on the refusal, add `export PATH=*` and `export "PATH=*` under `denyCommands`.
- Judge a file name with `secret`, `credential` or `token` by its words and type. Code, `.tf` files, templates and long document names pass (`token_store.py`, `secrets.tf`), a short name of a data file stays refused (`client_secret.json`), and an unclear name asks once (`token-rotation.yaml`). A folder with such a name is judged by the files in it. `.aws-docs` and `.azure-pipelines` are not taken for `.aws` and `.azure`.
- Run commands that only show names: `find . -not -name '.env'`, `ls --hide='.env'`, `git ls-files .env`, `git check-ignore .env`, `printf '.env\n' > .gitignore`. Before, they were refused for the word `.env`.
- Count only the files that a search reaches with `--include`, `--exclude`, `--exclude-dir`, `--glob` and `-g`: `grep -rn x ~/.pi --include='*.ts'` runs. Before, it was refused.
- Tell a read of a secret file in code from its name. `python3 -c "print(sys.argv[1] == '.env')"` runs, `open('.env')` stays refused, and an unclear use asks once, also in a script file and in test data (`node --test`). Before, the name alone refused the call.
- Ask for approval only when it can unblock the call. Approved `find` pipelines and `find -exec` also support absolute starting paths.
- Improve Bash parsing for comments, expansions, regex and pattern groups, loop and condition bodies, and function definitions. Refuse ambiguous syntax when supported Bash versions disagree.
- Apply `denyPaths` and `protectedCredentialPaths` to every file that a shell command names, whatever the command is, and apply a rule that covers a whole folder to the commands that take the files of that folder (`cp -r`, `tar`, `grep -r`, `rm -r`). A folder that another command only names is no reason to refuse (`npx prettier --check closed`, `git add closed`), and neither is a commit message, a search pattern or a test name that looks like a path.
- Refuse commands that print inherited secrets or stored tokens: `ps e`, `gh auth status --show-token`, `pi auth print-api-key`, `kubectl get secret -o yaml`, and a print of a set variable named like a secret (`echo $API_TOKEN`, `printenv API_TOKEN`).
- Ask a person before `pi remove` or `pi uninstall` takes GuardMe itself out of Pi. New Pi sessions (`pi -p …`) and other changes of Pi's packages run without a question, as before.
- Apply deny rules and hard refusals to commands handed to another program (`git rebase --exec`, `GIT_PAGER=…`, `awk system()`, `tar --to-command`, `tmux new -d`) and to commands started from inline code (`node -e`, `python3 -c`).
- Check the files that `ln`, `wget`, `unzip`, `sort -o`, `uniq`, `awk` and path-naming git commands write. Protect a `.pi` folder against a removal or a move, and the session policy file against any change.
- Judge a tool mapped to `bash` in the folder it starts its command in (`cwd`).
- Refuse the file of a process environment (`/proc/<pid>/environ`) for every command, also as a pattern and inside code. `cut` now runs like every other text utility: 0.7.4 refused each call of it.
- Read sed scripts: a file they write or read goes through the path rules, and a command they run meets the deny rules. Before, `sed -n 'w .pi/guardme.yaml' x` replaced GuardMe's own policy. A script that GuardMe cannot read runs.
- Apply the path rules to the files of a command handed to another program (`tmux new -d 'echo x > ~/.bashrc'`).
- Add more credential stores to the defaults, and require approval for commands that publish or delete on a remote (`npm publish`, `git push --delete`, `gh repo delete`).
- Read what a tar, gzip or zip archive holds and judge each file where it is unpacked. Before, `tar -xf a.tar` and `unzip a.zip` in the project folder replaced GuardMe's own policy, `.env` or a read-only file. An archive that cannot be read, such as one from a pipe, is unpacked without a question.
- Judge a folder that a call copies, moves, removes or packs file by file (`cp -r`, `rsync -a`, `mv`, `rm -r`, `tar -c`, `zip -r`), also behind a pattern (`rm -r sr*`). Before, a rule for some files of a folder did not stop a copy, a move or a removal of the folder above, and `cp -r stage/.pi .` replaced the policy. A rule for a name anywhere does not stop a copy or an archive, because each file keeps its name: `cp -r pkg out/pkg`, `tar -czf a.tgz .` and `zip -r a.zip .` run with `.env` in the tree.
- Judge the file a copy lands on (`cp other/settings.json .`) and the name a packed file unpacks to (`gunzip settings.json.gz`). `tar` and `zip` now read the files they pack: `tar -cf a.tar docs` runs under a read-only rule for `docs`. An `--exclude` value of `rsync` is no file pattern any more.
- Judge a path behind a link that the same call makes at the place the link leads to, also for a copy of a link and a link from an archive. Before, `ln -s .pi out && echo x > out/guardme.yaml` replaced GuardMe's own policy, and `ln -s /etc e && echo x > e/x` wrote outside the project. When the call does not say where the link leads (`ln -s "$DIR" out`), the names count as typed.
- A hard link (`ln FILE NAME`, `cp -l`) needs the right to write the file it names. Before, `ln .pi/guardme.yaml x.yaml` gave the policy a second name that a later call could write.
- Read the list of a `for` loop and check each file that the loop variable names (`for f in docs/*.md; do head -5 "$f"; done`). Before, such a read was refused as a path outside the project. A loop that writes, moves or removes such files (`cp "$f" "$f.bak"`) needs an approval. Before, no approval released it.
- List the files of a `find` in the project that feeds a reading command (`find src -name '*.ts' | xargs wc -l`, `find docs -type f -exec grep -n TODO {} +`) and check each one. The call runs without a question, also inside a longer call.
- Run `wc` behind `xargs` and `find -exec` without a question, also when GuardMe cannot list the files (`git ls-files | xargs wc -l`, `find src -exec wc -l {} + | awk '$1 > 900'`). `wc` prints only counts and names. A list from any other text (`cat list.txt | xargs wc -l`) still asks once.
- Run text commands with a variable inside `$(…)` (`$(basename "$f")`, `$(command -v "$tool")`), check a pattern behind `time`, `timeout` and `npx` by the files it matches, read `**` as one folder level, and read a pattern in the folder that a `cd FOLDER &&` before it enters.
- Judge a heredoc in more places: after a `;` (`ls | wc -l; python3 - <<'PY'`), behind `… | head &&`, `if`, `while` or `!`, inside `X=$(python3 - <<'PY' …)`, as data for `gh`, and with a delimiter without quotes when its text runs no command (`cat > f <<EOF`). A heredoc that GuardMe cannot follow asks once (`psql db <<'EOF'`, `cat <<'EOF' | sh`), and stays refused when its text reads a secret. Before, all of these were refused for good.
- Inspect a script or code that a call hands to another program like one it runs itself: `PAGER=./x.sh git log`, `git rebase --exec ./x.sh HEAD~1`, `git -c core.fsmonitor=./x.sh status`, `tar --to-command=./x.sh`, `tmux new -d ./x.sh`. Before, the script ran unread.
- Read more options and settings that name a program: `rg --pre`, `sort --compress-program`, `fd -x`, `nodemon --exec`, `bat --pager`, `wget --use-askpass`, `npm --script-shell`, `sqlite3 '.shell …'`, `psql '\! …'`, `gh alias set`, `git clone ext::…` and more git settings (`diff.<name>.textconv`, `merge.<name>.driver`). Read the whole command of `tmux new -d sh -c '…'`, where the part behind the first word was skipped.
- Read awk programs: a file they read or write goes through the path rules, a command they run is judged and its script inspected, and a program file (`awk -f`) is read before it runs. Before, `awk 'BEGIN { while ((getline l < (".e" "nv")) > 0) print l }'` printed `.env`. A program that puts a command or a file name together from values runs.
- Open the code that a shell script or a code file starts: `sh run.sh` with a line `python3 x.py`, `node x.js`, `awk -f x.awk`, `sed -f x.sed`, `npm run x` or `node -e 'CODE'`, and `python3 a.py` that starts `python3 b.py`. A clear danger in it refuses the call, such as `sudo` or a command that your rules deny. Nothing in it asks. Before, a one-line shell script around a code file kept the file unread. Each file is inspected once per call. A file that a package script starts is still not opened, so `npm test` runs as before.
- Judge a file that the same call writes and then runs by its new text: `echo 'sudo ls' > run.sh && sh run.sh` is refused, and `echo 'ls' > run.sh && sh run.sh` runs without a question. Before, GuardMe inspected the text the file had before the call, so the new text ran unread, and a script that did not exist yet was refused. When the call does not show the new text of a shell script (`sed -i … run.sh && ./run.sh`), it needs an approval, as before. A download that the call runs (`curl -o run.sh URL && sh run.sh`) asks once. Before, it was refused for good.
- Refuse a secret variable that a call copies and then prints (`x=$API_TOKEN; echo $x`), uses while tracing is on (`set -x`, `bash -x script.sh`), or sends with a transfer that prints its request (`curl -v`, `wget -d`). A copy that is only tested or handed on runs, and so does what a command returns (`x=$(curl -s https://api.example.com); echo "$x"`).
- Hide a secret value that Terraform, OpenTofu or Terragrunt prints without its name: `output -raw NAME`, `output NAME`, `output -json | jq -r .NAME.value`, `state pull | jq …` and `console`. The value is hidden when the name is a secret name or a `.tf` file marks it as sensitive. The secrets in the result of `docker compose config` are hidden too. All these calls run. Before, their values reached the model.
- Hide the value of each secret variable in what a tool returns, before the result is stored and sent to the model. The value is found as it is, in JSON, in an address and as base64, for every tool. No command is refused for this: `basename "$API_TOKEN"`, `make -p`, a copy of `env` under another name and a script that prints the variable run, and their output shows `[hidden by GuardMe: $API_TOKEN]`. Before, each of them gave the value to the model.
- Hide the secret values of the project's env files in what a tool returns. GuardMe reads `.env` and `.env.*` in the folder of the session, below it, and above it up to the top of its git repository before each result, and replaces the value of each key that is named like a secret with `[hidden by GuardMe: NAME in FILE]`. Code that reads the file under a name it puts together, such as `python3 -c "print(open('.e'+'nv').read())"`, runs and shows the marker. Before, it gave the file to the model. A value that a template file such as `.env.example` holds too stays visible, and so does a value that only names another variable (`${NPM_TOKEN}`).
- Hide the tokens of `.npmrc`, `.netrc` and `.pypirc` the same way, in the project and in the home folder.
- A name for a public key no longer counts as a secret: `SONAR_PROJECT_KEY`, `RSA_PUBLIC_KEY`, `STRIPE_PUBLISHABLE_KEY`, `RECAPTCHA_SITE_KEY`, `SUPABASE_ANON_KEY`, and a name with a prefix for browser code such as `NEXT_PUBLIC_` or `VITE_`. `echo $SONAR_PROJECT_KEY` runs, and the value is not hidden. Measured on the recorded tool results with real env files: 1,229 of 1,237 hidden places were project keys.
- Run a listing of the environment and hide every value in its result that could be a secret: `env`, `printenv`, `export -p`, a bare `set`, `declare -p`, `jq -n env`, an awk program with `ENVIRON`, and code with `process.env` or `os.environ`. Before, these calls were refused, also `printenv HOME`. The names stay visible. A value stays visible when it cannot be a secret, such as a path that exists or the value of `PATH`, `HOME` or `NODE_ENV`. `printenv HOME` runs and shows the value. Of 7,378 recorded commands, 79 stopped for a listing. All 79 run now, and each is marked as a listing.
- Hide the private keys and tokens of the home folder in what a tool returns: the keys directly in `~/.ssh`, Pi's `auth.json`, `mcp-auth.json`, `mcp.json` and `models.json`, `~/.aws/credentials`, the token of `gh`, the logins of Docker, Kubernetes, Terraform and other tools, and each file that a policy file names in full under `zeroAccessPaths` or `protectedCredentialPaths`. GuardMe reads these files itself before each result. Before, 7 of 10 one-line programs that build the name of a key file in code ran and gave the key to the model. No command is refused for this. A name that ends in `FIELD` names a field and is no secret (`maxTokensField`, `PASSWORD_FIELD`).
- Protect `~/.pi/agent/mcp-auth.json`, where Pi keeps its sign-ins to MCP servers. Before, `cat ~/.pi/agent/mcp-auth.json` ran.
- A marker shows a name and a file path in letters, digits and `._~/@:+-` only. Before, a file path or an npm key of a project could put its own text into a result.
- Find a hidden value also in the form a shell prints it in: between double quotes with `\$` and `\"` (`export -p`, `declare -p`), between single quotes (`set`, a trace), and as `$'…'`.
- Leave a placeholder in alphabet order visible: a value that is a part of an alphabet text, such as `12345678`, `0123456789abcdef` or the letters `A` to `X`, is no secret in a variable, an env file or a store. Code that encodes holds the same text, and hiding it would replace that text in each result. Of 54,276 recorded tool results, 255 show the digits `12345678` and 33 the hex digits `0123456789abcdef`. A name listed in `GUARDME_SECRET_VARIABLES` is hidden all the same.
- Apply `dangerousCommands` and `denyCommands` when an option stands before the subcommand: `terraform -chdir=x apply`, `git -C sub push --force`, `gh -R a/b release delete`, `npm --prefix x publish`, `cargo +nightly publish`, `helm -n x uninstall`, `docker compose -f x push`, `terragrunt run --all apply`. Before, each of them ran without a question.
- Require approval for a push that overwrites or deletes in another spelling: `git push origin +main`, `git push -d`, `git push -uf`, `git push --prune`.
- Take a joined or differently spelled name for a secret: `PGPASSWORD`, `SSHPASS`, `GITHUBTOKEN`, `dbPassword`, `db.password`.
- Hide the part of a value that a cut listing of the environment shows, as in `env | cut -c1-24`.
- Hide the values of a `.envrc`, the password of an address with several hosts, and the tokens of a store in the home folder of up to 4 MB, such as a large `~/.claude.json`. Before, the limit was 256 KB.
- Refuse a call that would write a marker such as `[hidden by GuardMe: DB_PASSWORD in .env]` over the real value in a file. Before, an agent that rewrote a file it had read could replace the value with the marker.
- Remove the details of a tool result that GuardMe could not check. Before, only its text was replaced.
- Check a result against thousands of values in one pass. Before, an env file of 256 KB made each tool call up to half a second slower.
- Check the host files that a Docker call names. A mount of a protected file or of a credential folder is refused (`docker run -v ~/.ssh:/s …`), and so is a container command that names a protected file below a mount (`docker run -v ~/.kube:/k alpine cat /k/config`) and a `docker cp` of a protected folder. Before, they ran. A mount of any other folder, named volumes, the Docker socket, `--privileged` and `docker compose up` run as before.
- Refuse a `kill`, `pkill` or `killall` that reaches Pi, a process that runs it or another Pi session, such as `kill $PPID` and `kill -9 -1`. The id may come from a variable, a pid file, `pgrep`, `pidof`, `ps` or `lsof`, or the signal from code such as `process.kill`.
- Hide the secret values of local Terraform and OpenTofu state files (`*.tfstate`, backups, and the backend settings below `.terraform`) in what a tool returns.
- Hide secret values that `terraform`, `tofu` and `terragrunt` print and do not mark as sensitive, also with a remote state.
- Name the tools that GuardMe does not check in `/guardme diagnostics` and on the Diagnostics screen, such as the tools of an MCP server.
- Ask for a second approval in the same call right after the first one, and say at the first attempt in `agent` mode that no retry can release a call.
- Release a call with several parts to approve after one block and one retry in `agent` mode. The block names every part. Before, `npm run one && npm run two` took four attempts, and `unknown-a && unknown-c` ran after only `unknown-a && unknown-b` had been approved.
- Read the file of `pi -e FILE` like the file of `node FILE`, and refuse the call when the file starts a command that is refused for good, such as `sudo`.
- Refuse code in a heredoc (`python3 - <<'PY'`) that writes `.pi/guardme.yaml`, `.git/config` or `.git/hooks/…`, and any code that writes Pi's `mcp.json`, `settings.json` or `extensions/`.
- Leave the name of a git setting in `GIT_CONFIG_KEY_<n>` visible, such as `core.hooksPath`. A name that holds a login (`url.https://user:token@host/.insteadOf`) stays hidden.
- Remove or replace a broken link: `rm node_modules` and `ln -sfn TARGET node_modules` run when `node_modules` leads to a place that is gone. Before, both were refused. A command that reads through a broken link asks once, and one that writes through it is still refused.
- Check a call that makes links and names long search paths about ten times faster. Before, one such call took more than three seconds.
- Run a code file that starts a computed command (`subprocess.run(sys.argv[1:])`). Before, it was refused for good.
- Run a file that an earlier command of the call builds: `npm run build && node dist/server.js`, `make && ./out/app`, `npm ci && ./node_modules/.bin/tsc -p .`. Before, the call was refused for good while the file was missing or over 256 KB.
- Run `pgrep -f vite | xargs kill` and `lsof -ti :3000 | xargs kill -9` unless the list holds an id of Pi. Before, `xargs kill` was refused for good.
- Run `git apply --check`, `--stat` and `--numstat`, which change no file. Before, they needed an approval.
- Refuse code that changes a file outside the project by a relative name (`node -e "fs.writeFileSync('../other/a','x')"`, `node x.mjs`), counted from the folder in which the code starts. Before, only a full path was refused.
- Follow `cd` back into the project: `cd src && ls && cd .. && ls` runs without a question, and `cd src && echo x > ../new.txt`, `cd src && cp a.ts ../b.ts` and `cd src && npm test | tee ../test.log` run. Before, the first one asked and the others were refused as a write outside the project.
- In `agent` mode the next step of a refusal for a protected path names a way that passes. Before, the refusal of `read .env` recommended the `read` tool.
- Hide a private key in every tool result, whatever file it comes from: `cat server.key`, `cat deploy.pem`, `jq . service-account.json`, `git show HEAD:server.key`. Before, only the keys in `~/.ssh` were hidden. GuardMe also reads the key and login files of the project (`*.key`, `*.pem`, `service-account.json`, `credentials.json`, `secrets.yaml`), so a single line of a key is hidden too. No command is refused for this. In 115,485 recorded tool results the new rule hides nothing.
- Hide the API keys and passwords in the config files of the project: a value under a name such as `apiKey`, `token` or `password` in `config.json`, `docker-compose.yml`, `prod.tfvars`, `src/config.ts` and similar files. The files stay readable, and the model gets `[hidden by GuardMe: apiKey in config.json]`. Placeholders, translations, paths and the values of an example file (`config.example.json`) stay visible. No command is refused for this.
- Hide an API key with a known form in every tool result, whatever file it comes from: the keys of GitHub, GitLab, npm, Slack, Stripe, Google, Anthropic, OpenAI and other services. The model gets `[hidden by GuardMe: github-token]`.
- Refuse a change of a protected file, or outside the project, when a variable or a substitution of the call names the path: `D=.pi; echo x > $D/guardme.yaml`, `cp a.yaml $(echo .pi)/guardme.yaml`, `D=../other; rm $D/a`. A copy or move to a pattern is judged by the folder that the pattern matches (`cp a.yaml .p*`). A path whose value GuardMe does not know still asks once.
- Refuse a git command that brings back, moves or removes a whole `.pi` folder: `git restore .pi`, `git checkout HEAD -- .pi`, `cd .pi && git restore .`, `git mv own .pi`, `git rm -r .pi`. `git restore .`, a branch change and `git stash pop` run.
- Refuse keys that tmux types into the pane in which Pi runs, and keys that type `/guardme` into any pane. Before, an agent in tmux could open `/guardme` by itself. Work in other panes runs.

## 0.7.4 - Unreleased

- GuardMe’s npm package keeps the extension and user guides without shipping internal working plans.
- GuardMe checks that file destinations agree with the tool’s path handling and blocks protected process environment reads before approvals.
- GuardMe preserves shell argument and redirect boundaries, checks program sources and requires one-call consent for uninspected input.
- GuardMe checks the selected exec program, retains nested command effects and blocks incomplete shell inspection before grants.

## 0.7.3 - Unreleased

- Configured tool aliases recognize `filePath` and `newFilePath`. Aliases with no path are checked against the project root.

## 0.7.2 - Unreleased

- Discarding stdout or stderr via a literal output redirect to `/dev/null` no longer requires a rule for an otherwise harmless built-in or project script. Input redirections and script inspection remain guarded.
- Allow specific read-only probes: `ip -json link show`, `pstree`, `pstree -p`, `lsb_release -ds`, `xrandr --query`, `fc-match`, `pdfinfo -v`, and `pdftotext -v`. Other argument forms retain the usual policy checks.

## 0.7.1 - Unreleased

- A shell comment (an unquoted `#` that starts a word, to the end of the line) is no longer a command segment. Multi-line commands with comment lines asked to approve each comment as an unclassified segment. `a#b`, `"#"`, `\#` and `${#x}` stay part of their word.

## 0.7.0 - Unreleased

From Mission's potluck run 2026-12-11: one tester script (start the app under test, poll for its port, call it with curl, stop it) took 52 approval prompts, one per line. The same text typed as a command took one.

- A shell script inside the project or the session scratch folder is judged as its text typed as one command: the same rules as a typed command, one decision, at most one prompt. Before, every line needed an exact `allowCommands` rule, so default rules such as `sleep *`, `curl *` and `awk *` did not count and each line asked on its own. A script outside those folders and proposed file content keep the line-by-line check. The scripts a script runs are still inspected.
- `for ((i=0; i<10; i++))` and `((count++))` are arithmetic, not commands: `i<10` was read as a command `i` with input from a file named `10`. A `$(...)` inside the expression is still checked.
- A call to a function defined in the same command is judged by its body also when the body starts with a plain `shift` (`show() { local label="$1"; shift; curl "$@"; }`): the arguments left after the shift take the place of `$@`. A `shift` in a branch or loop, `set` and `getopts` keep the call unmapped.

## 0.6.0 - Unreleased

- After the first interactive approval for an inspected script, subsequent commands that still need approval prompt in the same retry instead of making the agent rerun the script for each command. Agent approval mode keeps its existing retry behavior.

## 0.5.0 - Unreleased

- Emit `guardme:ready` on `pi.events` after session policy initialization, with the guard's `enabled` and `degraded` state. Failed initialization does not emit the event.

## 0.4.5 - Unreleased

- A saved allow for a compound or wrapped command now writes the primary rule and the additional eligible segment rules shown in the prompt, in one policy update. A saved deny still writes only the primary rule. Wrapped commands remain independently checked.

## 0.4.4 - Unreleased

- Arithmetic expansion (`$((...))`) stays in its shell word. Trailing arguments and nested commands are checked, and `head -n` no longer treats its count as a file.
- Script inspection preserves subprocess argument boundaries, so wrappers such as `xvfb-run` check the actual child executable even when an option value contains spaces.

## 0.4.3 - Unreleased

- `unshare` is a wrapper like `xvfb-run`: `unshare --user --map-current-user --net -- npm --version` is judged as `npm --version`, and approval no longer offers `unshare *` (every unshare command). `unshare` without a command is judged as `sh`; `--root`, `--wd` and namespace files (`--net=FILE`) need approval.
- Output redirects (`> a.log`, `2>&1`) are no longer part of the rule an approval saves, and a command rule also matches the command with its output redirects removed. A session approval of `cmd > a.log 2>&1` now holds for `cmd > b.log` and plain `cmd`. Redirect targets are still checked by path policy.

## 0.4.2 - Unreleased

- An unquoted `$(...)` or backtick substitution stays one word of the command it sits in, as a quoted one already did. Before, its `)` (or a `;` inside backticks) ended the command: `ps -g $(head -n 1 pid) -o pid` became a second command `-o pid` that asked for approval and offered to save `-o *`, and `find $(cat dir.txt) -delete` lost `-delete`, so it was not classified as a delete. The substituted command is still classified as its own segment.

## 0.4.1 - Unreleased

- Coaching tells the agent how to ask the user: retry the identical call, which opens the approval prompt; only a refused retry asks for an allowCommands rule. Before, "ask the user for approval" made agents hand off without reaching the prompt.
- `TMPDIR="$TMPDIR/sub" cmd` and `export TMPDIR="$TMPDIR/sub"` no longer stop `$TMPDIR` from resolving in the rest of the command. Any other TMPDIR assignment, `unset` or `read` still does.
- An outside-project refusal of a path with an unresolved variable (a loop variable, a name assigned in a branch or twice) says to write the path literally or assign it once on a top-level line.

## 0.4.0 - Unreleased

Approval prompts for orchestrated agents (Mission guard cards).

- Eight approval choices with fixed labels: `Allow once`, `Allow for session`, `Allow for project`, `Allow globally`, and the same four for deny. The old labels (`Allow + save project rule`, ...) are gone.
- New session scope: rules that last for the Pi session, in memory, or in the file named by `GUARDME_SESSION_POLICY` so every agent of one orchestrated run shares them. Rules from it have `source.kind: "session"`.
- A saved rule is the kind of command, not the literal text: `pdftotext -v` saves `pdftotext *`, `git push origin x` saves `git push *`. Dangerous, delete, move, script, wrapper and interpreter commands still save the exact command. A file inside the project saves its directory (`src/api/**`).
- The prompt shows the blocked segment apart from the whole command and a `Saves:` line with the rule. The plain selection list now has the same facts; before it had only a title.
- The deny choices are listed first unless the risk is low. Scopes a request may not use are left out: the project scope in an untrusted project, every saving scope for a command with secret-like values.
- New `approvalMode: list` (`GUARDME_APPROVAL_MODE=list`): the plain selection list in TUI instead of the drawn box.
- `herdr:blocked` carries an `id` and a `guard` object with the card data (title, risk, tool, command, subject, reason, rule, options).
- A running session reloads its policy when a policy file changed on disk, so a rule saved by another Pi process applies without a restart.
- In a linked git worktree the project policy is `.pi/guardme.yaml` of the main checkout.
- Decision records carry `toolName`, `target` and `rule`.

## 0.3.16 - Unreleased

Fixes from the Mission refusal review 2026-11-26: 116 refusals in two weeks, about 100 of them harmless.

- A name assigned once, on a top-level line, to a plain absolute path resolves in the rest of the command: `scratch="$TMPDIR/a"; node server.js > "$scratch/server.log"` is checked as the literal path, like the `mktemp` form. A second assignment, `unset`, `read` or a conditional assignment keeps the name unresolved. `b="$a/build"` resolves when `a` does.
- `rsync` without `--delete` is judged like `cp`: sources are read, the last operand is written.
- The credential keyword rule (`token`, `secret`, `credential`) no longer judges the name of a JavaScript or TypeScript source file (`backward-token-cursor.js`); the directories above it and every other file type are judged as before. `.env.local.ts` is source, not an env file.
- Credential store markers that are dotfiles (`.aws`, `.ssh`, `.azure`) must start a path segment, so `mxgraph.aws4` in inline code is no longer a credential reference.
- A cloud CLI name in inline code is denied only when the code can start a process (`child_process`, `exec`, `spawn`, `subprocess`, `os.system`, backticks); `search("aws lambda")` is data.
- A code heredoc may be followed by a pipe or `&&` (`python3 - <<'PY' | tee log`), and may follow `&&` or `||`; its body is still inspected. A data heredoc piped onward (`cat <<'EOF' | sh`) and a heredoc after a pipe stay denied.
- `"$(command -v node)" app.mjs` is judged as `node app.mjs`. Only the quoted form in command position is resolved.
- `script` and `zutty -e` are wrappers: the command they run is checked segment by segment. `script` without a command is judged as a bare `sh`.
- Allowed by default: `script *`, `zutty *`, `stty *`, `fc-list *`, `ldconfig -p *`, `dpkg-query *`, `patch --dry-run *`.

## 0.3.15 - Unreleased

- Apply path policy to shell function redirects and distinguish file targets from descriptor targets in `>&` redirects.
- Require approval when a command writes to a script path and also runs that script.
- Keep inspecting scripts when shell options can turn off syntax-only mode.

## 0.3.14 - Unreleased

Fixes from a Mission end-to-end run that raised 18 needless approval dialogs.

- A call to a shell function defined in the same command is judged by the function's body with the call's arguments: `compose() { docker compose -p x "$@"; }; compose port linkbox 3000`. A body that uses `shift`, `set`, `getopts` or `$#` keeps the old path.
- `: "${NAME:?unset}"` is allowed by the default rule `: *`; substitutions in it run as their own segments and redirects are still judged.
- A redirect into the project or the session TMPDIR no longer turns a harmless command (echo, printf, test, cd, an in-project script) into a dangerous write; the command is judged with the redirect removed.
- `sh -n script.sh` (also `-nv`) only checks syntax, so the script is no longer inspected line by line.
- `fnm list*` is allowed by default.
- The project policy moved from `.pi/agent/guardme.yaml` to `.pi/guardme.yaml`. The old file is no longer read; GuardMe warns once per session when it exists.
- Writing the project policy adds `guardme.yaml` and `.gitignore` to `.pi/.gitignore`, unless git already tracks the policy.

## 0.3.13 - Unreleased

Fixes from the Mission my-shop investigation 2026-11-14 (44 approval prompts in one project).

- An interpreter called only with a print-and-exit flag (`node --version`, `node -v`, `python3 -V`, `bash --version`, `--help`) no longer counts as running code from input. `rg x | head; node --version` asked for approval 20 times because a pipe elsewhere in the command made the version check look like `curl x | node`. `python -v` (verbose mode) and a flag beside a real input source still ask.
- `rm` of a glob whose directory is the session's own scratch directory (`$TMPDIR`, written out) runs unattended: `rm -f /tmp/run/tester-*`. A glob outside it, one that climbs out with `..`, and any glob in the project still ask.
- `setsid` is a wrapper like `nohup`: `setsid npm run dev > dev.log 2>&1 &` is judged by the command it starts.
- A refused credential-like path now says why no approval is offered: what the path holds would be sent to the model.

## 0.3.12 - Unreleased

- The state file name (`guardme-state.jsonl`) is added to the `.gitignore` beside it, created when missing and appended to when ProtectMe or the user already wrote one.

## 0.3.11 - Unreleased

Fixes from Mission live gate 2026-11-09 G1/G2: three "dangerous" `commandDefaultDeny` dialogs left after 0.3.10 while agents added and tested `scripts/hello.sh`.

- G1: Inside an inspected shell script, a variable assigned once on a top-level line to a literal path, `"$(dirname "$0")/<rel>"` or `"$(dirname -- "$0")/<rel>"` resolves in later lines. `test -x "$script"`, `cd "$root"` and `"$script"` runs are then checked as the literal path, so an in-project path needs no dialog. This also covers `test "$("$script")" = hello`, which was hard-denied as a shell-expanded command name.
- G1: Resolution fails closed. Assignments inside if/loops/functions/subshells, from command output other than `dirname "$0"`, from `$1`, env, `read` or `for`, names used anywhere else in the script, and scripts with heredocs, `case`, `eval`, `source`, `trap` or `IFS` keep today's guard. `test`/`[`/`[[` with a metadata-only operator (`-e`, `-f`, `-x`, `-d` and similar) on an unresolved variable now asks at low risk, so the dialog starts on "Allow once".
- G2: The session TMPDIR counts like the project for `cd`, `test` on paths and script runs inside inspected scripts, when it is a private directory under an OS temp root (`/tmp/mission/<project>/<objective>`, macOS `/var/folders/../T`). A `cd` alone on a top-level script line moves the directory later relative paths resolve against, so `cd "$(dirname "$0")/.."` in a TMPDIR copy inspects that copy's `./scripts/hello.sh`.
- G2: Within one tool call, a segment the user already allowed from the same directory is not asked again (`sh t.sh; sh t.sh` shows one dialog).
- A script run inside a quoted command substitution (`test "$(./scripts/hello.sh)" = hello`) now has its content inspected. In 0.3.10 such a run passed as an in-project script run without inspection.
- A package script run inside a quoted command substitution (`x="$(npm run build)"`) now has its package.json script inspected like a plain `npm run build`.
- A shell or interpreter that runs code read from a pipe or redirect now needs approval (dangerous risk) in typed commands, inspected scripts and package.json scripts: `curl … | sh`, `wget -O- … | bash -s`, `sh <(curl …)`, `curl … | python3 -`, `curl … | node`, `curl … | perl`/`ruby`/`php`, `python3 <(curl …)`, `node <<< "$(curl …)"` and `node < x.js`. An exact allowCommands rule still allows them. Inline code (`-c`, `-e`, `-p`, `-r`, heredocs), modules (`python3 -m`), script files with piped data (`jq . x | node fmt.js`) and other package-script commands are unchanged, and `curl`/`wget` alone stay allowed because ProtectMe owns network policy.
- Unchanged: `cd` and script runs elsewhere (`/`, `$HOME`, other `/tmp` directories, `..` escapes out of TMPDIR, and all of `/tmp` when TMPDIR is `/tmp` itself), `rm`/`mv`/`chmod` outside the project and TMPDIR, `sudo`, `eval`, network commands, `.git`, credential paths, dangerousCommands/denyCommands, saved exact-match project rules, and `$(...)` in command-name position.

## 0.3.10 - Unreleased

Fixes from Mission QA 2026-11-09 (F2/F16): two-line test scripts raised 18 "dangerous" `commandDefaultDeny` dialogs.

- F2: These segments no longer need an allowCommands rule, including inside inspected scripts where every other segment still needs an exact rule: `set` with arguments (bare `set` stays guarded because it prints the environment), `echo`/`printf` without a file redirect (`>&2` and `2>&1` are fine), `test`/`[`/`[[` whose path operands are inside the project, `cd` into the project, and running a script inside the project (`./hello.sh`, `tests/x.sh`, `sh tests/x.sh`, `output=$(./hello.sh)`).
- F2: A script run from an inspected script now has its own content inspected, so the new in-project script allowance does not skip inspection. Each script is inspected once per chain, and chains deeper than 16 scripts fail closed.
- F16: `$(dirname "$0")` and `$(dirname -- "$0")` inside an inspected shell script resolve to that script's directory, so `cd "$(dirname "$0")/.."` is checked as an in-project `cd`. Top-level commands keep the unresolved form because Pi runs them with `shell -c`, where `$0` is the shell.
- Approval dialogs for low-risk requests start on "Allow once". Medium and dangerous requests still start on "Deny once".
- Unchanged: file redirects, outside-project paths, `cd ..`/`cd -`/bare `cd`, `.git`, `rm`/`mv`/`chmod`, `sudo`, `eval`, script runs with shell options (`sh -x tests/x.sh`), the dangerousCommands and denyCommands rules, and saved project rules, which stay exact-match.

## 0.3.9 - Unreleased

Fixes from Mission QA_DOCKER_RUST_2026-11-09:

- G1: A recursive removal of git-tracked project paths (`rm -r`/`rm -rf` of a tracked file or directory, `rmdir`, `mv` of a directory holding tracked files) now needs approval. Untracked output such as `target/` and `node_modules/` is still removed unattended, and `.git` stays hard-denied.
- G2: `rustup-init` is allowed by default. `export` segments that set PATH, LD_*, DYLD_*, BASH_ENV, ENV, NODE_OPTIONS, GIT_SSH_COMMAND or similar loader variables in any position (`export CARGO_HOME=x PATH=y`) now need approval; other exports and leading `NAME=value` assignments stay harmless.
- G3: `rustfmt`, `cargo-clippy` and `clippy-driver` are allowed like `cargo`, by basename or full toolchain path, and `~/.rustup/toolchains` is a read-only tool location.
- G4: A native binary (ELF, Mach-O, PE) inside the project or the session TMPDIR, such as `./target/debug/app`, runs without an allow rule and skips script inspection. Binaries elsewhere still need an allowCommands rule.
- G5: `$TMPDIR`, `$HOME` and `$PWD` now resolve in commands that carry a heredoc (`cat > $TMPDIR/x <<'EOF'`); heredoc bodies stay literal.
- G6: Outside-project read, list and write refusals name the blocked path.
- G7: The approval dialog title no longer carries the menu cursor position (`2/6`); the counter moved into the decision heading.

Additional release validation fixes:

- Pinned Git tracking probes to a fixed executable path instead of resolving agent-controlled `PATH`, and reused stable shell-path resolution for native-binary scratch roots.
- Simplified script-inspection patterns and replaced backtracking-prone interpolation/suffix scans, preserving source order and recognizing semicolon-terminated interpreter calls.
- Parallelized independent filesystem probes and added regressions for PATH hijacking, native-binary boundaries, interpreter languages, heredoc assignments, and malformed input.

## 0.3.8 - Unreleased

- Stopped treating shell `test`, `[`, and `[[` string and numeric comparison values as file paths, so exit-status checks no longer cause false outside-project denials. Unary file checks and file comparisons still receive path and credential protections.

## 0.3.6 - Unreleased

- Expanded starter command allowances for host diagnostics, database clients, graphics tools, Electron, Android, and other development toolchains; wrapped commands launched by `xvfb-run` and `uvx` remain independently checked.
- Allowed `command -v`/`-V` lookups without treating the queried names as executions, and skipped local script-content inspection for project-relative Gradle and Maven wrappers.
- Resolved stable `$HOME`, `$TMPDIR`, and `$PWD` shell paths conservatively before policy checks, and allowed `/dev/null` reads for detached-process stdin.
- Made final agent-mode refusals explicit and supplied alternatives without directing agents to a nonexistent approval dialog.
- Preserved trailing separators during shell-variable expansion, restricted environment normalization to the three documented path variables, and simplified approval handling and shell parsing after Sonar review.

## 0.3.4 - Unreleased

- Made **Insecure edits** on by default when runtime settings are missing or omit `insecureEdits`. Explicit saved OFF settings remain respected, invalid settings still fail safe to OFF, and path protections and shell execution checks remain enforced.

## 0.3.3 - Unreleased

- Added starter command allowances for Semgrep, OSV-Scanner, govulncheck, gosec, Bandit, pip-audit, Brakeman, bundle-audit, and zizmor. Deny rules, credential protections, and compound-command checks still take precedence.
- Added read/list allowances for fnm installations, `~/go/bin`, `~/.cargo/bin`, `~/.local/bin`, and `~/.gem`, including their directory roots as well as descendants. Mutations remain unapproved by these defaults, and credential-like files remain protected.

## 0.3.1 - Unreleased

- While an interactive approval dialog is open, GuardMe emits `herdr:blocked` (`{ active: true, label: "GuardMe approval: <tool>" }`, then `{ active: false }`, also on errors) on Pi's event bus. Herdr's Pi integration reports the agent as blocked instead of working, so orchestrators such as Mission see a pending approval instead of a tool call that never returns.

## 0.2.9 - Unreleased

- Hardened shell wrapper unwrapping so `bash -c` and `env -S` forms keep their outer redirection targets; credential redirections such as `bash -c 'cat' < ~/.ssh/id_rsa` are hard-denied and redirected writes are classified and policy-checked.
- Detected single `&` and `|&` compounds so an exact whole-command allow cannot cover background compounds like `command git status & rm -rf build`.
- Matched allow-direction path rules against resolved paths only, so `..` traversal and symlinked inputs cannot satisfy allow rules written for other locations; deny rules still match raw input.
- Treated shell targets containing unexpanded `$VAR`, backticks, or `~user` as outside-project so they require an explicit allow or approval instead of the default inside-project allow.
- Tokenized `>|`, `1>|`, and `2>|` clobber redirections so they classify exactly like their plain redirection forms.
- Detected `source ./script.sh` and `. ./script.sh` as local script executions that receive pre-execution content inspection.
- Extended destructive inline-code detection to `python2`/`python3`/`perl`/`ruby`/`php` and additional deletion markers such as `rm_rf`, `unlinkSync`, and `os.remove`.
- Protected `.git/**` from direct writes, edits, and shell redirections in the built-in policy while keeping reads and `git` commands unaffected.
- Used word-boundary credential keyword matching so files like `src/tokenizer.ts` are no longer hard-denied while `api-tokens.txt` and `my-secret.yaml` still are.
- Extracted CI `run :` and quoted `"run":` step keys plus Makefile `$(shell ...)` parse-time expansions for script-content inspection.
- Refused to save project rules from the approval flow in untrusted projects, where the rule would never load, and explained how to proceed.
- Fixed policy rule appends landing inside the wrong YAML section when an indented rule key shadows a section name.
- Reported unknown rule keys (including the `action:` vs `actions:` typo that silently broadened rules) and merged duplicate top-level sections instead of silently discarding the earlier block.
- Made deny-direction rules with invalid `actions` fail safe to all actions instead of dropping the protection entirely.
- Compacted oversized GuardMe state files during appends so warned-once history recovers automatically instead of failing permanently past the 1 MB read cap.
- Consumed agent-mode automatic approvals before the audit write so concurrent identical calls in the same turn cannot double-spend one approval.
- Preserved existing YAML comments and formatting when saving approval decisions, and skipped the write entirely when an identical rule already exists.
- Failed closed for alias-guarded tools when GuardMe session state is missing, matching built-in tool behavior.
- Redefined `approvalMode: agent` to never show approval UI in any run mode, TUI included: blocked attempts return a compact agent-facing notification (action, reason, coaching, next step) and only the identical later-turn retry receives the single automatic allow-once.
- Fixed the TUI-capture e2e snapshot fixture missing the `approvalMode` and `guardedTools` fields.

## 0.1.2 - Unreleased

- Made GuardMe custom selection screens use Pi's injected keybindings, and bounded the approval view by terminal height with compact decisions, selected details, scoped matched-rule truncation, and resize-aware render caching.
- Fixed `find -H`/`-L`/`-P` starting-path parsing and shell-segment discovery scoping; `find -L` now names symlink traversal and requires an exact reviewed allow or user approval instead of inheriting unrelated project-root credential matches.
- Added validated `approvalMode: auto | interactive | agent | block` policy configuration plus the `GUARDME_APPROVAL_MODE` process override. The safe `auto` default preserves TUI approvals while RPC/print/JSON sessions return ordinary bounded fail-closed guidance without emitting an approval UI request; explicit `interactive` retains RPC approval controllers. Opt-in `agent` mode blocks first and same-turn attempts, automatically allows one identical later-turn retry, consumes that approval, and writes a distinct automatic audit record without saving policy.
- Added a project-local **Insecure edits** runtime setting in `/guardme` General that lets `write` and `edit` skip proposed content/script scanning while preserving path protections and leaving shell execution and read/discovery tools guarded.
- Removed the npm postinstall lifecycle hook and excluded the global-policy helper from the npm tarball so package installation works on Node 26, where Node refuses built-in TypeScript type stripping for `.ts` files under `node_modules`.
- Documented that GuardMe does not need install-time policy creation: built-in defaults apply at runtime, and editable policy files can be created explicitly through `/guardme`.

## 0.1.0 - Unreleased

- Hardened CI script-content inspection for YAML `run:` block scalar variants such as `|+`, preserved literal `#` characters in unquoted policy scalars, and blocked broad destructive commands aimed at directories containing direct `.env.*` descendants.
- Hardened package-manager script inspection so cwd/prefix options before or after the script name select the relevant `package.json` while arguments after `--` remain script arguments.
- Fixed concurrent GuardMe warning updates so parallel blocked tool calls merge in-session warning fingerprints instead of overwriting each other.
- Fixed YAML comment parsing so `#` inside quoted scalars and doubled single quotes remain part of the policy value.
- Prepared GuardMe as `@senad-d/guardme` from the Pi extension template.
- Added the approved project definition brief and three implementation specs.
- Replaced template runtime examples with a minimal GuardMe registration entry point.
- Added Pi-independent policy domain types for actions, decisions, diagnostics, matched rules, and user choices.
- Added initial GuardMe policy schema validation, built-in default protections, and config path resolution helpers.
- Added global/local policy merge semantics with source metadata, deduplication, and diagnostics for local allow rules that cannot override protections.
- Added safe path normalization, project-boundary detection, symlink-aware canonicalization, and glob matching helpers.
- Added a conservative shell command classifier for hard-denied cloud/disk operations, dangerous deletion patterns, credential reads, and common file actions.
- Added the pure deny-first policy evaluation engine covering hard protections, deny/allow precedence, default project behavior, and dangerous command outcomes.
- Added JSONL warning/decision state helpers with path resolution, append/read behavior, fingerprint detection, redaction, and malformed-line diagnostics.
- Added session lifecycle loading for merged policy and warning state, GuardMe footer status, untrusted-project local policy skipping, and shutdown cleanup.
- Added tool-call guard adapters for `bash`, `read`, `write`, `edit`, `grep`, `find`, and `ls` with clear block/coaching reasons.
- Added first-dangerous-attempt coaching persistence so repeated fingerprints proceed to user-decision handling instead of repeated coaching.
- Added GuardMe approval UI/fallback handling for repeated dangerous actions, including TUI custom framed rendering, select fallback, and non-UI fail-closed behavior.
- Added YAML rule persistence for saved allow/deny decisions, including local/global writes, hard-deny allow rejection, and guard integration.
- Added `/guardme` command handling for help, framed configuration/status panes, path display, diagnostics, and confirmed starter local-policy setup.
- Added `docs/POLICY.md` and updated README/SECURITY wording for implemented policy behavior, precedence, approval choices, state files, and limitations.
- Expanded unit and integration tests across config, state, path matching, command classification, policy evaluation, tool-call adapters, UI fallback, and non-UI fail-closed behavior.
- Updated package metadata to describe implemented GuardMe enforcement without adding runtime dependencies.
- Hardened shell classification so cloud CLI denials also catch command substitutions, process substitutions, and common command-executing wrappers.
- Added case-insensitive credential-like path hard-denial before default project allow rules.
- Made guarded tool path-resolution failures block safely with actionable errors.
- Hardened recursive deletion and `.git` metadata detection, including split `rm` flags and `.git` root/trailing-slash paths.
- Refused symlinked local/global policy write targets and wrote policy YAML atomically.
- Refused project-local generated state writes through symlinked `.pi` paths and surfaced state write failures as GuardMe diagnostics.
- Reloaded saved approval rules into the current session so persistent allow/deny choices take effect immediately.
- Validated generated JSONL state enum fields before using records.
- Added ANSI-aware truncation for GuardMe approval/setup TUI text.
- Added `docs/VALIDATION.md` with validation commands and isolated/manual smoke scenarios.
- Added package postinstall global policy creation with non-overwriting sensible defaults.
- Added `/guardme conf` as the primary framed configuration TUI with Setup, Status, Policies, Rules, Diagnostics, confirmation, and success panes.
- Updated `/guardme conf` to render as an in-session custom view instead of a floating overlay, with sidebar/content focus navigation via arrows, Tab/Enter, Esc, and q.
- Hardened shell classification for cloud CLIs hidden behind command separators, shell grouping/control flow, `eval`/`exec`, `sudo`/`doas` options, and no-space input redirections.
- Blocked credential reads through shell input redirection forms such as `cat<~/.ssh/id_rsa`.
- Ignored rules from unsupported policy versions after reporting diagnostics.
- Skipped project-local generated state for untrusted projects and recorded untrusted-project warnings in global state for the active cwd.
- Improved `/guardme conf`/setup async error handling and removed unused internal UI/config code.
- Kept `/guardme setup` as a compatibility alias for the setup flow.
- Documented planned policy model, security scope, validation, and implementation handoff.
- Hardened bash classification for credential-like operands used with common read, copy, archive, metadata-edit, redirection, glob-like `.env*`/`.SSH*`, and `dd if/of` forms.
- Hardened cloud CLI detection for ANSI-C quoted command names.
- Centralized secret redaction for approval prompts, warning state, diagnostics notifications, and policy fingerprints, including common secret-like CLI flags.
- Hardened cloud CLI detection for `command -p`, `env -S`/`--split-string`, and combined shell `-c` option wrappers.
- Prevented malformed path rule `actions` values from broadening allow rules to all actions.
- Stripped terminal control sequences from approval prompts and `/guardme` notifications before rendering untrusted text.
- Fixed `/guardme conf` search so Escape clears the search view before closing the panel.
- Hardened bash classification for dynamic shell-expanded command names, line-continued cloud CLI command names, inline interpreter cloud CLI calls, and inline credential path literals.
- Hardened command rule precedence so broad wildcard `allowCommands` cannot bypass guarded compound shell segments, outside-project path checks, or wrapped denied commands.
- Evaluated deny and dangerous command rules against executable shell segments and common wrapper/subcommand forms such as `env -- sudo`, `command sudo`, and `xargs sudo`.
- Fixed GuardMe YAML parsing so generated quoted patterns and reasons round-trip escaped quotes and backslashes correctly.
- Blocked outside-project shell path access before command allow rules, including dangerous compound commands that append outside reads.
- Rejected empty rule `actions` lists so they cannot accidentally broaden path rules to all actions.
- Resolved guarded tool `~` paths with the active GuardMe session home override when one is configured.
- Hardened deny/dangerous command glob matching so slash-containing command arguments and absolute executable paths remain governed by rules such as `sudo *` and `chmod 777 *`.
- Added default `sudoedit *` denial to close a privilege-escalation gap in built-in and installer-created policies.
- Rejected unsupported `actions` fields on command rules so they cannot be mistaken for scoped command permissions.
- Hid direct status/setup/paths/diagnostics subcommands from user-facing command completions and help in favor of `/guardme` plus `/guardme help`.
- Made `/guardme` open on an interactive General pane with project-persisted GuardMe active/off, Pi project-trust confirmation, and warning/diagnostic detail screens.
- Added `.pi/agent/guardme-settings.json` runtime settings with symlink-safe writes, disabled-enforcement bypass, and off-state session status.
- Trust-gated project-local runtime settings so untrusted projects cannot disable GuardMe before project trust is enabled.
- Refused oversized runtime settings files and kept malformed or skipped settings fail-safe to active.
- Blocked broad `grep`/`find` discovery over directories with direct protected descendants such as `.env*`, cloud credential folders, or token-like files, while keeping narrowed safe globs allowed.
- Blocked broad destructive shell commands aimed at directories containing direct protected descendants such as `.git` or package lockfiles.
- Expanded tests for command rule matching, default policy parity, command-rule validation, broad discovery protections, and protected descendant deletion.
- Added command-default-deny handling so generic `bash` commands without matching allow/deny/dangerous/hard policy are blocked as policy-missing, warned once, and require user approval on repeat.
- Added script-content extraction for shell scripts, Makefile recipes, `package.json` scripts, Dockerfile `RUN`, CI `run:` blocks, and shell heredocs, and blocked unsafe `write`/`edit` payloads before mutation.
- Added local script execution inspection for direct and shell-wrapper forms before `bash` can run generated or project-local scripts.
- Added warning reason codes and model-facing follow-up guidance for dangerous, policy-missing, script-content, and local-script inspection blocks.
- Updated the approval prompt to use a single-pane in-session framed TUI style instead of a floating overlay, with wrapped approval text instead of truncation.
- Refused persistent approval rules for commands containing secret-like values so saved YAML does not capture tokens or passwords.
- Hardened the postinstall global policy creator to reject symlinked policy paths and write new policy files with owner-only permissions.
- Made the postinstall global policy creator render from the built-in default policy source of truth.
- Made custom setup path-rule action entry fail closed when no valid actions are provided instead of silently falling back to broader defaults.
- Refused symlinked or oversized GuardMe policy/state reads before parsing and surfaced diagnostics instead of loading unsafe files.
- Prevented saved approval rules from overwriting existing policy YAML that cannot be loaded safely.
- Wrote GuardMe policy YAML with owner-only permissions and rejected secret-like command rules from direct policy writes.
- Hardened cloud CLI detection for package runners (`npx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `bunx`), `env -C`, and escaped or multiple `find -exec` forms.
- Inspected package-manager scripts from `package.json` before execution for `npm`/`pnpm`/`yarn`/`bun` script aliases, including matching `pre*`/`post*` lifecycle scripts and path-policy checks before reading `package.json`.
- Redacted and terminal-sanitized model-facing GuardMe follow-up guidance targets.
- Ignored generated `tmp/` e2e artifacts to match validation documentation.
- Added segment-aware `allowCommands` evaluation with optional trailing argument wildcards so safe families like `pwd *` and `ls *` can allow compounds such as `pwd && ls -lh` while unallowed, dangerous, protected, outside-project, wrapper, script-content, and local-script segments still block.
- Expanded built-in and installer-created starter allowlists with constrained safe discovery/read command families (`pwd *`, `ls *`, `cat *`, `head *`, `tail *`, `wc *`, `grep *`, `find *`) after deny/path/script protections pass.
- Added `npm run check*`, `npm run format*`, `node *`, and `git *` to the built-in default command allowlist.
- Narrowed default `.env.*` path protection to destructive actions and stopped treating exact template paths such as `.env.example` as credential hard-denies, while still blocking `.env` and ambiguous `.env*` shell globs.
- Hardened package-manager script inspection to honor cwd/prefix options before reading the relevant `package.json` and to block outside-project package script inspection without explicit path policy.
- Hardened broad `grep`/`ggrep`/`find` discovery checks across compound shell commands and absolute executable paths, and extended destructive descendant scans to nested protected metadata.
