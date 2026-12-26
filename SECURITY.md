# Security Policy

## Trust model

GuardMe is a Pi extension for checking LLM tool calls inside Pi sessions before they access shell commands or local files. It is not an OS sandbox, a kernel-level security boundary, or protection against commands run outside Pi.

Pi packages and extensions run with the full local permissions of the user account that starts Pi. Review extension source before installing it, pin versions in sensitive environments, and use containers, VMs, or OS-level sandboxing when you need stronger isolation.

## Protection scope

GuardMe guards LLM calls to these Pi built-in tools:

- `bash`
- `read`
- `write`
- `edit`
- `grep`
- `find`
- `ls`

Initial scope does not guard user-entered `!` / `!!` shell escapes, commands run outside Pi, arbitrary child processes outside Pi's tool path, or broader network/git policy. GuardMe now evaluates `bash` commands by executable segment and fails closed for segments that lack explicit command policy, but a user-approved command still runs with the local user's normal permissions. The project-local **Insecure edits** setting is enabled by default. GuardMe intentionally skips proposed content/script scanning for `write` and `edit` in this mode; path protections and deny rules still apply. Turn Insecure edits off in `/guardme` to scan proposed content before mutation. Explicit saved OFF settings are preserved; invalid or unreadable settings fail safe to Insecure edits off.

## Hard-deny behavior

GuardMe denies these classes regardless of allow rules:

- cloud CLIs such as `aws`, `az`, and `gcloud`, including common command-wrapper, package-runner (`npx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `bunx`), `env -C`/`-S`/`--split-string`, shell `-c` option variant, shell-substitution, command-separator, `find -exec`, ANSI-C quoted or line-continued command-name, inline interpreter, control-flow/grouping, and `eval`/`exec` forms. Inline code counts when it starts the CLI, not when it only names it
- disk formatting or raw disk operations
- deleting, moving, or renaming the `.git` directory or its contents, including broad destructive commands aimed at a parent directory
- credential-like path access, including case/glob-like variants such as `.SSH`, `.SSH*`, ambiguous `.env*` shell globs that could include `.env`, or `Secret.TXT`, a search outside the project that reaches a protected file, common shell read/copy/archive/redirection, a read in a script file, in inline code or in the text of a heredoc, and `dd if/of` forms. A name with `secret`, `credential` or `token` is judged by its words and type: code and `.tf` files pass, `client_secret.json` is refused
- reading or editing SSH keys
- `.env`, cloud credential directories, and credential-like files when protected by defaults or policy; `.env.example`-style templates are not hard-blocked unless policy denies them
- process listings with environments (`ps e`, `ps -E`), stored tokens (`gh auth status --show-token`, `pi auth print-api-key`), `kubectl get secret -o yaml`, and a print of a set variable named like a secret (`echo $API_TOKEN`, `printenv API_TOKEN`)
- the file of a process environment (`/proc/<pid>/environ`) as a word of any command, as a pattern, and by name inside code
- a secret variable that a call copies and prints (`x=$API_TOKEN; echo $x`), uses while tracing is on (`set -x`, `bash -x script.sh`), or sends with a transfer that prints its request (`curl -v`)
- a refused command in a script that the same call writes and then runs (`echo 'sudo ls' > run.sh && sh run.sh`)
- a file under a path rule that a sed script or an awk program writes or reads (`sed -n 'w FILE'`, `sed 'r FILE'`, `awk 'BEGIN { getline x < "FILE" }'`), inline or from a script file
- a file under a path rule that an archive unpacks (`tar -xf`, `unzip`), and one inside a folder that a call copies, moves, removes or packs (`cp -r`, `rsync -a`, `mv`, `rm -r`, `tar -c`, `zip -r`). A copy or an archive of a folder that holds a file protected by its name only, such as `.env`, runs, because the copy keeps the name
- a change of a file under a path rule, or outside the project, through a link that the same call makes (`ln -s .pi out && echo x > out/guardme.yaml`), and a hard link to a protected file (`ln .pi/guardme.yaml x.yaml`)
- a Docker mount of a protected file or a credential folder (`docker run -v ~/.ssh:/s …`), a container command that names a protected file below a mount, and `docker cp` of a protected folder
- a signal to Pi, to a process that runs it, or to another Pi session (`kill $PPID`)
- keys that tmux types into the pane in which Pi runs, and keys that type `/guardme` into any pane (`tmux send-keys`, `tmux paste-buffer`)
- a refused command, or a script with a refused command, handed to another program (`git rebase --exec`, `GIT_PAGER=…`, `rg --pre`, `awk system()`, `tmux new -d`) or started from inline code
- code with a refused command that a shell script or a code file starts (`sh run.sh` with a line `python3 x.py`, `python3 a.py` that starts `python3 b.py`). A file that a package script starts is not opened (`npm test` with `"test": "node --test test/*.test.mjs"`)
- any action matching `zeroAccessPaths`
- a word of any command that names a file under `protectedCredentialPaths` or under a `denyPaths` rule that denies reading
- a delete or move of a `.pi` folder, and a change of a file in it that Pi or GuardMe loads, such as `guardme.yaml`, `settings.json` or `extensions/`. The same goes for git commands that name the folder (`git restore .pi`, `git mv own .pi`, `git rm -r .pi`). Other files below `.pi` can be written
- mutations matching `readOnlyPaths`
- deletion/destructive move matching `noDeletePaths`
- a write outside the project without an `allowPaths` rule, also by a relative name in inline code or in a script that the call runs (`node -e "fs.writeFileSync('../other/a','x')"`)
- a command that is refused when typed and that the call itself puts into a variable or a substitution (`S=sudo; $S ls`, `"$(echo sudo)" ls`)
- a change of a protected file, or outside the project, when a variable or a substitution of the call names the path (`D=.pi; echo x > $D/guardme.yaml`, `D=../other; rm $D/a`)
- a shell syntax error, a heredoc without its closing delimiter, and a call above the inspection limit

What GuardMe cannot check asks once. One approval of the user, or in `agent` mode one identical retry in a later turn, releases the call, and GuardMe does not know what it does then:

- A program it cannot read: `source "$X"`, `"$CMD" foo`, `curl URL | sh`, a script of more than 256 KB, a script that is not there, and a script that the same call downloads (`curl -o run.sh URL && sh run.sh`).
- A file list it cannot read (`ls | xargs cat`), a redirect to an unknown name (`echo x > "$OUT"`), and a heredoc it cannot follow (`psql db <<'EOF'`, `cat <<'EOF' | sh`).
- Code or a script that names a secret file when GuardMe cannot tell what it does with it, and a file with an unclear name such as `token-rotation.yaml`.
- Entering a folder outside the project (`cd ../other && npm test`), or one that the call does not name (`cd "$dir"`).

A git command for the whole project (`git restore .`, `git checkout main`, `git pull`, `git stash pop`) runs, because refusing it would stop normal work. It can bring in a `.pi/guardme.yaml` that a commit holds, so look at `.pi/` when you review commits.

`export PATH=…` asks once too. To refuse it, or every write below `.pi`, add the rule to your policy file.

`pi remove` and `pi uninstall` need fresh consent of a person for each call when they take GuardMe itself out of Pi. Agent mode and sessions without a dialog refuse them.

These run without a question, because normal work needs them:

- A new Pi session (`pi -p …`) and other changes of Pi's packages (`pi install`). GuardMe does not check whether the new session is guarded.
- What GuardMe cannot read: a sed script or an awk program that puts a command or a file name together, a pager or editor that only a value names (`PAGER="$X"`), an archive from a pipe (`curl … | tar xz`), and a command that code computes.
- A Docker mount of any other folder, also of `/`. GuardMe does not see a container command that reads the whole mounted folder.
- Terraform, OpenTofu, Terragrunt and `docker compose config` in the forms that print sensitive values. GuardMe hides these values in the result.

GuardMe replaces the value of each secret variable in every tool result before the result is stored and sent to the model. It finds the value as it is, in JSON, in an address and as base64. It does not change the output that Pi shows while a command still runs, the output of a `!` command that a person types, or a value that a command encodes in another way. A variable counts when it is set for the agent and named like a secret, or listed in `GUARDME_SECRET_VARIABLES`.

A listing of the environment is not refused (`env`, `printenv`, `export -p`, a bare `set`, `envsubst`, code with `process.env` or `os.environ`). GuardMe marks the call and hides every value of the environment in its result, unless the value cannot be a secret: a short value, a path that exists, or the value of a variable with a plain name such as `PATH` or `NODE_ENV`. A part of a value that the call cut short is hidden too, behind the name of its variable or from 8 characters on. This strict rule covers the result of the listing call only. A listing that a call writes to a file, and a program that reads the environment in a way GuardMe does not see, are hidden by name.

GuardMe does the same for the env files of the project: `.env` and `.env.*` in the folder of the session, below it, and above it up to the top of its git repository. It also does it for the token files of npm, netrc and PyPI (`.npmrc`, `.netrc`, `.pypirc`) and the `.envrc` of direnv in those folders and in the home folder. To know which values to hide, it reads these files itself before each tool result. The values stay in the memory of the Pi process and are written nowhere. A key counts by the same rule as a variable.

GuardMe also does it for the key files and the credential stores of the home folder that hold text: Pi's `auth.json` and its MCP sign-ins, the private keys directly in `~/.ssh`, `~/.aws/credentials`, the token of `gh`, the logins of Docker, Kubernetes, Terraform and other tools, and each file that a policy file names in full under `zeroAccessPaths` or `protectedCredentialPaths`. The policy reference lists every file. GuardMe reads these files itself before each tool result, as the user who runs Pi. The values stay in the memory of the Pi process and are written nowhere, and GuardMe sends them to no one. So the private keys and tokens of the user are in the memory of the Pi process while a session runs.

A private key is hidden in every result, whatever file or program it comes from, because GuardMe finds it by its content (`-----BEGIN … PRIVATE KEY-----`). It also reads the key and login files of the project itself, such as `server.key`, `deploy.pem`, `service-account.json` and `secrets.yaml`. No path rule refuses a read of `*.key`, `*.pem` or `service-account.json`.

An API key with a known form, such as `ghp_…`, `sk-…` or `AIza…`, is hidden in every result too. GuardMe also reads the config files of the project, such as `config.json`, `docker-compose.yml`, `prod.tfvars` and `src/config.ts`, and hides a value under a secret name such as `apiKey` or `password`. This is a rule about names and forms and not a proof: a password without a known form in another source file or in a document reaches the model. Keep secrets in `.env` or protect the file with a path rule.

Stores that are no text, such as keychains, browser profiles and `~/.gnupg`, are protected by the path rules only: code that reads one of them under a name it puts together is not stopped, and its output is not changed.

Deny rules always win over allow rules. Deny and dangerous command rules are evaluated against executable shell segments, absolute executable paths, local script content, package-manager script content, and common command-wrapper forms. Command allow rules are also segment-aware: wildcard rules can approve non-dangerous safe families such as `pwd *` or `ls *` only after path gates pass, while dangerous/delete/move/rename segments require exact approval. Command allow rules cannot approve outside-project path access unless a matching path rule permits the classified action, and broad wildcard allow rules cannot approve appended guarded segments or script content that fails policy. Policy-missing command segments and calls that GuardMe cannot check are blocked first, then use the configured approval mode on repeat. Explicit opt-in `agent` mode can automatically allow one identical later-turn retry in RPC/JSON/print, but it cannot override hard denials, explicit deny rules, protected paths/credentials, or the refusal of a write outside the project.

## Configuration and state

Policy files:

- global base: `~/.pi/agent/guardme.yaml`
- project overlay: `.pi/guardme.yaml`

Generated `write`/`edit` payloads, local scripts, and package-manager scripts loaded from `package.json` may be inspected in memory before mutation or execution. When Insecure edits is on, `write` and `edit` skip proposed content/script inspection after path policy allows the mutation, but local scripts and package-manager scripts are still inspected before `bash` execution. GuardMe stores only redacted command labels, fingerprints, reason codes, reasons, and matched policy metadata; it must not store full generated file content, full policy files, or command output. Do not put secrets in policy rules.

Generated state files:

- global state: `~/.pi/agent/guardme-state.jsonl`
- project state: `.pi/agent/guardme-state.jsonl`

GuardMe does not run an npm lifecycle install script. Missing policy files are valid because built-in defaults apply at runtime; global and project-local policy files are created only when the user saves a rule or runs `/guardme`. Project-local policy, runtime settings, and generated state are loaded only after project trust; untrusted-project warnings are recorded in global state for the active cwd. Policy, runtime settings, and state reads fail closed for symlinked GuardMe paths or oversized files. GuardMe refuses policy writes that would follow symbolic links out of the expected config path, writes policy YAML with owner-only permissions, and refuses to persist command rules containing secret-like values. Generated warning state must not contain command output or file contents, and GuardMe redacts common secret assignments, bearer tokens, and secret-like CLI flags before storing or displaying command text. Approval and command notifications strip terminal control sequences from untrusted text. State writes refuse project-local state symlinks, and loaded state records are validated before they affect warned-once behavior.

## Reporting vulnerabilities

Please report suspected security vulnerabilities privately by email: <senad.dizdarevic@proton.me>.

For non-sensitive issues, use the repository issue tracker:

<https://github.com/senad-d/GuardMe/issues>

Do not open public issues for security-sensitive reports that include exploit details, private repository contents, secrets, credentials, or local policy files.

## Secure development checklist

- Do not commit secrets, tokens, local `.pi/` state, GuardMe state files, or generated artifacts.
- Treat every file, shell, config, and credential-handling change as security-sensitive.
- Keep deny-first policy precedence covered by tests.
- Avoid starting background resources in the extension factory.
- Keep package contents minimal with `npm run check:pack`.
- Use isolated smoke tests with `pi --no-extensions -e .`.
