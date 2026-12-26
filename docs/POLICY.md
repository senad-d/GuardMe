# GuardMe Policy Reference

GuardMe enforces IAM-like, deny-first policy for Pi LLM tool calls routed through this extension. It is not an OS sandbox and does not protect direct terminal commands, other processes, or user-entered `!` / `!!` shell escapes.

## Policy, state, and settings files

| Scope | Policy YAML | Generated JSONL state | Runtime settings |
| --- | --- | --- | --- |
| Global | `~/.pi/agent/guardme.yaml` | `~/.pi/agent/guardme-state.jsonl` | n/a |
| Project local | `.pi/guardme.yaml` | `.pi/agent/guardme-state.jsonl` | `.pi/agent/guardme-settings.json` |

Global policy loads first. Project-local policy, runtime settings, and generated state are loaded only when the project is trusted. GuardMe runtime settings are project-local; missing settings mean GuardMe is active with Insecure edits on. Existing settings that omit `insecureEdits` also default to on, while an explicit `"insecureEdits": false` keeps proposed content/script scanning enabled. `{ "version": 1, "enabled": false }` means GuardMe is off for that project after trust, and `{ "version": 1, "enabled": true, "insecureEdits": true }` means `write`/`edit` skip proposed content/script scanning while path protections and other guarded tools remain enforced. Invalid settings fail safe to active with Insecure edits off and report diagnostics. Missing policy files are accepted at runtime, and GuardMe still applies built-in defaults. Use `/guardme` Setup to create or update `~/.pi/agent/guardme.yaml` or `.pi/guardme.yaml`; policy writes are explicit user actions, refuse symlinked policy paths, and use owner-only permissions for new files. Policy, runtime settings, and state reads fail closed for symlinked GuardMe paths or oversized files. In untrusted projects, new warned-once state is recorded in the global state file for the active cwd rather than trusting project-local state, and saved project settings apply after project trust is enabled.

Approval behavior is configured by the top-level policy key `approvalMode` (`auto`, `interactive`, `list`, `agent`, or `block`). Built-in `auto` is the safe default. Global policy can set the mode, trusted project policy overrides global policy, and `GUARDME_APPROVAL_MODE` overrides both for the current process. Invalid policy or environment values produce error diagnostics and resolve to `block` for the invalid source/override; an untrusted project's mode is not loaded.

## Built-in defaults and starter policies

The built-in defaults and policies created by Setup's sensible-defaults option include non-empty rules for:

- `allowPaths`: read/list access for Pi skill directories (`**/.pi/skills`, `**/.pi/skills/**`, and legacy `**/.pi/skill`, `**/.pi/skill/**`) plus all package contents under `**/node_modules/@earendil-works/**` (and discovery of the scope directory itself) across sibling-project, global npm, and Homebrew installations; this covers every package in the scope, not just `pi-coding-agent`, without granting mutations or overriding deny/protection rules, so `SKILL.md` files and Pi docs can be loaded from outside the current repository. The exact `/dev/null` device is also approved for writes and reads so otherwise allowed commands can suppress stdout or stderr and give a detached process empty stdin (`< /dev/null`).
- `zeroAccessPaths`: SSH, GPG, password-manager local data, and Pi's own credentials (`~/.pi/agent/auth.json`).
- `noDeletePaths`: the `.git` directory, `.git/**` contents, each `.pi` folder itself, and common package lockfiles.
- `denyPaths`: `.env`, `.npmrc`, `.pypirc`, `.netrc`, and similar token-bearing files. All `.env.*` files are protected from delete/move/rename by the starter policy, including broad destructive commands aimed at a parent directory containing direct `.env.*` descendants. Non-template variants such as `.env.local` and `.env.production` are additionally read/write protected by the built-in credential classifier; template names (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`) stay readable and editable.
- `readOnlyPaths`: the contents of `.git`, and each file and folder below a `.pi` folder that Pi or GuardMe loads: `guardme*`, `settings.json`, `mcp.json`, `SYSTEM.md`, `APPEND_SYSTEM.md`, and the folders `agent`, `agents`, `extensions`, `skills`, `prompts`, `themes`, `npm` and `git`. So LLM tool calls cannot rewrite policy, toggle GuardMe or change what a later session loads. Other files below `.pi`, such as scratch files, logs and reports, can be written.
- `denyCommands`: cloud CLIs, privilege escalation (`sudo`, `sudoedit`, `doas`), `chmod 777`, and credential-printing subcommands (`gh auth token`, `git credential`, npm authToken lookups). The forms under [Commands that show secrets or need a person](#commands-that-show-secrets-or-need-a-person) are refused the same way without a rule.
- Unattended mutations: `rm`, `rmdir` and `mv` (including recursive `rm`) of concrete paths are allowed by the default `rm *`, `rmdir *` and `mv *` rules once the path protections pass, when every target is inside the project or under an `allowPaths` rule granting the action (the temp directories by default), so agents can remove or rename their own files. The project root, globs, shell variables other than the stable ones below, `~`, other outside paths, and every other delete-capable command (`find -delete`, `rsync --delete`, `git clean -f`) still require an exact allow rule or user approval.
- Tool locations: Homebrew (`/opt/homebrew`, `/usr/local/{bin,lib,opt,Cellar}`), system binaries and libraries (`/bin`, `/usr/bin`, `/usr/lib`, `/usr/share`), version-manager installs (nvm, Volta, pnpm, asdf, mise, fnm), and user tool directories (`~/go/bin`, `~/.cargo/bin`, `~/.local/bin`, `~/.gem`) are readable and listable, so `which`, `head -1 $(which tool)` and version checks work; these allowances grant no mutations and credential-like names stay protected.
- Temp directories: `/tmp`, `/var/tmp` and the macOS per-user temp directory (`/var/folders/*/*/T`) are allowed for read, list, write, edit, delete, move and rename, so scratch files, logs and downloads do not interrupt an agent. Credential-like names and `.env` files stay protected inside them. A project checked out under the temp directory is covered by the same allowance, which weakens the discovery gates there.
- Shell syntax and builtins: the command after `if`, `while`, `until`, `elif` or `!` is what the rules see; `for`, `select` and `case` headers execute nothing and match like the no-op. `cd` is a list action whose operand goes through the path checks. Into a folder outside the project it asks once, unless an `allowPaths` rule covers the folder. `export` with a name, `unset`, `wait`, `exit`, `return`, `type`, `read`, `jobs`, `disown`, `shift`, `local`, `umask`, `hash`, `false` and `:` are allowed; exporting `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `NODE_OPTIONS` or `BASH_ENV` is denied because it redirects which programs later segments run. `export PATH=…` does so too, but ordinary setup needs it, so it asks once. The brackets of the regex behind `=~` in `[[ ... ]]` and of a group pattern such as `@(a|b)` belong to their word, as for bash: a `#`, a `;` or a new line in them ends nothing, and a substitution in them is checked. Text that bash versions read differently is refused, and the reason says how to write it: single quotes in arithmetic such as `$(( '1' ))`, a `case` in a quoted `"$(...)"` with a command between single quotes, some substitutions between single quotes inside `"${...}"`, `<(` in arithmetic, a command in arithmetic with a bracket or quote that has no partner, `$((a); b)` without a space between the brackets, a `${...}` that bash 3.2 ends at another place than later versions, a bracket outside quotes inside a `${...}` in `$(...)`, a comment inside `$(...)` that ends with a backslash, `${ command; }`, which bash 5.3 runs, and more than ten nested levels. bash 3.2 ends `${...}` at its first `}` outside quotes, and later versions first read a `$(...)` or `$((...))` in it to its end, so GuardMe compares both ends. Between double quotes it compares where the quoted text ends, so `"${x:-$(echo a })}"` is read. A backslash and a new line between `$`, `<` or `>` and the bracket, quote or `$` behind it are refused as well: the shell drops both before it reads on, so `$`, such a line break and `(ls)` run `ls`. A line can go on at any other place. `$$` is the shell's process id: outside of quotes and of `${...}`, a `{` or a quote behind it starts nothing, so the line behind `echo $${x` is a command. Between double quotes, inside `${...}` and in the brackets of a word, bash 3.2 reads the `$` before a bracket or quote alone and later versions read `$$`. GuardMe refuses such text only where the two readings end at different places: `echo "$${x}"` runs, and `echo "$${x"; echo "}"` does not. The same goes for text that the shell reads in two ways: `!(...)` without a space, which is a negated group or, after `shopt -s extglob`, a pattern, when it holds a `#` or a here-document or a `#` follows it, and inside the brackets of a regex or a pattern a `<<`, a `${...}` with a bracket, or a command with a bracket or quote that has no partner.
- Functions and traps: `name () { ... }` and `function name { ... }` headers execute nothing; the body is classified as ordinary segments. A call is judged by the body of its function only when the definition surely ran and still holds: it is a statement of its own before the call, outside every block, subshell, pipeline and other function, its name is neither quoted nor a special builtin such as `eval`, and the command holds no `unset` and no sourced file. Otherwise the call counts as the command with that name, so `rm -rf src; rm() { :; }` is a dangerous `rm`. `trap` with such a function or with `-` adds nothing; `trap` with a quoted command string is classified by that string; `trap` with any other bare word stays unclassified.
- Security scanners: `semgrep`, `osv-scanner`, `govulncheck`, `gosec`, `bandit`, `pip-audit`, `brakeman`, `bundle-audit`, and `zizmor` are allowed command families alongside `gitleaks`, `trivy`, `grype`, and `snyk`. Deny rules, parsed path protections, script inspection, and compound-command checks still apply; allowing a scanner is not an OS sandbox for its internal file access or behavior.
- Toolchains and dev tools: JVM (`java`, `mvn`, `gradle` and their wrappers), .NET, PHP, Ruby, Rust and Python linters, JavaScript test runners and the dev servers and bundlers `npx` launches (`vite`, `serve`, `next`, `playwright`, `webpack` and others) are allowed; `npx` itself is allowed but the tool it launches is checked as its own segment. The project's own `./gradlew` and `./mvnw` run without content inspection, like `gradle` and `mvn`: their generated boilerplate would otherwise block every build; a wrapper outside the project or reached through `..` is still inspected.
- Image tools and app platforms: lookups and host facts (`command -v`/`-V`, `pgrep`, `id`, `df`, `free`, `nproc`), the tools the Mission container and EC2 image install (database clients `psql`, `mysql`, `redis-cli`; HTTPie, `dig`; `rsvg-convert`, `ffmpeg`, `drawio`; `gcc`/`clang`, `cmake`, `gem`, `rustup`; `k6`, `act`, `pre-commit`, `sonar-scanner`, `terraform-docs`; narrow `openssl` subcommands), Electron (`electron`, `electron-builder`, `electron-forge`, `electron-packager`, `electron-vite`, `electron-rebuild`, `asar`) and Android (`adb`, `emulator`, `sdkmanager`, `avdmanager`, `aapt`/`aapt2`, `apksigner`, `zipalign`, `bundletool`, Kotlin, Flutter, Expo, React Native, Capacitor). `xvfb-run`, `uvx` and `unshare` are wrappers: the command they launch is checked as its own segment. `unshare` without a command starts a shell and is judged as `sh`; with `--root`, `--wd` (`-R`, `-w`) or a namespace file (`--net=FILE`) it needs an exact rule or approval.
- Stable shell variables: `$HOME`, `$TMPDIR` and `$PWD` (bare or braced, outside single quotes) are checked as the literal paths the shell expands them to from the agent's environment, so scratch under `$TMPDIR` passes like its path. A variable the command itself assigns, exports or unsets, `$PWD` after `cd`, any command with a heredoc, and relative or unusual values keep the unresolved-variable handling.
- Agent mode (`approvalMode: agent`) has no dialog and no user to ask: a refusal no retry can lift says it is final and names the way that passes (a path in the project or under `$TMPDIR`, a script file instead of a heredoc or inline code, the template of an env file, or working without a protected path); a call that only needs an approval, also one that GuardMe cannot check, passes when the agent repeats it in a later turn.
- `dangerousCommands`: `export PATH=…`, forced git clean, `find -delete`, and `rsync --delete` patterns (recursive `rm` outside the project, on globs or on the project root is classified dangerous without a rule), plus file-writing side channels that skip content scanning (`git apply`, `git … core.hooksPath`, `npm pkg set`, `npm set-script`). Commands that publish or delete on a remote need approval too: `npm`/`pnpm`/`yarn`/`bun`/`cargo publish` without `--dry-run`, `npm unpublish`, `npm deprecate`, `npm token create`/`revoke`, `npm access set`/`grant`/`revoke`, `npm owner add`/`rm`, `gem push`, `twine upload`, `git push --delete`, `git push origin :branch`, `git push --mirror`, `gh repo delete`, `gh secret set`, `gh release delete` and `gh api … DELETE`. A push that overwrites or deletes counts in each spelling: `git push origin +main`, `git push -d`, `git push -uf`, `git push --prune`. With `--dry-run` or `-n` the forms `+main`, `-d`, `-uf` and `--prune` run. A `dangerousCommands` or `denyCommands` rule also holds when an option stands before the subcommand: `terraform -chdir=infra apply`, `git -C sub push --force`, `gh -R owner/repo release delete v1`, `npm --prefix pkg publish`, `cargo +nightly publish`, `docker compose -f x.yml push`, `terragrunt run --all apply`. GuardMe knows the options of `git`, `gh`, `npm`, `pnpm`, `yarn`, `bun`, `cargo`, `gem`, `twine`, `helm`, `docker`, `terraform`, `tofu` and `terragrunt`. An `allowCommands` rule does not get this help: it matches the command as typed.
- `protectedCredentialPaths`: cloud, Docker, npm, and netrc credential paths, database client logins (`~/.pgpass`, `~/.my.cnf`, `~/.mylogin.cnf`), the master password of Maven (`~/.m2/settings-security.xml`), cloud tools (`~/.boto`, `~/.s3cfg`, rclone, doctl, Wrangler, Fly), the login of Codex (`~/.codex/auth.json`), Pi's sign-ins to MCP servers (`~/.pi/agent/mcp-auth.json`), and the system files `/etc/shadow`, `/etc/gshadow`, `/etc/master.passwd` and `/etc/sudoers`. Settings files that hold a password among ordinary settings stay readable, and GuardMe hides the secret values in the result: `~/.m2/settings.xml`, `~/.gradle/gradle.properties`, `~/.claude.json` and `~/.pi/agent/models.json`. Files with the word `secret`, `credential` or `token` in their name are judged by the built-in credential path classifier: see [Names that suggest a secret](#names-that-suggest-a-secret).
- Built-in credential path classification also catches case variants and glob-like operands such as `Secret.TXT`, `.SSH`, `.SSH*`, or ambiguous `.env*` shell globs before default project allows apply, plus non-template `.env.*` variants such as `.env.local`. Exact template paths such as `.env.example` are not hard-blocked by the built-in classifier unless your policy denies them. Inline code that reads the environment (`process.env`, `os.environ`) runs, and counts as [a listing of the environment](#a-listing-of-the-environment).
- `allowCommands`: balanced starter command families (`pwd *`, `ls *`, `cat *`, `head *`, `tail *`, `wc *`, `grep *`, `find *`, `rg *`), text/file utilities (`awk *`, `sed *`, `cut *`, `sort *`, `diff *`, `tee *`, `tar *`, and similar), package managers and runners (`npm *`, `npx *`, `pnpm *`, `yarn *`, `bun *`), language toolchains (`node *`, `python3 *`, `pip *`, `cargo *`, `go *`, `tsc *`, `eslint *`, `vitest *`), and `git *`. These patterns are still constrained by deny/path/script protections, and wrapped commands (`xargs *`, `timeout *`, `script *`, `zutty -e`, package runners) still have their inner commands checked segment by segment.

Shell commands are evaluated by executable segment. A compound such as `pwd && ls -lh` may run only when every segment is allowed and no stronger rule matches. `find -H`, `find -L`, and `find -P` preserve explicit starting paths. Because `find -L` follows symbolic links and descendant links can escape an otherwise reviewed root, it conservatively requires an exact `allowCommands` rule or user approval. Its diagnostic names symlink traversal rather than claiming an unrelated project `.env` was accessed. Segments that are not hard-denied, explicitly denied, dangerous, or explicitly allowed are treated as policy-missing and blocked by default. This includes browser/GUI launchers, network clients without a default allow (unlike `curl`), local executables, and other generic `bash` commands such as `brave ...` or `open -a Brave ...`.

Path protections retain every parsed path/action pair rather than applying the compound command's primary action to all paths. Shell input redirections count as reads and output redirections count as writes, including redirects on wrappers, groups, and loops. Reading a path elsewhere in the command cannot hide a write or delete of that path; read/write redirections (`<>`, `0<>`) must satisfy both actions. A process substitution used as a redirect supplies a shell-managed descriptor: its nested command is still checked. Ordinary operands still use their command's classification, including the conservative mixed-operand behavior described below.

### Checksums, curl, and heredocs

- `shasum *` is allowed by default for direct file checksums, including `shasum -a 256 file ...` in a Git inspection compound. Algorithm values are not treated as paths. Credential and outside-project file protections still apply. Manifest checks (`-c`/`--check`) require exact approval because a manifest can name additional files.
- `curl *` is an ordinary default-allowed command. GuardMe adds no domain, protocol or network-traffic allowlist and does not require `-q`; network filtering can be owned by another extension. Explicit local file arguments are checked: output, upload, data/JSON `@file`, multipart files, header files, cookies, TLS files, traces, and local `file:` URLs. Separate, attached short, and `--option=value` forms are recognized. `--output-dir` is combined with explicit output filenames; `/dev/null` remains an approved output sink.
- Curl config files (`-K`/`--config`), remote-derived output names (`-O`/`-J`), expanded options, multiple transfer groups and unresolved file operands require exact approval. Static inspection covers recognized explicit file arguments, not all curl behavior: implicit `.curlrc` settings and future/unrecognized options are not inspected. Mixed read/write commands conservatively apply the write action to all extracted paths. This is not a filesystem sandbox.
- Heredocs for stdin are parsed as a unit. Node/Python/Ruby/Perl/PHP bodies receive the existing inline-code checks, and a write to a file that controls GuardMe, Pi or Git (`.pi/guardme.yaml`, `.pi/mcp.json`, `.pi/settings.json`, `.pi/extensions/`, `.git/config`, `.git/hooks/`) is refused. Other paths in the code of a heredoc, and the commands that this code starts, are not checked, except a cloud CLI and [signals to Pi](#signals-to-pi). Shell interpreter bodies receive shell-command checks, and literal `cat`/`wc` stdin stays data. JavaScript imports, arrays and backticks do not become shell commands. The transformation is analysis-only; tool input is never rewritten. Multiple documents, quoted/escaped delimiters and `<<-` tab stripping preserve body boundaries and trailing commands.
- GuardMe checks visible inline code before asking for consent to uninspected bytes. Consent is for this call only and does not approve any separate command restriction. When a separate approval is needed after that consent, GuardMe asks in the same call.
- A heredoc is read behind `if`, `then`, `while` and `!`, behind an earlier command of the same line (`ls | head -3 && python3 - <<'PY'`), and inside a substitution (`X=$(python3 - <<'PY' … )`). `cat`, `wc` and `gh` take it as data. An unquoted delimiter runs too when the body runs no command: `cat > f <<EOF` with `$HOME` in the text.
- GuardMe asks once for a heredoc that it cannot follow: one for a program it does not know (`psql db <<'EOF'`), a text that goes on through a pipe (`cat <<'EOF' | sh`), an unquoted body with `$(…)` or backticks, and code in an unquoted heredoc that holds a value of the shell (`$VAR`). When such a text reads a secret or holds a command that GuardMe always refuses, such as a cloud CLI, the call is refused for good. The same goes for a text that `echo` or `printf` gives to a shell: `echo 'sudo ls' | sh` is refused, and `echo 'ls' | sh` asks once. A heredoc without its closing line, and one for another descriptor than stdin (`3<<'EOF'`), stay refused.
- Quoting a delimiter does not disable the credential and cloud guards for interpreter code or authorize shell commands in its body. Proposed file content and scripts outside the project and the session scratch folder retain their exact-command approval requirement, with full heredoc units retained for inspection.

## YAML shape

`guardedTools` maps a third-party tool name to one of GuardMe's built-in input contracts. A `bash` contract is shell-classified; the other contracts reuse that path tool's target extraction, action, discovery, and content checks.

```yaml
version: 1
approvalMode: auto

guardedTools:
  pwsh: bash
  file_viewer: read

allowPaths:
  - pattern: "src/**"
    actions: [read, list, write, edit]
    reason: "Project source"

denyPaths:
  - pattern: "**/.env"
    actions: [read, list, write, edit, delete, move, rename]
    reason: "Environment files may contain credentials"
  - pattern: "**/.env.*"
    actions: [delete, move, rename]
    reason: "Env file variants must not be deleted, moved, or renamed; non-template variants are also read/write protected by the built-in credential classifier"

zeroAccessPaths:
  - pattern: "~/.ssh/**"
    reason: "SSH files are never available"

readOnlyPaths:
  - pattern: "docs/**"
    reason: "Documentation is read-only"

noDeletePaths:
  - pattern: ".git"
    reason: "Repository metadata must not be deleted"
  - pattern: ".git/**"
    reason: "Repository metadata contents must not be deleted"

allowCommands:
  - pattern: "pwd *"
    reason: "Working-directory discovery"
  - pattern: "ls *"
    reason: "Project file listing after path protections pass"
  - pattern: "npm run test*"
    reason: "Project validation"

denyCommands:
  - pattern: "sudo *"
    reason: "Privilege escalation is blocked"
  - pattern: "sudoedit *"
    reason: "Privilege escalation is blocked"

dangerousCommands:
  - pattern: "rm -rf *"
    reason: "Recursive deletion requires approval"

protectedCredentialPaths:
  - pattern: "~/.aws/**"
    reason: "Cloud credentials are protected"
```

`/guardme diagnostics` and the Diagnostics screen name each tool that Pi can call and `guardedTools` does not map, such as a tool of an MCP server or of another extension. GuardMe does not check the calls of these tools. It hides secret values in what they return.

A tool mapped to `bash` that starts its command in a folder of its own (`cwd`, `workdir`, `workingDirectory` or `working_directory` in its input) is judged as `cd <folder> && <command>`: a relative name counts from that folder, and the folder goes through the checks of `cd`. Pi's own `bash` tool takes no folder.

The built-in mappings `bash`, `read`, `write`, `edit`, `grep`, `find`, and `ls` always map to themselves and cannot be remapped. Global aliases load first, then aliases from a trusted project policy are added. Repeating the same alias-to-contract mapping is deduplicated; a conflicting later mapping reports an error and the earlier mapping remains effective. Project aliases are ignored when the project is untrusted. GuardMe does not infer third-party tool semantics: an unknown or unmapped tool remains outside enforcement. Use `/guardme diagnostics` or the Policies pane to inspect every effective mapping and distinguish built-ins from configured aliases.

Supported path actions are `read`, `list`, `write`, `edit`, `delete`, `move`, and `rename`. Command rules match normalized executable shell segments with simple glob syntax where `*` and `?` can match path separators inside command arguments. A trailing argument wildcard ending in ` *` is optional, so `ls *` matches both `ls` and `ls -lh`, and basename candidates allow `ls *` to match `/bin/ls -lh` during policy evaluation. Redirection operators are syntax within an executable segment, not standalone commands, so a pattern such as `2>*` does not independently allow stderr redirection. GuardMe recognizes the exact `/dev/null` path as a built-in sink, so that redirection leaves the underlying command classification intact; redirects to regular files remain write operations. Command rules do not support `actions`; command rules that include `actions` are rejected instead of being applied with surprising scope. Deny and dangerous command rules are also checked against executable shell segments, absolute executable paths, and common wrapper/subcommand forms, so `sudo`, `sudoedit`, `chmod 777`, or `rm -rf` appended after another command is still governed by the matching rule. `command`, `builtin`, `noglob`, `nohup` and `exec` are prefix wrappers: the wrapped command is what gets classified and matched. Unsupported policy `version` values are reported as errors and their rules are ignored. Rules with malformed, empty, or path-incompatible `actions` lists are reported and are not broadened into all-action allow rules.

### Approval modes

- `auto`: TUI sessions may show GuardMe's existing approval UI. RPC, JSON, print, and unknown/non-interactive modes block without invoking an approval dialog method.
- `interactive`: GuardMe may use the relevant approval method when Pi reports UI support. This is required for an RPC controller that intentionally handles `extension_ui_request` and sends `extension_ui_response`.
- `list`: as `interactive`, and a TUI session gets Pi's plain selection list (`ui.select`) instead of GuardMe's drawn box. The list starts on its first row and its rows are the fixed labels below, so an orchestrator can answer with arrow keys and Enter without reading the screen.
- `agent`: no session ever shows approval UI. Every run mode (TUI included) uses an in-memory turn gate: the first matching attempt in the current process and same-turn duplicates block with a short agent-facing notification; the identical call retried in a later agent turn receives one automatic allow-once. One block covers the whole call: it names every part that needs approval, with the script it stands in, and one retry releases all of them. The retry must be the same tool, input and folder. Only the `timeout` may differ. This holds for [calls that GuardMe cannot check](#calls-that-guardme-cannot-check) too. Another command, another order, one more part, an edited script or a link that leads elsewhere starts again with a block. That approval saves no YAML rule and appends an `automatic-decision` audit record. Dangerous actions consume the approval immediately, so each repetition needs a new block/retry cycle; a policy-missing command stays allowed for the rest of the session after its first automatic approval, with every reuse audited. This holds for the commands that the block named. A command that stands next to them for the first time is blocked first.
- `block`: GuardMe never invokes `ui.custom`, `ui.select`, or another interactive approval method.

`agent` is an explicit opt-in for managed child processes, for example `GUARDME_APPROVAL_MODE=agent pi --mode json ...`. Pi exposes the current run mode but no reliable subagent marker, so GuardMe does not auto-detect children or enable this mode automatically. Set the override only for explicitly managed children. Persisted warned fingerprints do not arm the in-memory gate, so a new process still blocks its first attempt. Duplicate tool calls from one assistant response share the same turn and cannot become the required later retry. Automatic approval is available only for decisions that already passed hard-deny, explicit command/path deny, protected-path/credential, and outside-project checks. Use `auto` or `block` when automatic approval is not intended, and do not set `interactive` unless an RPC controller owns the complete approval response path.

## Sections

- `allowPaths`: permits matching path actions when no deny or hard protection matches.
- `denyPaths`: blocks matching path actions and wins over `allowPaths`.
- `zeroAccessPaths`: blocks all access, including reads, lists, writes, edits, deletes, moves, and renames. For shell commands it does not depend on the command: see [What `zeroAccessPaths` stops in shell commands](#what-zeroaccesspaths-stops-in-shell-commands) and [What `zeroAccessPaths` does not stop](#what-zeroaccesspaths-does-not-stop).
- `readOnlyPaths`: allows read/list but blocks mutations.
- `noDeletePaths`: blocks delete, destructive move, and destructive rename, including broad destructive commands aimed at a directory containing protected descendants such as `.git`.
- `allowCommands`: permits matching executable shell segments only when no deny rule, hard-deny, protected path rule, outside-project path requirement, or script-content violation matches. Wildcard allow rules can approve non-dangerous safe command families such as `pwd *`, `ls *`, `cat *`, `grep *`, and `find *` after path gates pass. Exact allow command rules are required for dangerous, delete, move, and rename shell segments. A compound command is allowed only when every executable segment is allowed, or when a compatible exact whole-command rule matches after all deny/path gates pass.
- `denyCommands`: blocks matching shell commands and wins over `allowCommands`.
- `dangerousCommands`: blocks the first matching fingerprint with coaching; repeated fingerprints require user approval.
- `protectedCredentialPaths`: protects credential-like paths such as cloud config directories and secret files.

### Calls that GuardMe cannot check

Some calls name a file or a program in a way that GuardMe cannot read. Such a call asks once: one approval by the user releases it, and in `agent` mode the same call in a later turn does. This goes for:

- A program: a script that is too large, binary or not there yet, a script or code that a variable names (`source "$X"`, `python3 "$X"`, `bash -c "$CMD"`), and a command name from a variable (`$TOOL docs`).
- A list of files: `xargs`, `find … -exec`, and a [pattern](#file-patterns-in-shell-commands) that GuardMe cannot check.
- A name to write to, when no value in the call leads to a protected file or outside the project: `echo x > "$f.log"`, `cp a.txt "$DEST/"`.
- A folder that the call enters, when it lies outside the project or the call does not say which one it is: `cd ..`, `cd ../other && npm run x`, `cd "$dir"`, `cd "$(git rev-parse --show-toplevel)"`.
- A [heredoc](#checksums-curl-and-heredocs) that GuardMe cannot follow.
- A [name that may be one of a secret](#names-that-suggest-a-secret), and code that names a secret file when its use is not clear.

Refused for good stay:

- A read of a secret, also through a pattern that can name one, such as `cat .e*` and `cat "$D"/.ss*`.
- What your own rules deny or protect, and a change outside the project without an `allowPaths` rule.
- A command that is refused when typed and that the call itself puts into a variable or a substitution: `S=sudo; $S ls`, `"$(echo sudo)" ls`.
- A change of a protected file, or outside the project, when the call names the path like that: `D=.pi; echo x > $D/guardme.yaml`, `cp a.yaml $(echo .pi)/guardme.yaml`, `D=.pi; tar -xf a.tar -C $D`, `D=../other; rm $D/a`.
- A signal that stops Pi, and a change of GuardMe itself.
- A shell syntax error, such as a quote that is not closed, and shell text that bash versions read differently.
- A call above the inspection limit.

To find such a command or path, GuardMe looks up the name in the call: an assignment (also behind `export` or before a command), the list of a `for` loop, an array, `read S <<< sudo`, a default (`${S:-sudo}`), and what `$(echo …)`, `$(printf …)`, `$(command -v …)`, `$(which …)` and `$(type -P …)` print. It reads `eval "$X"`, `sh -c "$X"`, `bash <<< "$X"` and a command handed to another program (`git rebase --exec "$S ls"`) the same way.

- When a name can have more than one value, each value counts: `S=; [ -x /usr/bin/sudo ] && S=sudo; $S ls` is refused.
- Only a refusal follows from the lookup, also for a script that the command runs. `T=node; $T x.js` and `T=terraform; $T destroy` still ask once.
- `D=src; cp a.txt $D/` asks once too. `$(pwd)/.pi/guardme.yaml` and `$ROOT/.pi/guardme.yaml` are refused, because the end of the path says enough.
- A path found this way is judged by the path rules and the project boundary, not by a word such as `token` in its name. A value that may be empty does not count as the start of a path: `DIR="${1:-}"; mkdir -p "$DIR/config"` asks once.
- A value that comes from elsewhere stays unknown, so the call asks once: the environment, a file, the output of another command, `$1` after `set -- a.txt`, and the names that `xargs` gets.

### Names that suggest a secret

A file name with the word `secret`, `credential` or `token` is judged by its words and its type. The word must stand on its own, so `tokenizer.ts` and `secretary.md` do not count.

- Refused: a short name of a data file or a document, and a longer one that starts or ends with the word: `secrets.yaml`, `my-token.txt`, `credentials.json`, `api-token.md`. A script that has only the word as its name counts too: `credentials.py`.
- Runs: code (`tokens.ts`, `get_secret.py`), Terraform files (`secrets.tf`), templates (`secrets.yaml.example`) and a document with a long name (`secret-rotation-plan-for-the-team.md`).
- Asks once: a name that is not clear, such as `secrets.md`, `how-to-store-a-secret-in-vault.yaml` and `secret-scanning-config-for-all-repos.yaml`.
- A file in a folder that is named like this counts by the folder: `secrets/a.txt` is refused, and `tokens/a.json` asks once. A command that takes such a folder whole (`grep -r x tokens`) is judged by the files in it, and a listing of the folder (`ls secrets`) runs.
- `.aws-docs` and `.azure-pipelines` are other folders than `.aws` and `.azure`. A copy such as `.aws.bak` counts like the folder itself.

### Commands that only show names

A command that names a secret file without opening it runs, as long as the name does not go to another command:

- `git ls-files .env`, `git check-ignore .env`, `git status .env`, `ls --hide='.env'`, `find . -not -name '.env'`, `rg --files -g '.env*'`, `echo .env`.
- `printf '.env\n' > .gitignore`, because an ignore file holds names.

`echo .env | xargs cat`, `git ls-files .env | xargs cat` and a name that goes to `sh` or `read` are refused. So is a command that takes the file itself, also when it shows only facts about it: `ls .env`, `stat .env`, `test -f .env`. `find . -name '.env'` asks once, and is refused when it hands the files on (`-exec cat {} +`, `| xargs cat`).

### File patterns in shell commands

In `wc -l src/*.ts`, `cat docs/{a,b}.md` or `sed -i s/a/b/ src/*.ts`, GuardMe finds the files behind the pattern and checks each one like a typed name. The shell then runs the command as typed, and the pattern itself needs no approval. One protected file behind it refuses the call, and the reason names that file. This holds for every command that GuardMe knows to read files, and for `sed -i`.

- A pattern behind a wrapper is checked the same way: `time wc -l src/*.ts`, `timeout 5 wc -l src/*.ts`, `npx prettier --check docs/*.md`. A pattern for a child that moves or deletes (`time rm docs/*.md`) needs an approval.
- `**` matches one folder level, as in a bash without `globstar`: `src/**/*.ts` is read as `src/*/*.ts`.
- A pattern is read in the folder that the call is in when it uses the pattern. Before any folder change that is the start folder (`wc -l src/*.ts && cd docs`). Behind `cd FOLDER &&` it is that folder (`cd docs && wc -l *.md`).

A pattern that matches no file runs when nothing before it in the call can make one. For a pattern that GuardMe cannot check it asks once, and the reason says why:

- It matches no file and an earlier command of the call can make one, or the call reaches more than 512 files.
- It holds a variable, a command, a group such as `@(a|b)`, quoted pattern characters, or the home folder of another user.
- A file name behind it starts with a dash, so the command would take it as an option.
- GuardMe cannot tell the folder or how patterns match: a `cd` that may fail before the pattern (`cd docs; cat *.md`), a `cd` to a folder that a variable names, `pushd`, a folder change in a loop, `shopt`, `eval`, a sourced file, a `trap` for another signal than `EXIT`, or `GLOBIGNORE`.
- It is in an input redirect, a substitution, a nested shell such as `bash -c`, or a shell script. A pattern in a `package.json` script is checked in the folder of that package.
- `BASH_ENV`, `ENV` or `BASHOPTS` is set for Pi, because the shell can then start with other options.

Name the files instead, or search a folder: `rg -g '*.ts' text src`. A pattern that can name a hidden secret file stays refused when GuardMe finds such a file or cannot list the folder: `cat .e*`, `cat "$D"/.ss*`.

What `?`, a set such as `[a-z]` and a capital letter match depends on the version and language of the shell. GuardMe compares them loosely, so a protected file with a similar name can refuse the call. It looks at the files that exist before the call, not at one that the call itself creates.

### Loop variables

In `for f in docs/*.md; do head -5 "$f"; done`, GuardMe reads the list of the loop and checks each file that `$f` names, as if the call named it. A protected file in the list refuses the call, and the reason names that file: `for f in .env docs/a.md; do cat "$f"; done`.

- The list may hold names, patterns, brace lists (`src/{a,b}.ts`), a range of numbers or letters (`{1..3}`), `~/` paths and `$HOME`.
- The variable may stand in a longer name (`"$d/main.tf"`) and inside a command substitution (`"$(basename "$f")"`).
- This goes for a command that reads or lists, and for a copy into a folder that the call names (`cp "$f" out/`). A command that writes to, moves or removes a file with a name from the loop needs an approval: `cp "$f" "$f.bak"`, `mv "$f" "$f.bak"`, `rm "$f"`, `sed -i s/a/b/ "$f"`. So does a redirect to such a name: `> "$f.log"`.

GuardMe leaves the variable unread, and the call is judged as before, when:

- A value comes from a command (`for f in $(ls)`), from `read`, or from another variable.
- The call sets the variable another way too, reads it before the loop, defines a function, or uses `eval` or a sourced file.
- A file name holds a space or another special character and the call uses the variable without double quotes.
- The variable is used in a nested shell (`sh -c 'cat "$f"'`), where it has another value.
- The list holds more than 256 names.

### Path rules behind a folder change

A file name in a command counts from the folder of the call and from every folder that the call can run that command in. So a rule holds behind `cd` as it does for the full path. With `denyPaths: closed/**`, GuardMe refuses `cd closed && cat one.txt` like `cat closed/one.txt`, and the reason names `closed/one.txt`. This goes for:

- `denyPaths`, `protectedCredentialPaths`, `readOnlyPaths` and `noDeletePaths`, also the built-in ones: `cd .pi && echo x > guardme.yaml` and `cd .git/hooks && echo x > pre-commit` are refused.
- The boundary of the project. Entering a folder outside the project asks once: `cd ../other && ls`, `cd ../other && npm run x`. Behind such a `cd`, a write, an edit or a delete with a relative name needs an `allowPaths` rule for that folder, as for its full path.
- Code. A file that `node -e`, `python3 -c` or a script file changes by a relative name (`writeFileSync('../other/a', …)`) counts from the folder in which the code starts. GuardMe refuses the call when the name leads outside the project from each folder the code can start in. It does not judge such a name when the code changes its folder (`process.chdir`, `os.chdir`) or has a `cwd` option, when the name is joined to another value (`join(import.meta.dirname, '../a')`), in a program from a heredoc, and in a script that a package or shell script starts.
- A script. `cd src && bash x.sh` runs `src/x.sh`, so GuardMe inspects that file and not an `x.sh` in the folder of the call. The names in the script start in `src` too. `cd src && npm run build` reads the nearest `package.json` from `src` upward.

GuardMe follows `cd`, `pushd`, `env -C`, a folder option of a command (`git -C`, `make -C`, `tar -C`, `--cwd`, `--prefix`, `--directory`), the folder that `find … -execdir` names, and a folder of `CDPATH` when the name is there. A command counts from the folders entered before it. Behind `cd src &&` that is `src`, also behind a pipe. So `cd src && ls && cd .. && ls`, `cd src && ls && cd -` and `cd src && npm test | tee ../test.log` stay in the project and run. Behind `cd src;` or on the next line it is `src` and the folder of the call, because the command also runs when `cd` fails. There a `cd ..` asks once. In a loop or a function a name counts from every folder of the call, and a `cd` inside `$(…)` counts only there.

GuardMe does not follow:

- A folder that only a sourced file (`source`, `.`), an `alias` or a shell option such as `cdable_vars` changes.
- A folder with a value it does not know, such as `git -C "$dir"`. `cd "$dir"` asks once when nothing in the call says which folder that is. A variable that the call sets once is read: `d=docs; cd "$d"`, `d=$PWD/docs; cd "$d"`, `d=$(mktemp -d); cd "$d"`. A folder from a loop, from another command or from another variable stays unknown. A path that names a secret folder is refused (`cd "$X/.ssh"`).
- A `cd ..` behind `||`, inside `bash -c`, a loop or a function, or behind `cd "$PWD/src"`. It asks once.
- `find . -execdir` in the folders below the one it names.

A link that the call itself makes is followed: `ln -s docs d && cd d && echo x > a.md` is judged as a write of `docs/a.md`. See [Links that a call makes](#links-that-a-call-makes).

A `cd` inside `( … )` counts for the commands behind the brackets too. So `(cd closed && ls); cat one.txt` is refused, although `cat` runs in the folder of the call.

`denyPaths` rules that deny reading and `protectedCredentialPaths` hold for every command behind a folder change too: `cd closed && sort one.txt` is refused like `sort closed/one.txt`. See [Path rules for every word of a command](#path-rules-for-every-word-of-a-command).

Each `cd` can double the folders that a later name counts from, because the command also runs when `cd` fails. GuardMe checks up to 20,000 pairs of a word and a folder in one call and refuses a call above that, with the reason. Change the folder in fewer steps, or run the commands in separate calls.

### Path rules for every word of a command

`denyPaths` and `protectedCredentialPaths` do not depend on the command. With `denyPaths: closed/**`, GuardMe refuses `sort closed/one.txt`, `jq . closed/one.txt`, `git add closed/one.txt` and `npx prettier --check closed/one.txt` like `cat closed/one.txt`.

- A word counts when it names an existing file under the rule. A word that names a folder counts only for a command that takes the files in it, see below. So `npx prettier --check closed`, `npx tsc -p closed`, `git add closed`, `git diff closed`, `make -C closed`, `npm --prefix closed ls` and a listing (`ls closed`, `find closed -name '*.txt'`, `du -sh closed`) run.
- A text names no file: `echo closed/one.txt`, a search pattern, the message of `git commit -m`, `git tag -m` and `git stash -m`, the `--title`, `--body` and `--notes` of `gh`, and the test name behind `-t`, `-k`, `-g`, `--grep` and `--test-name-pattern`. A file that holds the text counts: `git commit -F FILE`, `gh pr create --body-file FILE`.
- A command that GuardMe knows keeps the judgement of its own action. A `denyPaths` rule for `[write]` leaves `sort closed/one.txt` alone, and a rule for `[read]` leaves `touch closed/one.txt` alone. This goes per command: in `ls closed/one.txt; sort closed/one.txt` the listing does not open the file for `sort`.
- `cut` is a text utility like `sort`: `git log --oneline | cut -c1-80` and `cut -d: -f1 file` run, and a protected file is refused for it as for every other command.
- `readOnlyPaths` and `noDeletePaths` stop changes, so they hold for the commands GuardMe knows to change files. Besides `rm`, `mv`, `cp`, `tee`, `sed -i`, `touch`, `mkdir`, `tar`, `zip`, `dd`, `curl -o` and redirects, these are `ln` (the link it creates, and for a hard link the file it names), `wget -O`/`-P`/`-o`, `unzip -d`, `sort -o`, the second file of `uniq`, `awk '{ print > "file" }'`, a sed script that writes (`sed -n 'w FILE'`, `sed 's/a/b/w FILE'`), and the git forms that name a file of the working tree: `git mv`, `git rm`, `git checkout <tree> -- <file>`, `git restore`, `git archive -o` and `--output=`. `git clone`, `git init` and `git worktree` are not judged as a write, so they also run for a folder outside the project.
- These commands take the files of a folder: `cp -r`, `rsync`, `scp`, `ditto`, `mv`, `rm -r`, `ln`, `diff`, `wc`, `tar`, `zip`, `7z`, `jar`, `pax`, `cpio`, `grep -r`, `rg`, `git diff --no-index`, `docker cp`, `find … -exec`, `find … -execdir`, `fd -x`, and the tools that put a folder into one text (`repomix`, `files-to-prompt`, `code2prompt`). A rule that covers every entry of a folder (`closed/**`, `docs/**`) holds for the folder itself: `cp -r closed out`, `tar -cf a.tar closed`, `grep -r x closed`, `cp x docs`, `mv x docs`, `rm -rf docs` and `mv docs old` are refused. A rule for some files of a folder (`src/generated/**`, `**/*.key`) holds when a folder above them is moved, removed, copied or packed: see [Archives and folders taken whole](#archives-and-folders-taken-whole).
- The built-in rules keep the folder of GuardMe's own policy. The `noDeletePaths` rule `**/.pi` holds for the folder itself: `rm -rf .pi` and `mv .pi old` are refused, and so is a delete or move of a folder that holds a `.pi` folder directly. A `readOnlyPaths` rule holds for each file and folder in it that Pi or GuardMe loads: `echo x > .pi/settings.json` and `mkdir -p .pi/extensions/x` are refused, and so are a pattern, a link and a copy of a new file that lead there (`echo x > .pi/setting?.json`, `ln -s ../docs .pi/extensions`, `ln -s docs .pi`, `echo x > mcp.json && cp mcp.json .pi/`, `cp mcp.json .p*`). Everything else in the folder can be written: `echo x > .pi/scratch.txt`, `mkdir -p .pi/logs`, `cp -r docs .pi`. A git command that brings back, moves or removes a whole `.pi` folder counts as a change of the policy file in it: `git restore .pi`, `git checkout HEAD -- .pi`, `git restore '.pi/*'`, `cd .pi && git restore .`, `git mv own .pi` and `git rm -r .pi` are refused. `git restore .`, a branch change, `git pull` and `git stash pop` run, also when they bring back a file in `.pi`. `chmod -R u+w .git` changes only the folder itself and runs. A rule from your own policy stops these too: with `readOnlyPaths: docs/**`, `mkdir docs` and `chmod -R u+w docs` are refused.

GuardMe reads what a tar, gzip or zip archive holds and judges each file where it lands: see [Archives and folders taken whole](#archives-and-folders-taken-whole).

### What `zeroAccessPaths` stops in shell commands

The other path sections check the files of the commands GuardMe knows. `zeroAccessPaths` checks every word of every shell command, so a rule also holds for a command GuardMe does not know, inside `bash -c` and other wrappers, and in the shell and package scripts GuardMe inspects. No allow rule, retry or approval lifts the refusal. With a rule for `~/.pi/agent/keys.env`, GuardMe refuses:

- A word that leads to the file: an argument (`sort ~/.pi/agent/keys.env`), the value of an option or key (`jq -n --rawfile k ~/.pi/agent/keys.env '$k'`, `--env-file=/home/me/.pi/agent/keys.env`), one side of a colon (`docker run -v ~/.pi/agent/keys.env:/k`), a redirect, a variable, the default value of a variable (`${f:-~/.pi/agent/keys.env}`), a pattern (`sort ~/.pi/agent/*.env`), or an existing link.
- A name that the call hands to another command: `echo ~/.pi/agent/keys.env | xargs sort`, `sort "$(echo ~/.pi/agent/keys.env)"`, `read f <<< ~/.pi/agent/keys.env; sort "$f"`, the argument of a shell function, or a list that the call writes first. Each part of such a text counts.
- A relative name, from wherever the call can start it: the folder of the call, every folder it changes to (`cd src`, `env -C src`, `git -C src`, or the home folder for a bare `cd`), and every folder that `find … -execdir` starts a command in. This also holds through a link, through `CDPATH`, and through a link that the call makes first. Behind `cd src &&` only `src` counts, because the call ends when `cd` fails. A name that climbs (`../keys.env`) or follows an unknown value (`$D/keys.env`, `$(pwd)/keys.env`) also counts from every folder above and from the home folder.
- A folder that holds the file, for a command that takes the files of a folder (see [Path rules for every word of a command](#path-rules-for-every-word-of-a-command)): `cp -r ~/.pi/agent out`, `ln -s ~/.pi/agent link`, `tar -cf a.tar ~/.pi`, `grep -r x ~/.pi`. The same holds for a search that starts in such a folder without naming it (`env -C ~/.pi rg x`), for Pi's `grep` tool, and for a folder in a variable that a command uses (`d=~/.pi/agent; jq . "$d/settings.json"`). Name the files or folders you need instead, or leave the file out with a name filter: `--include`, `--exclude`, `--exclude-dir`, `--glob`, `-g` and `find -name` decide which files a search reaches. A filter does not help for a rule on a whole folder outside the project (`~/keys/**`).
- A listing of such a folder whose names go to another command: `ls ~/.pi/agent | xargs cat`, `find ~/.pi/agent -exec cat {} +`, `for f in ~/.pi/agent/*; do sort "$f"; done`.

These stay allowed: another command that names such a folder (`npx eslint ~/.pi/agent`, `git -C ~ status`, `npm --prefix ~ ls`, `docker build ~`), a listing that shows only names or metadata (`ls ~/.pi/agent`, `find ~/.pi/agent -name '*.env'`, `du`, `stat`, `tree`), a test (`[ -d ~/.pi/agent ] && …`), text that mentions the path (`echo`, `printf`, a commit message, a search pattern that does not start with the full path), a name that is only shown (`git ls-files vault/one.txt`, `git check-ignore vault/one.txt`, `ls --hide=vault`, `find . -not -name one.txt`, `echo vault/one.txt > .gitignore`), and other files in the same folder (`jq . ~/.pi/agent/settings.json`).

How far a rule reaches depends on its pattern:

- An absolute or `~/` rule covers every folder above the file, the project folder included. With a rule for `/work/app/keys/**`, `cp -r . out` in `/work/app` is refused, and `cp -r src out` is not. A search of the project (`grep -r x .`) runs.
- A project rule (`vault/**`) covers existing files and its own folder `vault`, but not the project folder above it: `rg x .` and a copy of the whole project (`cp -r . out`) run. A copy, a move, a removal or an archive of another folder above is judged file by file, so with a rule for `config/keys.json`, `cp -r config out` and `tar -czf a.tgz .` are refused.
- A rule with `**/` before the last name covers the files, not the folders in between. With `~/work/**/key`, `cp -r ~/work out` is refused and `cp -r ~/work/app out` is not.
- A pattern counts for every file the shell can make of it. With `**` or more than 4,096 matches it also counts as the folder before it, and an endless row of braces as any file, unless the word also holds a variable. A group such as `@(a|b)` counts as `*`, hidden files included. In quotes, `*`, `?` and braces still count, because a program can expand them itself (`npx prettier --check 'vault/*.txt'`).

### What `zeroAccessPaths` does not stop

GuardMe reads the words of a command. It does not see which files a program opens, so these can still read a protected file:

- Interpreters, scripts and programs: `python3 -c "..."`, `node file.js`, `npm test`, a compiled test. GuardMe checks the commands in a shell or package script, not the files that the code behind them reads. The same holds for a small program inside an argument, such as `sed 'r FILE'`, `awk` with `getline`, `git -c core.pager='sort FILE'`, or an `alias`. For shell code sent as text (`echo 'sort FILE' | sh`) GuardMe asks and shows the command, and an approval runs it.
- Names that are not in the command: read from a file (`while read f; do sort "$f"; done < list.txt`, `sort "$(cat list.txt)"`), put together by a program (`sort "$(dirname ~/.pi/agent/x)/keys.env"`), made from another name (`${f/a/b}`), or put together from a value GuardMe does not know (`sort $D/*`, `sort ${A}nt/keys.env`, `env -C $D sort ../keys.env`). With a project rule for `config/keys.json` this includes `for d in config; do jq . "$d/keys.json"; done`.
- Code that the shell runs later from a text: `PS4='$(sort FILE)'` with `set -x`, or an array index in the value of a variable.
- A copy made earlier, a link whose name or target the call does not give (`ln -s "$dir" out && sort out/keys.env`), and a link inside a folder that a search follows (`grep -R x .`).
- For a protected file inside the project, commands that work on the whole project without naming it: `rg x .`, Pi's `grep` tool on the project folder, `git diff`, `git log -p`, `find . -execdir sort one.txt ';'`.
- A lone `/` as a word of a command that GuardMe does not know to take it as a path.

An agent that can run code of its own can therefore read every file its user can read. To keep a secret from such an agent, keep the file off its machine or out of its container, or run the agent as a user that cannot read the file.

## Commands that show secrets or need a person

Some forms of a default-allowed command print inherited secrets, hand out stored credentials, or start work GuardMe cannot see. GuardMe judges these forms by their arguments, before any allow rule.

Refused:

- A process listing with environments: `ps e`, `ps eww`, `ps auxe`, and `ps -E` on macOS. `ps aux`, `ps -ef` and `ps -eo pid,etime,command` are ordinary.
- A stored token: `gh auth token`, `gh auth status -t`/`--show-token`, `gh auth git-credential`, and the `pi auth` commands that print or change a credential (`print-api-key`, `print-bearer-token`, `login`, `logout`, `check --credentials`). `pi auth check` says whether a provider is ready and is ordinary. `git -c credential.helper='!gh auth git-credential' push` is ordinary too: git gets the token, and nothing prints it.
- `kubectl get secret` with an output format other than `name` or `wide`.
- The file of a process environment on Linux: `/proc/<pid>/environ`, `/proc/self/environ` and the same file of a thread, as a word of any command (`sort /proc/1/environ`, `cut -c1-80 /proc/self/environ`, `node tool.js /proc/self/environ`), as a pattern that can match one (`/proc/*/environ`), behind a folder change, in a variable, and by name inside inline code or a script. A listing or a test of the file (`ls -l`, `stat`, `test -r`) shows no value and is ordinary, and so are the other files of a process (`/proc/self/status`).
- A print of a secret variable: `echo $API_TOKEN`, `printf '%s' "$DATABASE_URL"`, `echo $API_TOKEN | base64`, `base64 <<< "$API_TOKEN"`, `printenv API_TOKEN` and `declare -p API_TOKEN`, when the variable is set for the agent and named like a secret (`TOKEN`, `KEY`, `SECRET`, `PASSWORD`, `AUTH`, `CREDENTIALS`, a database address, and similar). The word may be joined to the one before it or be part of a name in another spelling: `PGPASSWORD`, `SSHPASS`, `GITHUBTOKEN`, `dbPassword`, `db.password`. A name for a public key does not count: `SONAR_PROJECT_KEY`, `RSA_PUBLIC_KEY`, `STRIPE_PUBLISHABLE_KEY`, `RECAPTCHA_SITE_KEY`, `SUPABASE_ANON_KEY`, and a name with a prefix that a web framework puts into browser code (`NEXT_PUBLIC_`, `NUXT_PUBLIC_`, `EXPO_PUBLIC_`, `VITE_`, `REACT_APP_`, `PUBLIC_`, `GATSBY_`). `GIT_CONFIG_KEY_<n>` does not count either, because it holds the name of a git setting such as `core.hooksPath`, unless that name holds a login (`url.https://user:token@host/.insteadOf`). The reason says how to test the variable instead: `[ -n "$API_TOKEN" ] && echo set` or `${API_TOKEN:+set}`. `GUARDME_SECRET_VARIABLES` names more variables that hold a secret, separated by commas or spaces (`GUARDME_SECRET_VARIABLES=ACME_LICENSE,SERVICE_URL`). Whoever starts Pi sets it, and a command cannot change it. A length (`${#API_TOKEN}`), another use (`curl -H "Authorization: Bearer $API_TOKEN" …`), a write to a file, a pipe to a program that shows nothing (`wc -c`, `docker login --password-stdin`), an unset variable and a variable the command sets itself are ordinary.
- A copy of a secret variable that the call prints: `x=$API_TOKEN; echo $x`. The copy counts through `export`, `local`, `declare`, `printf -v`, `read … <<< "$API_TOKEN"`, a `for` list, a name reference (`declare -n`), `${!name}` and a second copy (`y=$x`). A copy that is only tested or handed on runs: `x=$API_TOKEN; [ -n "$x" ] && echo set`, `h="Authorization: Bearer $API_TOKEN"; curl -H "$h" …`. What a command returns is no copy: `x=$(curl -s https://api.example.com); echo "$x"` runs.
- A secret variable in a call that turns on tracing: `set -x`, `set -o xtrace`, `set -euxo pipefail`, `bash -x`, `sh -x -c '…'`. With tracing the shell prints each command with its values, also a test such as `[ -n "$API_TOKEN" ]`. The same holds for a script that runs traced and uses the variable: `bash -x script.sh`, a first line `#!/bin/bash -x` when the call starts the file itself (`./script.sh`), and `set -x` inside the script. A traced call that uses no secret variable runs.
- A secret variable in a transfer that prints its request: `curl -v`, `curl --verbose`, `curl --trace`, `curl --trace-ascii`, `wget -d`, and `http -v` of HTTPie, with the variable in a header, a user, a body or the address. Without the verbose option the call runs. `curl -sS -o /dev/null -w "%{http_code}"` shows the status.
- A signal to Pi itself, to a process that runs it, or to another Pi session. See [Signals to Pi](#signals-to-pi).

Refused until a person approves the call, with no saved rule and no agent retry: `pi remove` and `pi uninstall` that name GuardMe, because they take GuardMe itself out of Pi. In `agent` mode and without an approval dialog the call is refused.

Calls that show values among other text run, and GuardMe hides the secret values in their result: `docker compose config`, the forms of `terraform output`, `terraform show -json`, `terraform state pull` (see [Secret values in what a tool returns](#secret-values-in-what-a-tool-returns)), and `envsubst` (see [A listing of the environment](#a-listing-of-the-environment)).

### Pi sessions

A new Pi session is ordinary work, so it runs without a question: `pi`, `pi -p …`, `pi --mode rpc`, `npx @earendil-works/pi-coding-agent …`, with any options and any `--agent-dir`, also in a tmux window. The same goes for `pi install`, `pi update`, `pi config`, `pi mcp` and the removal of another package than GuardMe. GuardMe does not check whether the new session loads GuardMe.

- `-e FILE` runs code, so GuardMe reads FILE as it reads the file of `node FILE`. What is refused for good in FILE stops the call. What would only ask does not. For a folder it reads the files that Pi loads from it: the `pi.extensions` list of `package.json`, else the `extensions` folder, else the index file. An extension that Pi downloads (`npm:`, `git:`, `https:`) is not read.
- An agent cannot write `.pi/mcp.json`, `.pi/settings.json` and `.pi/extensions/`, nor the same files in `~/.pi/agent`, with `write`, `edit`, a shell command, or code that names the file (`node -e`, a script, a heredoc). These files decide what each later session loads.
- A file given as `@file` is checked as a read.

### Host files in a Docker container

`docker *` is allowed by default. GuardMe checks the host files that the text of a call names, so a container is no way to a file that the agent may not read itself. This covers `-v`, `--volume` and `--mount` of `docker run`, `docker create` and `docker compose run`, the `device` of a volume, and `docker cp`, also as `docker container …`.

- A mount only gives the container a folder. `docker run -v ~/.kube:/k …`, `-v /etc:/e:ro`, `-v /:/host` and a mount of the project run, also when the folder holds an `.env` file or a file under a path rule.
- A mount that names a protected file is refused (`-v ./.env:/x`, `-v ~/.kube/config:/c`), and so is a folder that holds only credentials (`-v ~/.ssh:/s`, `-v ~/.aws:/a`).
- A word of the container command that names a protected file below a mount is refused like the file itself: `docker run -v ~/.kube:/k alpine cat /k/config`, `docker run -v /:/host alpine cat /host/etc/shadow`.
- `--env-file .env` is refused like a read of `.env`.
- `docker cp` copies a folder with its files, so `docker cp ~/.kube c:/k` is refused like `cp -r ~/.kube out`. It writes its local destination, so `docker cp c:/x /etc/x` is refused like `cp x /etc/x`.
- A variable that the call or the environment sets is filled in. A path that GuardMe cannot read from the call runs unchecked: `-v "$DIR":/x`, `-v "$(mktemp -d)":/x`.

Not seen: a container command that reads a mounted folder without naming the file (`grep -r x /k`, `sh -c 'cd /k && cat config'`, `-w /k`), and `docker compose cp`. The values of the files under [Secret values in what a tool returns](#secret-values-in-what-a-tool-returns) are hidden in the result of such a call. The content of another file is not.

Not checked, because normal work needs it: what a Compose file mounts or sets, the Docker socket (Trivy, LocalStack and Testcontainers use it), `--privileged`, `--pid=host`, `--device` and `--cap-add`. A container with one of these can change every file of the machine. Who does not want that adds a `denyCommands` rule, such as `docker run*--privileged*`.

### Signals to Pi

`kill` and `pkill` are allowed by default, so that an agent can stop a server it started. A signal that would stop the session is refused. This covers the process of Pi and each process above it, such as an orchestrator that started Pi, the shell and the terminal. A signal to another Pi session on the same machine is refused too.

- `kill` with the id of such a process, its process group (`kill -- -PGID`), `$PPID`, or `-1` for every process.
- `kill` with an id that the same call gives in another way: a variable that the call sets once (`P=$PPID; kill $P`), a `for` list, `$(echo $PPID)`, a pid file (`kill $(cat server.pid)`, `kill $(<server.pid)`, `read p < server.pid; kill $p`), and what `pgrep`, `pidof`, `ps` or `lsof` finds (`kill $(pgrep -f vite)`, `kill $(lsof -t -i :3000)`). GuardMe does not run the command. It starts the system's own `pgrep`, `pidof`, `ps` or `lsof` with the same options, and reads a pid file of up to 4 KB that holds only numbers. It does not open an env file or a file that is named like a credential. `pgrep -f vite | xargs kill`, `lsof -ti :3000 | xargs kill -9` and `xargs kill < server.pid` are judged the same way: they run unless the list holds an id of Pi. `xargs` in front of `pkill`, `killall` or `env kill` asks once, because GuardMe does not read that list.
- `pkill` with a name or pattern that finds such a process. GuardMe asks `pgrep` with the same options. On macOS `pkill` leaves out the processes above it unless `-a` is given, so `pkill node` runs there. When this search fails, for example for an option that `pgrep` does not take, the call is refused. A user given as `$USER`, `$(whoami)` or `$UID` is read, and `pkill -F FILE` reads its file from the folder in which it runs.
- `killall` with the name of such a process.
- The same calls in a script that the command runs.
- A signal from code that the call carries or runs, in `node -e`, `python3 -c`, a heredoc or a script file: `process.kill(process.ppid)`, `os.kill(os.getppid(), 9)`, `os.killpg`, `Process.kill` in Ruby, `kill` in Perl and `posix_kill` in PHP, with the parent, with a literal id of such a process, or with `-1`. The parent counts only in code that the call starts itself. In code that a script or a package script starts, the parent is that script.

Another Pi session is a process that Node or Bun runs and that carries the title `pi` or `pi-rpc`, which Pi gives itself. A program that only has "pi" in its name, path or arguments does not count. A Pi that this session started can be stopped: one below this Pi in the process tree, and one that a finished command left in the background (`pi -p '…' &`).

`kill -0`, `kill -l`, `kill %1`, `kill $!` and a pid file of a server run. So does signal 0 from code, and code that ends its own child processes.

Not seen: an id that the call sets more than once or puts together (`ids="$a $b"`, `$((…))`, `${ids[0]}`), a list that goes through another program (`tr`, `cut`, `sed`) or into `while read a b`, an id that code computes or reads from a file (`os.kill(int(open("x.pid").read()), 9)`), a command that code puts together (`` execSync(`kill ${process.ppid}`) ``), a command that a terminal session runs (`tmux new -d 'kill 123'`), and a Pi that runs as one binary or inside another program.

### Keys typed into Pi

Only the user types into Pi. An agent whose Pi runs in tmux could type there too, and open `/guardme`. So GuardMe refuses for good:

- `tmux send-keys` and `tmux paste-buffer` into the pane in which Pi runs, whatever they type. GuardMe asks tmux which pane a target names, so `-t "$TMUX_PANE"`, `-t %3`, `-t main:0.0` and a call without `-t` all count.
- Keys that type `/guardme`, in every pane, also in pieces, in hexadecimal or as `/gu` with Tab.
- The same calls in a script or in code that the command runs (`python3 -c "subprocess.run(['tmux', 'send-keys', …])"`).

Work in other panes runs: `tmux new-session -d`, `tmux send-keys -t worker 'npm run dev' Enter`, `tmux split-window -h; tmux send-keys 'npm test' Enter`, `tmux capture-pane`.

Not seen: a target that only a value gives, such as `-t "$(cat pane.txt)"`, commands that tmux reads from a file or its input (`tmux source-file`, `tmux -C attach`), a text that a file brings into another pane (`tmux load-buffer`), code that puts the keys together, and another program that types into a terminal, such as `screen -X stuff`, `osascript` or the remote control of a terminal app.

### A listing of the environment

A command that lists the environment of the agent runs. GuardMe marks the call, and in its result it hides every value of the environment, not only the value of a variable that is named like a secret. So a secret under a plain name stays hidden too.

Counted as a listing:

- `env` and `printenv` without a name, also with `-0`, and `env NAME=value` without a command. `env -0` and `env NAME=value` match no built-in allow rule, so they still need a rule or an approval.
- A listing of the shell variables: `export`, `export -p`, a bare `set`, `declare`, `declare -p`, `declare -x`, `typeset`. `set $x`, `export $x` and `printenv $x` count, because they list every variable when `$x` is empty.
- A program that reads the environment: a jq filter with `env` or `$ENV`, an awk program with `ENVIRON`, `envsubst`, `docker compose config --environment`, `npm run env`, `yarn env`, and inline code with `process.env`, `os.environ`, `os.getenv`, Ruby `ENV`, Perl `%ENV`, or PHP `getenv()`, `$_ENV` and `$_SERVER`.
- A script file that prints the whole environment, such as one with `print(dict(os.environ))` or `console.log(process.env)`.
- Each of these inside another command: `bash -c 'env | sort'`, `echo "$(env)"`, `timeout 5 env`, `git rebase --exec env HEAD~1`.

`export NAME=value`, `set -e`, `set -- a b`, `declare -f` and `env NAME=value command` are no listings.

The other checks of a call stay as they are: inline code that also starts a refused command is refused.

In the result of a listing a value stays visible only when it cannot be a secret:

- It is shorter than 8 characters, or it only names another variable (`${NPM_TOKEN}`).
- It is a part of an alphabet text, such as `0123456789abcdef`. See "Left as they are" below.
- Its variable has a well-known name: `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `PWD`, `OLDPWD`, `TMPDIR`, `LANG`, `TERM`, `EDITOR`, `PAGER`, `TZ`, `HOSTNAME`, `CI`, `NODE_ENV` and similar.
- Its variable starts with `LC_`, `XDG_`, `PI_` or `GUARDME_`.
- Its variable ends with a plain word: `_DIR`, `_PATH`, `_FILE`, `_NAME`, `_ID`, `_HOST`, `_PORT`, `_REGION`, `_VERSION`, `_MODE`, `_TYPE`, `_FORMAT`, `_PREFIX`, `_DOMAIN` and similar.
- It is the path of a file or folder that exists, or a list of absolute paths with colons between them.

A name with a word for a secret (`KEY`, `TOKEN`, `AUTH`, `PASSWORD` and so on) never counts as plain, also not `AWS_ACCESS_KEY_ID` or `NEXT_PUBLIC_API_KEY`. Neither does an address (`_URL`, `_URI`, `_ENDPOINT`) or a header (`_HEADER`), because both can hold a token. A value with a password in an address (`user:password@host`) is hidden under any name.

Every other value is replaced with `[hidden by GuardMe: $NAME]`. The names of all variables stay visible:

```text
HOME=/Users/agent
NODE_ENV=development
HTTP_PROXY=[hidden by GuardMe: $HTTP_PROXY]
ACME_LICENSE=[hidden by GuardMe: $ACME_LICENSE]
API_TOKEN=[hidden by GuardMe: $API_TOKEN]
```

A listing that a command cuts short hides the part of a value that is left:

- Behind the name of its variable, from 4 characters on: `env | cut -c1-24` shows `API_TOKEN=[hidden by GuardMe: $API_TOKEN]`.
- Anywhere else, a part of 8 or more characters that holds a digit or both capital and small letters. The value must be one word of 16 or more characters. For an address this holds for its password.

A print of one named variable is no listing: `printenv HOME`, `echo "$HTTP_PROXY"`. It runs and shows the value, unless the variable is named like a secret. In that case the print is refused, see above. `declare -p NAME` is no listing either. It matches no built-in allow rule and needs a rule or an approval, as before.

Limits:

- The strict rule holds for the result of the call that lists. A listing that a call writes to a file (`env > vars.txt`) or to a terminal session (`tmux new -d env`) is hidden by name when a later call shows it.
- A program that reads the environment in a way GuardMe does not see is no listing. Its result is hidden by name, like the result of every other call.
- A policy file with a `denyCommands` rule for `env` or `printenv` still refuses them. The built-in rules no longer do.
- A part that is shorter than the lengths above stays visible, and so does a part of a value with spaces that stands without its name.
- A copy of a value that a command changes before it prints it is not found, see the limits below.

### Secret values in what a tool returns

The refusals above stop a command before it runs. They cannot name every program that prints a value. So GuardMe also checks what each tool returns. Before a result is stored and sent to the model, the value of each secret variable is replaced with `[hidden by GuardMe: $NAME]`, and each secret value of an env file of the project with `[hidden by GuardMe: NAME in FILE]`.

- This holds for every tool: `bash`, `read`, `grep`, and the tools of other extensions. The text, the structured content and the details of a result are checked.
- The variables are the same as for a print: set for the agent, and named like a secret or listed in `GUARDME_SECRET_VARIABLES`.
- The env files are `.env` and `.env.*` in the folder of the session, below it, and above it up to the top of its git repository. These are files that the path rules protect. GuardMe reads them itself before each result, so a changed or a new file counts at once. The values stay in memory. A key counts like a variable with the same name: `API_TOKEN=…` is hidden, `PORT=3000` and `API_URL=…` are not.
- The token files of npm, netrc and PyPI count the same way, in those folders and in the home folder: `_authToken`, `_auth` and `_password` in `.npmrc`, the word behind `password` or `account` in `.netrc`, and `password` in `.pypirc`. The marker names the file, such as `[hidden by GuardMe: _authToken in ~/.npmrc]`.
- The `.envrc` of direnv counts like an env file, in those folders and in the home folder. No path rule protects it, so an agent can still read and change it. A value that is only a command, such as `$(pass show deploy/token)`, is no secret.
- This covers code that reads an env file under a name it puts together, which no path rule can see. `python3 -c "print(open('.e'+'nv').read())"` runs, and the model gets `API_TOKEN=[hidden by GuardMe: API_TOKEN in .env]`.
- A value is found as it is, in JSON, in an address (`%2F`) and as base64, also inside a longer encoded text such as `env | base64` or an `Authorization: Basic` header. It is also found as a shell prints it: between double quotes with `\$`, `` \` ``, `\"` and `\\` (`export -p`, `declare -p`), between single quotes (`set`, a trace), and as `$'…'`. For an address with a password (`postgres://user:PASSWORD@host/db`) the password is found on its own, also when the address names several hosts (`mongodb://user:PASSWORD@one,two/db`). For a value of several lines, such as a private key, each line is found.
- No command is refused for this, and no person is asked. `basename "$API_TOKEN"`, `git log --format="$API_TOKEN"`, `make -p`, `cmake -E environment`, a copy of `env` under another name and a script that prints the variable all run. Their output shows the marker in place of the value.

The key files and credential stores of the home folder count too. GuardMe reads them itself before each result, keeps their values in memory and writes them nowhere. It reads:

- Pi: `auth.json`, `mcp-auth.json`, `mcp.json`, `models.json` and `litellm.json` in `~/.pi/agent`, the same files in a folder that `PI_CODING_AGENT_DIR` names, and `.pi/mcp.json` of the project.
- SSH: each file directly in `~/.ssh` that holds a private key. Public keys (`*.pub`), `known_hosts`, `authorized_keys` and `config` are passed over.
- Cloud: `~/.aws/credentials`, the `.json` files in `~/.aws/sso/cache` and `~/.aws/cli/cache`, `~/.config/gcloud/application_default_credentials.json`, `~/.azure/msal_token_cache.json`, `~/.config/doctl/config.yaml`, `~/.fly/config.yml`, `~/.boto`, `~/.s3cfg` and `~/.config/rclone/rclone.conf`.
- git and registries: `~/.config/gh/hosts.yml`, `~/.git-credentials`, `~/.config/git/credentials`, `~/.docker/config.json`, `~/.config/helm/registry/config.json`, `~/.cargo/credentials.toml`, `~/.cargo/credentials`, `~/.gradle/gradle.properties` and `~/.m2/settings.xml`.
- Clusters and infrastructure: `~/.kube/config`, `~/.terraform.d/credentials.tfrc.json`, `~/.terraformrc`, `~/.pulumi/credentials.json`, `~/.vault-token` and `~/.my.cnf`.
- Other assistants: `~/.codex/auth.json` and `~/.claude.json`.
- A file that a policy file names in full under `zeroAccessPaths` or `protectedCredentialPaths`, such as `~/.pi/agent/mission.env`. A rule with a pattern (`~/keys/**`) names no single file and is not read.

What counts as a secret in such a file:

- A private key between its `-----BEGIN … PRIVATE KEY-----` lines, as a whole and line by line. The marker is `[hidden by GuardMe: private-key in ~/.ssh/id_ed25519]`.
- In JSON, a text under a key that is named like a secret: `key`, `apiKey`, `access_token`, `refresh`, `clientSecret`, `password`, `auth`, `Authorization` and similar, in each spelling (`apiKey`, `api_key`, `API-KEY`). The marker names the key: `[hidden by GuardMe: key in ~/.pi/agent/auth.json]`.
- In a file of `key = value` or `key: value` lines, the value of such a key: `aws_secret_access_key`, `oauth_token`, `token`, `client-key-data`.
- An address with a password (`https://user:PASSWORD@host`), as in `~/.git-credentials`.
- A file that holds one token and nothing else, such as `~/.vault-token`.
- For a value such as `Bearer TOKEN`, the token on its own too.
- A key listed in `GUARDME_SECRET_VARIABLES`, whatever its name.

What stays visible in such a file:

- A key that names no secret: `accountId`, `client_email`, `aws_access_key_id`, `token_type`, `expires`, `maxTokensField`.
- A value written like the name of a variable (`OPENROUTER_API_KEY`), and a `key` of Pi that starts with `!` and is a command.
- Under the bare keys `key`, `auth`, `pass`, `access` and `refresh`, a value that is not one word of 16 or more characters with a digit. So a setting such as `"key": "editor.fontSize"` stays.
- What stays for every value, see below: fewer than 8 characters, a short word, a part of an alphabet text, a path that exists, `${NAME}`.

A private key is hidden in every result, whatever file or program it comes from: `cat server.key`, `cat ~/other/deploy.pem`, `git show HEAD:server.key`, `jq . service-account.json`. GuardMe finds it by its `-----BEGIN … PRIVATE KEY-----` and `-----END … PRIVATE KEY-----` lines, also with line numbers or file names before each line (`cat -n`, `grep -n`), in JSON, on one line with `\n`, as base64 (`tls.key` of a Kubernetes secret, `client-key-data` of a kubeconfig), and when only the start or the end of the key shows (`head -3 server.key`). The marker is `[hidden by GuardMe: private-key]`. The two lines without a key between them stay visible, as in documentation, and so do a public key and a certificate.

The key and login files of the project count too, so a line from the middle of a key is hidden as well (`sed -n 3p server.key`). GuardMe reads these files in the folder of the session, below it, and above it up to the top of its git repository, and judges them like the stores of the home folder:

- `*.pem`, `*.key`, `*.p8`, `*.pk8`, `id_rsa`, `id_dsa`, `id_ecdsa` and `id_ed25519`, also with an ending. The `config/master.key` of Rails is a file that holds one token.
- `service-account.json`, `*-adminsdk-*.json`, `credentials.json` and `client_secret.json`, also with more words in the name.
- `secrets.json`, `secrets.yaml`, `secrets.yml` and `secrets.toml`.

No path rule protects `*.pem`, `*.key` and `service-account.json`. An agent can read them, and their secret values are hidden: `[hidden by GuardMe: private-key in server.key]`. To refuse the read as well, add `denyPaths` rules for them.

The config files of the project count too, in the same folders. An agent can read them, and a value under a secret name such as `apiKey`, `token`, `clientSecret` or `password` is hidden: `[hidden by GuardMe: apiKey in config.json]`. What counts as a config file:

- `*.json`, `*.jsonc`, `*.json5`, `*.yaml`, `*.yml`, `*.toml`, `*.ini`, `*.cfg`, `*.conf`, `*.config`, `*.properties`, `*.props`, `*.tfvars`, `*.xml` and `*.plist`. The lock files of npm, pnpm, Composer and NuGet, `tsconfig.json`, `jsconfig.json`, `*.schema.json`, `*.map.json` and `*.min.json` are not read.
- A JavaScript, TypeScript, Python, Ruby or PHP file whose name ends in `config`, `settings`, `constants`, `env` or `environment`, such as `src/config.ts`, `settings.py`, `wp-config.php` and `environment.prod.ts`. Only a name with a text between quotes counts there.
- In each of them, the password of an address (`amqp://user:PASSWORD@host`), the token behind `Bearer` or `Basic`, and a private key.

A plain value under such a name stays visible: a text with spaces or only words (`"resetPassword": "Reset your password"`), a path, a host with a port, an address without a password, `${NAME}`, `{{ name }}`, `process.env.NAME`, and a placeholder such as `your-key` or `changeme-123`. So does a value that an example file of the project holds too (`config.example.json`, `settings.sample.yaml`, `config.json.dist`). In a folder for tests, fixtures, mocks, examples or docs only a value that looks random is hidden, so `Password123!` in `test/fixtures/users.json` stays. A name listed in `GUARDME_SECRET_VARIABLES` is hidden all the same.

An API key with a known form is hidden in every result, whatever file or program it comes from: `cat src/client.ts`, `git log -p`, `grep -rn token .`. GuardMe finds it by the start that its service gives it, and the marker names the kind: `[hidden by GuardMe: github-token]`. Known are the keys of GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), GitLab (`glpat-`), npm (`npm_`), PyPI (`pypi-`), Docker (`dckr_pat_`), Slack (`xoxb-`, `xapp-` and the address of a webhook), Stripe (`sk_live_`, `rk_live_`, `whsec_`), Google (`AIza`, `GOCSPX-`), Anthropic (`sk-ant-`), OpenAI and services with the same form (`sk-`), Hugging Face (`hf_`), SendGrid (`SG.`), DigitalOcean (`dop_v1_`), Shopify (`shpat_`) and Vault (`hvs.`). A placeholder (`ghp_xxxx…`, `sk-your-key`), the test keys of Stripe, the id of an AWS key (`AKIA…`) and a JWT stay visible.

The local state files of Terraform and OpenTofu count as well: `*.tfstate` and its backups in the folder of the session, below it, and above it up to the top of its git repository. An agent can read them, and the secret values in them are hidden: `[hidden by GuardMe: password in infra/terraform.tfstate]`. The value is hidden in every result, so also where `terraform show`, `terraform state show` or `terraform output` prints a value that the provider does not mark as sensitive. What counts there:

- An attribute that the state lists as sensitive, and an output with `sensitive = true`. In a map, a list or a block each text counts, except a short name in small letters such as `eu-central-1` and a host name without a login, because these stand in many results.
- A text under a name that is a secret name, such as `password`, `secret`, `api_key` or `auth_token`, also in a JSON text and in a list of `name` and `value`. A name that is secret only for the word `key` counts when its value looks random, because `hash_key` and `s3_key` name plain values. The variables of a function or container count like variables. A reference stays visible: small words with a sign between them (`secret = "orders-db-password"`), the same in capitals (`ALLOW_USER_SRP_AUTH`), words with spaces, an IP address or range, a number, a time, a duration, a resource id of Azure or Google and a reference to a key vault of Azure. This exception does not hold under a name that ends in a secret word, such as `db_password`, `auth_token`, `client_secret` or `FLASK_SECRET_KEY`, also with an ending such as `_prod`. A bare `secret`, `existing_secret` and `tls_secret` mostly name a secret and do not hold it, so there it does. An address such as `private_ip` or `private_subnets` is no secret.
- The `result` of `random_password` and the `value` of an `aws_ssm_parameter` of type `SecureString`.
- A private key.
- The credentials of a backend, which `terraform init` writes into `.terraform/terraform.tfstate`: a value under a secret name, and an address with a password.

An address that starts with `arn:`, the condition key of a policy (`token.actions.githubusercontent.com:aud`) and a fingerprint stay visible. A policy or another JSON text that the state marks as sensitive is hidden as a whole, not line by line. A state in a remote backend is not read. The output of Terraform is read instead:

The result of `terraform`, `tofu` and `terragrunt` with `show`, `state show`, `state pull`, `plan`, `apply`, `destroy`, `refresh`, `output` or `console` is checked for values under a secret name, by the same rule. The marker names the command: `[hidden by GuardMe: password in terraform-plan]`, `[hidden by GuardMe: password in terragrunt-state-show]`. What is read there:

- `name = "value"` and `"name" = "value"`, both sides of a change (`"old" -> "new"`), the texts of a list, a heredoc as a whole, and the content of `jsonencode(…)`.
- Lines of shell and YAML inside a heredoc (`export DB_PASSWORD=…`, `rootPassword: …`), and a `value` that stands beside a secret `name` or `key`.
- A private key, and an address with a password, under any name.
- JSON: by name, and what `sensitive_values`, `before_sensitive` and `after_sensitive` mark.

A value found in this way is hidden at each place of the same result. This holds behind `-chdir=DIR`, `cd DIR &&` and a pipe, for `terragrunt run -- show` and `run --all plan`, for an image such as `hashicorp/terraform:1.9`, and for a script or a package script that starts the command. No command is refused or changed for it.

A value that a call prints without its name is found by the name in the call: `terraform output -raw db_password`, `terraform output db_password`, `terraform output -json | jq -r .db_password.value`, `terraform state pull | jq -r …` and `echo 'nonsensitive(var.db_password)' | terraform console`. It is hidden when the name is a secret name, or when a `.tf` file in the folder of the call marks that output or variable as `sensitive = true`: `[hidden by GuardMe: db_password in terraform-output]`. Other outputs stay visible.

The result of `docker compose config` is read by the same rule. The settings stay visible, and a value under a secret name is hidden: `[hidden by GuardMe: POSTGRES_PASSWORD in compose-config]`.

In all these results `(sensitive value)`, `(known after apply)`, `null`, numbers, ARNs, ids and resource addresses stay as they are.

This covers code that reads a store under a name it puts together. `node -e "console.log(fs.readFileSync(os.homedir() + '/.s' + 'sh/id_ed25519', 'utf8'))"` runs, and the model gets `[hidden by GuardMe: private-key in ~/.ssh/id_ed25519]`. The path rules still refuse a command that names a protected file. The two `mcp.json` files stay readable, with their secret values hidden.

A marker shows a name and a file path in letters, digits and `._~/@:+-` only. Every other character shows as `?`, so a name in a file of a project cannot put a sentence into a result.

Left as they are, because they are no secret or would hide ordinary text:

- A value shorter than 8 characters.
- A word of letters shorter than 16 characters, such as `postgres` or `changeme`. A variable listed in `GUARDME_SECRET_VARIABLES` is hidden from 8 characters on, whatever it holds.
- A part of an alphabet text: letters or digits in their order, as base64, base62, base36, base32 and hex spell their alphabet. Examples are `12345678`, `0123456789abcdef` and `ABCDEFGHIJKLMNOPQRSTUVWX`. Such a value is a placeholder. Code that encodes holds the same text, so hiding it would replace that text in every result. `9876543210` and `abcd1234efgh5678` are no part of such a text and are hidden. A variable or key listed in `GUARDME_SECRET_VARIABLES` is hidden all the same.
- A value that is the path of a file that exists, such as `GOOGLE_APPLICATION_CREDENTIALS=/path/key.json`. In an env file the path may start at the folder of that file.
- A value that only names another variable, such as `${NPM_TOKEN}` or `$NPM_TOKEN`.
- A value of an env file that a template file of the project holds too (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`), such as a placeholder. The template is public. A key listed in `GUARDME_SECRET_VARIABLES` is hidden all the same.

A hidden value is hidden wherever it appears, also in a source file that holds the same text.

An agent that reads such a file sees the marker and could write it back over the real value. GuardMe refuses a `write`, an `edit` or a shell command that holds a marker and writes to a file of up to 256 KB in which this marker stands for a real value. The reason says to change the other lines with `edit`. A new file, and a file that only mentions a marker, can be written. A program that puts the text into the file itself (`python3 -c`, a script) is not checked for this.

Not covered:

- A value that a command changes before it prints it, in a way not named above: reversed, as hex, split over lines, or encrypted.
- The output that Pi shows while a command still runs. A person sees it on screen, and a program that drives Pi over RPC gets it as `tool_execution_update`. The result that follows is checked.
- The output of a command that a person types with `!`.
- A secret in another place than the environment of the agent and the files named above, when it has no known form, such as a password in the source file `src/client.ts` or in a document. In a config file: a password with spaces or of words only, and a YAML text that starts on the line below its name (`>-`, `|`). A path rule can protect such a file.
- A store that is no text (a keychain, a browser profile, `~/.gnupg`), a store in another format (`~/.pgpass`), a shell history, and an env file above the top of the repository. The path rules protect the credential stores and env files among them.
- A line from the middle of a private key that lies outside the project and outside `~/.ssh`, when its first and last line do not show, and a key in a binary format (`*.p12`, `*.jks`, DER).
- An env file, a token file, a key, login or config file or the `.pi/mcp.json` of the project of more than 256 KB, a store of the home folder, a state file of Terraform or a file that a policy file names of more than 4 MB, more than 64 env files, more than 64 key and login files and more than 512 config files of the project, more than 128 state files, more than 8,192 secret values in one state file, more than 32 files of one store folder, and a file that lies deeper than the first 2,000 folders of the project. The folders `node_modules`, `.git` and build output are passed over.
- In the output of Terraform: a secret under a name that is not a secret name (`command = "mysql --password=…"`), a value inside a map whose name alone is secret (`secrets = { db = "…" }`), a value that a filter prints without its name when the call does not hold the name either, and a plan that one call writes to a file and a later call shows.
- A value of a store that a program decodes before it prints it, such as the password inside the `auth` text of `~/.docker/config.json`.
- A secret under a key that is not named like one and is not listed in `GUARDME_SECRET_VARIABLES`. For a variable of the agent, the result of [a listing of the environment](#a-listing-of-the-environment) is the exception.
- A value that a command sends somewhere else, such as over the network.

When GuardMe is switched off, results are not changed. When GuardMe cannot check a result, the result and its details are replaced by a notice and marked as an error.

### Files that find hands to a command

`find … -exec` and `find … | xargs` give a command its file names at run time. When the command only reads, GuardMe lists the files itself while it checks the call and judges each one like a typed name. The call then runs as typed, with no question:

- `find src -name '*.ts' | xargs wc -l`
- `find docs -type f -exec grep -n TODO {} +`
- `find src tests -type f \( -name '*.ts' -o -name '*.json' \) -print0 | xargs -0 wc -l | sort -n | tail -3`

One protected file in the list refuses the call, and the reason names that file. For `grep`, `rg` and `wc` a file with a secret name, such as `.env`, does not stop the call, as it does not stop a search of the folder. A file under `zeroAccessPaths` does. Leave its folder out (`-not -path './vault/*'`) or search with `rg`.

GuardMe lists the files only when all of this holds:

- `find` names folders inside the project, and its tests are `-name`, `-iname`, `-path`, `-ipath`, `-type`, `-maxdepth`, `-mindepth`, `-size`, `-newer`, `-mmin -N`, `-mtime -N`, `-empty`, `-prune`, `-print` and `-print0`, with `!`, `-not`, `-a`, `-o` and brackets.
- The command that gets the names is `cat`, `head`, `tail`, `wc`, `grep`, `rg`, `ls`, `sed` without `-i`, `stat`, `file`, `basename`, `dirname`, `du`, `nl` or a checksum tool.
- Between `find` and `xargs` stand only `sort`, `uniq`, `head`, `tail` and `grep` with `-E`, `-F`, `-i`, `-v`, `-w` or `-x`. `xargs` takes `-0`, `-r`, `-n` and `-P`, and reads the names from the pipe. With another input, as in `find src | xargs cat < list.txt`, GuardMe asks once.
- Every other command of the call only reads or prints, so no file can appear between the check and the run. A call with `cd`, `npm`, `awk`, a script, `cp`, `mv`, `ln` or another program follows the rule below, and so does an option that starts a program (`rg --pre`).
- A file name with a space or another special character goes through `-print0 | xargs -0` or `-exec`.
- The list holds no more than 512 files, and the first `find` on `PATH` is the one of the system.
- Nothing else in the call needs an approval. When something does, GuardMe asks as described below, so the files are checked again after the answer.

`wc` also runs when GuardMe cannot list the files, because it prints only counts and names: `find src docs -name '*.ts' -exec wc -l {} + | awk '$1 > 900'`, `git ls-files | xargs wc -l`. The names must come from `find`, `git ls-files`, `git diff --name-only`, `rg --files`, `rg -l`, `grep -l` or `ls`, with only the filters named above between them and `xargs`. A list from another source asks once (`cat list.txt | xargs wc -l`, `git ls-files | xargs wc -l < list.txt`), because GNU `wc --files0-from=FILE` prints the text of a file.

GuardMe does not see which files such a `wc` call counts, so a file under `zeroAccessPaths` inside a listed folder does not stop it. A protected folder or file that the call names stays refused: `find vault -type f | xargs wc -l`.

Every other call of this kind asks once: `cat list.txt | xargs cat`, `find docs -name '*.md' | xargs mv -t out`, `ls src | xargs echo`. GuardMe lists the files itself when the call is a single `find` on one folder in the project, or `git ls-files`, and passes plain names to `cat`, `head`, `tail`, `ls`, `sha256sum`, `md5sum` or `grep` (or to `rm` with `-exec`). It then checks each file and runs the command on the listed names. Any other approved call runs as typed, and GuardMe does not see which files it reaches. A protected file or a refused command that the call names stays refused: `find . -name '.env' | xargs cat`, `ls | xargs sudo ls`.

### Text commands inside a command substitution

A command inside `$(…)` or backticks whose argument is a variable asks once, because GuardMe cannot tell which file it reaches: `x=$(cat "$f")`. A command that only handles text does not: `$(basename "$f")`, `$(dirname "$f")`, `$(echo "$x")`, `$(printf '%s' "$x")`, `$(command -v "$tool")`, `$(type "$tool")` and `$(which "$tool")` run. What such a command prints is still an unknown value, so `cat "$(echo "$f")"` is judged like `cat "$f"`. Behind a wrapper (`nice basename "$f"`) and inside a nested shell GuardMe asks once for these too.

### Commands handed to another program

Some calls hand a command or a program to another program to run. GuardMe reads that text and judges it like a typed command:

- git: `git rebase --exec 'CMD'`, `git bisect run CMD`, `git submodule foreach 'CMD'`, an alias (`git -c alias.x='!CMD'`), `git difftool --extcmd`, `git grep -O`, `--upload-pack`, `--receive-pack`, a transport `ext::CMD`, and a setting that names a program: `core.pager`, `core.editor`, `core.sshCommand`, `core.fsmonitor`, `diff.external`, `diff.<name>.textconv`, `merge.<name>.driver`, `filter.<name>.clean`, `pager.<command>`, `gpg.program` and the like. The setting counts with `-c`, with `git config`, and with `GIT_CONFIG_KEY_0` and `GIT_CONFIG_VALUE_0`.
- A variable that names a program: `PAGER`, `GIT_PAGER`, `MANPAGER`, `BAT_PAGER`, `EDITOR`, `VISUAL`, `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `GIT_EXTERNAL_DIFF`, `GIT_SSH_COMMAND`, `GIT_SSH`, `GIT_ASKPASS`, `SSH_ASKPASS`, `GIT_PROXY_COMMAND`, `RSYNC_RSH`, `KUBE_EDITOR`, `LESSOPEN`, `LESSCLOSE` and `npm_config_script_shell`. It counts before a command, with `export`, and set on its own (`PAGER=./x.sh; git -p log`).
- An option that names a program: `tar --to-command`, `tar --use-compress-program` and `-I`, `rsync -e`, `zip -TT`, `rg --pre`, `sort --compress-program`, `fd -x` and `-X`, `nodemon --exec`, `bat --pager`, `wget --use-askpass`, `npm --script-shell` and `make SHELL=`.
- A command inside a program text: `awk 'BEGIN { system("CMD") }'` (see [awk programs](#awk-programs)), `sed '1e CMD'`, `sqlite3 db '.shell CMD'`, `psql -c '\! CMD'`, `mysql -e 'system CMD'` and `gh alias set x '!CMD'`.
- tmux: the command of `new-session`, `new-window`, `split-window`, `respawn-pane`, `display-popup`, `run-shell`, `pipe-pane` and `if-shell`, and the text of `send-keys`. The command starts at the first word that is no option of tmux, so `tmux new -d sh -c 'CMD'` is read whole.

For such a command:

- A deny rule, a hard refusal and the forms above hold. `git rebase --exec 'sudo ls'` is refused like `sudo ls`.
- The files it names go through the path rules: `tmux new -d 'echo x > ~/.bashrc'` and `git rebase --exec 'cp x .pi/guardme.yaml'` are refused. A `denyPaths` or `readOnlyPaths` rule holds for the commands GuardMe knows to read or change files: `tmux new -d 'cat closed/one.txt'` is refused, and `tmux new -d 'sort closed/one.txt'` runs.
- A script or code that it runs is inspected like one the call runs itself. `PAGER=./x.sh git log`, `git rebase --exec ./x.sh HEAD~1`, `git -c core.fsmonitor=./x.sh status`, `rg --pre ./x.sh TEXT docs` and `tmux new -d 'python3 x.py'` are judged like `./x.sh` and `python3 x.py`. This holds inside a shell script and inline code too.
- An allow rule is not needed for it, and what would only ask does not ask: `git rebase --exec 'npm test'`, `git rebase --exec 'git push --force'` and `tmux new -d 'unknown-tool'` run.

What GuardMe cannot read runs without a question:

- A program that only a value names: `PAGER="$X" git log`, `git -c core.pager="$P" log`. When the call sets that value itself, a refusal holds: `X='sudo ls'; PAGER="$X" git log`.
- A shell or an interpreter without a program text, which runs what the other program feeds it: `PAGER=sh git log`, `GIT_EXTERNAL_DIFF=python3 git diff`, `tar --to-command=sh -xf a.tar`.
- A text that is no shell command GuardMe can read, and code with a value of the shell: `tmux new -d -- node -e 'CODE' "$dir/out.json"`.
- Settings or helper programs that git gets from another place: `-c include.path=FILE`, `git config include.path FILE`, `GIT_CONFIG_GLOBAL=FILE`, `GIT_CONFIG=FILE`, `--config-env`, a changed `HOME` or `XDG_CONFIG_HOME` before git, `--exec-path=DIR`, `GIT_EXEC_PATH`, and `--template=DIR` of `git init` and `git clone`.
- The files that `fd -x` and `fd -X` hand to a command at run time. The folders and files that the call names are judged: `fd . closed -x cat` is refused.

GuardMe still hides the secret values in what such a call returns. A script file that is not there when the call starts asks once: `PAGER=./missing.sh git log`. It runs when an earlier command of the call can build it: `tmux new -d 'npm run build && node dist/server.js'`, `npm run build && tmux new -d 'node dist/server.js'`.

Not followed: a file name that only a value of the shell gives (`tmux new -d "cmd > $LOG"`), a program named in a settings file that the call does not point to (the config of a repository reached with `git -C`, a tmux config, an npm config file), a command typed into a program that runs in a tmux window, and a program that a container or a build tool starts. A handed command inside a script file is read too: see [Scripts that a script starts](#scripts-that-a-script-starts).

Inline code (`node -e`, `python3 -c`, `ruby -e`, `perl -e`, `php -r`) gets the checks of a script file: a command it starts that is refused for good when typed is refused, and a write or delete of an absolute path, a home path, GuardMe's own files, or the hooks and settings of git (`.git/hooks/*`, `.git/config`) goes through the path rules. `node -e "require('child_process').execSync('sudo ls')"` is refused, and `node -e "require('child_process').execSync('git status')"` runs. A command that would only ask (`os.system('git push --force')`) and a command that the code computes (`subprocess.run(sys.argv[1:])`) run. Code that removes a whole folder (`shutil.rmtree('src')`, `rmSync` with `recursive`) needs an approval. A relative name that the code opens itself is not checked against your path rules (`open('docs/a.md','w')`).

Code that names a secret file is judged by what it does with the name, in inline code and in a heredoc. A read is refused: `open('.env')`. A comparison or a text runs: `'.env' in names`, `print('.env')`. When the use is not clear, GuardMe asks once: `x='.env'; load(x)`. The name of a cloud CLI counts only where the code starts it, so `print('aws s3 ls')` runs.

GuardMe reads the text of the call. It follows a secret variable into a copy that the call makes (see [Commands that show secrets or need a person](#commands-that-show-secrets-or-need-a-person)). It does not follow a value into a file (`echo "$API_TOKEN" > t.txt` and a later `cat t.txt`), into the argument of a function or a program (`sh -c 'echo $0' "$API_TOKEN"`), or into a command that a program builds.

### sed scripts

A sed script can do more than change text, so GuardMe reads it:

- `w FILE`, `W FILE` and the `w` flag of `s` write a file, and `r FILE` and `R FILE` read one. Each file goes through the path rules with that action: `sed -n 'w .pi/guardme.yaml' x`, `sed -n 'w /etc/x' x` and `sed 'r closed/one.txt' x` are refused.
- `e COMMAND` runs a command, which is judged like one handed to another program: `sed '1e sudo ls' x` is refused.
- `e` without a command and the `e` flag of `s` run the text sed just read. That text is not in the call, so GuardMe cannot judge it, and the call runs.
- A script file (`sed -f FILE`) is read before it runs, with the same checks.
- A script that GuardMe cannot read to its end runs: a script that is only a value (`sed -n "$script" x`), a script file that is not there, or a script with a command sed does not have.
- With `--sandbox`, GNU sed refuses `e`, `r` and `w` itself.

The scripts agents write every day run as before: `sed -n '1,20p'`, `sed 's/a/b/g'`, `sed -i 's/a/b/' file`, `sed '/^$/d'`, `sed ':a;N;$!ba;s/\n/ /g'`. `sed --in-place` counts as `sed -i`.

### awk programs

An awk program can run commands and open files, so GuardMe reads it:

- `system("CMD")`, `"CMD" | getline` and `print … | "CMD"` run a command, which is judged like one handed to another program: `awk 'BEGIN { system("sudo ls") }'` is refused, and a script it runs is inspected.
- `getline < "FILE"` reads a file, and `print > "FILE"` and `printf … >> "FILE"` write one. Each file goes through the path rules with that action: `awk 'BEGIN { getline x < "closed/one.txt" }'` is refused under `denyPaths: closed/**`.
- Texts that stand next to each other count as one text. `getline line < (".e" "nv")` is a read of `.env`, and `system("./a" ".sh")` runs `./a.sh`.
- A program file (`awk -f FILE`) and an included file (`@include "FILE"`) are read before they run, with the same checks.
- A program with `ENVIRON` counts as [a listing of the environment](#a-listing-of-the-environment).

What GuardMe cannot read runs without a question:

- A command or a file name that the program puts together from values: `system(cmd)`, `print > FILENAME ".bak"`, `print $1 > $2`, `getline line < file`.
- A change of its own list of input files: an assignment to `ARGV` or `ARGC`.
- Code from another place (`@load`, `-l`, `-i`, a missing `-f` file), a function called by a computed name (`@name(…)`), a file that an option writes (`-d`, `-o`, `-p`), and a shell that gets the text (`print | "sh"`).
- A value of the shell inside the program: `awk "/$pattern/ { print }"`.

The programs agents write every day run as before: `awk '{ print $1 }'`, `awk -F: '$3 > 100 { print $1 }'`, `awk '/a|b/ { n++ } END { print n }'`, `awk '{ print $1 | "sort -u" }'`, `awk 'NR == FNR { seen[$1]; next } $1 in seen' a b`.

### Scripts that a script starts

GuardMe inspects a script file before it runs: a shell script (`./x.sh`, `sh x.sh`), a code file (`python3 x.py`, `node x.js`, `npx tsx x.ts`, a file that starts with `#!/usr/bin/env python3`), an awk or sed file (`awk -f x.awk`, `sed -f x.sed`) and a package script (`npm run x`). A script that such a file starts gets the same inspection:

- A shell script that starts code. `sh run.sh` with a line `python3 x.py`, `node x.js`, `awk -f x.awk`, `sed -f x.sed`, `npm run x` or `node -e 'CODE'` opens that code. The place of the line makes no difference: behind `NAME=value`, inside `if`, a function, `{ … }`, `( … )` or a heredoc for a shell, behind `cd FOLDER`, or handed to another program (`PAGER='python3 x.py' git log`).
- A code file that starts a script. `python3 a.py` opens `b.py` when `a.py` holds `subprocess.run(["python3", "b.py"])`. The same goes for a shell script, an awk or sed file and a package script that the code starts, at any depth.
- A code file that the call names is judged in full. `sudo`, a write outside the project, a credential store and what your rules deny are refused. A dangerous or unknown command needs an approval. Code that decodes data and runs it, and code that reads `.env` directly (`readFileSync(".env")`), need a person and are refused in `agent` mode. A command that the code computes runs, and a delete inside a string does not count.
- A name of a secret file below a folder that the code does not show (`join(root, ".env")`), and one inside a string of code, such as test data, ask once. There is one question for the whole run.
- A code file that another script starts stops the call only for a clear danger: a command that is refused for good, such as `sudo`, or one that your rules deny. A question about it would stop ordinary builds. When it reads `.env` or a key file, the call runs and the values are hidden in the result.
- For a file that GuardMe cannot open (over 256 KB, binary) it asks once when the call names it. The file is passed over when a script starts it or the call builds it first. A script that starts more than 15 other shell scripts asks once too. Of the code files that a script starts, the first 500 are opened.
- A call that names a file that is not there asks once: `node dist/cli.js`. It runs without a question when an earlier command of the call can build the file: `npm run build && node dist/cli.js`, `make && ./out/app`, `cargo build && ./target/debug/app`, `python3 make.py && python3 made.py`, `npm ci && ./node_modules/.bin/tsc -p .`. The same goes for a file from an earlier build that GuardMe cannot open (over 256 KB, binary). Such a command is a package manager, a build tool, a compiler, or a script file that the call runs. `git clone`, an unpacked archive and inline code do not count: `git clone URL && sh a/install.sh` asks once. Run the script in the next call, where GuardMe reads it.
- A download of a new file that the same call runs asks once: `curl -o n.sh URL && sh n.sh`. Download the file in one call and run it in the next, where GuardMe reads it.
- A file that the same call writes and then runs is judged by the text in the call: `echo 'sudo ls' > n.sh && sh n.sh` is refused, and `echo 'ls' > n.sh && sh n.sh`, `printf '…' > x.py && python3 x.py` and `cat > x.js <<'EOF' … EOF` followed by `node x.js` run. When the call does not show the new text of a shell script or a program, the call needs an approval: `sed -i … run.sh && ./run.sh`, `cp a.sh b.sh && sh b.sh`, `echo '…' | tee n.sh && sh n.sh`. For a code file, an awk or sed file and `package.json` it runs: `sed -i … x.py && python3 x.py`.

Each file is inspected once per call, so scripts that start each other end.

Not followed:

- A file that a package script starts. `npm run build` with `"build": "./build.sh"`, and `npm test` with `"test": "node --test test/*.test.mjs"`, are judged by the line in `package.json`. The files that line starts are not opened.
- A file that is not there when the call starts, because an earlier command builds it: `npm run build && node dist/cli.js`, also as two lines of one script. GuardMe does not see what the build writes. In a script, a missing code file is passed over without a build too.
- A file that is there and that a program GuardMe does not read changes before the call starts it, such as `dist/cli.js` from an earlier build in `npm run build && node dist/cli.js`. GuardMe reads the file as it is before the call.
- A file whose name the script puts together. A shell script with such a line (`python3 "$1"`) asks once.
- `python3 -m MODULE`, and `node --run NAME` behind `NAME=value` or inside `if` in a shell script.

### Archives and folders taken whole

A command that unpacks an archive or takes a whole folder reaches files that its words do not name. GuardMe finds these files before the command runs and judges each one.

Folders. `cp -r`, `rsync -a`, `mv`, `rm -r`, `tar -c` and `zip -r` reach every file in the folders they name:

- A rule for a place holds for a copy and an archive, because the file would land outside the rule. With `denyPaths: src/private/**`, GuardMe refuses `cp -r src out`, `rsync -a src/ out/`, `tar -cf a.tar src` and `zip -r a.zip src`.
- A rule for a name anywhere (`**/.env`, `**/*.pem`) and the names of secret files do not stop a copy or an archive of a folder that holds such a file: `cp -r pkg out/pkg`, `tar -czf a.tgz .` and `zip -r a.zip pkg` run when `pkg/.env` exists. The file keeps its name, so `cat out/pkg/.env` is refused as before. A file that the call names is refused (`tar -cf a.tar pkg/.env`), and so is a move or a removal (`mv pkg old`, `rm -rf pkg`), because the file leaves its place. The removal of `node_modules` in the project, or of a folder in it, runs also when a package holds such a file.
- A copy of the project folder itself (`cp -R . /tmp/copy`, `rsync -a ./ out/`) is judged only by the rules for a fixed place: an absolute path or a `~/` path. A rule of the project covers its own folder and files, not the project folder. A link in the project to such a place still refuses the copy when the tool follows it. An archive of the project folder (`tar -czf a.tgz .`) is judged by the project's place rules too.
- A copy and a move write each file at the place it lands. `cp -r other/generated src` is refused under `readOnlyPaths: src/generated/**`, and `cp -r stage/.pi .` because it would replace GuardMe's own policy. This holds for a single file too: `cp other/settings.json .` is a write of `settings.json`.
- A move and a removal are judged for each file: `mv src old` and `rm -r src` are refused under `noDeletePaths: src/keep/**`. A pattern is judged for each folder it matches (`rm -r sr*`).
- A name that the call leaves out is not judged: `rsync --exclude NAME`, and `tar --exclude=NAME` before the folders it packs. GuardMe follows a plain name and `*` or `?` inside one name. With `--include`, `--filter` or a list file, every file counts, and so it does for `zip -x`.
- A link inside the folder is followed when the tool follows it: `cp -L`, `cp -r` (which follows links on macOS and BSD), `rsync -L`, `tar -h`, and `zip` without `-y`.
- GuardMe checks up to 20,000 entries per call. Above that, a copy or an archive of a folder in the project runs. A move, a removal, and a copy from outside the project are refused when a rule names a place inside the folder.

Archives. For `tar -x`, `unzip`, `jar x`, `python3 -m zipfile -e` and `python3 -m tarfile -e`, GuardMe reads the list of files in a `.tar`, gzip, zstd or `.zip` archive and judges each file as a write at the place it lands. It follows `-C`, `-d`, `--strip-components`, `--one-top-level`, the member names of the call and `unzip -j`:

- `tar -xf a.tar` is refused when a member is `.pi/guardme.yaml`, `.env`, a file under `.git` or a file under a `readOnlyPaths` rule. The refusal names the file.
- A name that starts with `/` or holds `..` is judged the way tar and unzip read it, and with `tar -P` at the place it names. A member behind a link of the same archive is judged where the link leads, and a hard link as a read and a write of the file it names.
- `tar -xO` and `unzip -p` print files, so each one is judged as a read.
- A packed file is judged under the name it unpacks to: `gunzip settings.json.gz`, `gzip -d`, `unxz` and `bunzip2` write `settings.json`. With `-c`, `-t` or `-l` the packed file is only read.

An archive GuardMe cannot read is unpacked without a question: an archive from a pipe (`curl … | tar xz`), another format (`.tar.xz`, `.tar.bz2`, `.7z`), an archive that the same call writes first, more than 20,000 files, renamed members (`--transform`, `-s`), and the tools `cpio`, `pax`, `ditto` and `unar`. The same goes for a folder that the call copies before it exists (`npm run build && cp -r build/. .`) and for a copy from another machine (`rsync host:dir/ .`). The folder that the call names and the members it names keep their rules: `tar -xf a.tar.xz -C docs` is refused under `readOnlyPaths: docs/**`.

A new folder. A copy or an archive may bring files of any name into a folder that does not exist yet or is empty, and into a new subfolder that it makes: `cp -R app /tmp/copy` takes `app/.git` along, and `tar -xzf node.tar.gz` may unpack `node/.npmrc`. A rule that names a place holds there too: a project path (`docs/**`, `.pi/guardme.yaml`), an absolute path or a `~/` path. A rule for a name anywhere (`**/.env`, `**/.git/**`) holds where the folder already has files, and for a new folder that has such a name itself (`.pi`, `.git`).

A file reached this way is judged by the path rules and by the exact names of secret files (`.env`, `.npmrc`, `.ssh`). The words `secret`, `token` and `credential` in a file name do not count here, so `cp -R node_modules/pkg out` is not refused for a file named `credentials.js.map`.

Not followed: a list of names in a file (`tar -T`, `rsync --files-from`) and `gzip -r`. A folder behind a link that the same call makes is judged where the link leads. When GuardMe cannot read that link (`ln -s "$dir" out && tar -xf a.tar -C out`), the call runs.

### Links that a call makes

A link gives a file or a folder a second name. GuardMe judges a path behind a link at the place the link leads to. For a link that exists, it reads that place from the disk. For a link that the same call makes, it reads that place from the command.

A symbolic link. `ln -s docs d` runs under `readOnlyPaths: docs/**`, because making the link changes nothing in `docs`. A link to a folder under `denyPaths` or `zeroAccessPaths` is refused, because a later call could read through it. A later command of the same call that goes through the link is judged at the name as typed and at the place behind the link:

- With `readOnlyPaths: docs/**`, GuardMe refuses `ln -s docs d && echo x > d/a.md`, and the reason names `docs/a.md`. `ln -s docs d && cat d/a.md` runs, because the rule allows reading.
- `ln -s .pi out && echo x > out/guardme.yaml` is refused, and so is every other command that changes a file through the link: `cp`, `mv`, `tee`, `sed -i`, `touch`, `rm`, and a copy or an archive that lands there (`tar -xf a.tar -C out`).
- A write outside the project needs an `allowPaths` rule through a link too: `ln -s /etc e && echo x > e/hosts` is refused.
- This holds behind `cd` (`ln -s docs d && cd d && echo x > a.md`), for a link to a link, for `env ln` and `bash -c 'ln …'`, in a shell script, for a path that inline code or a script file names in full, and in a command handed to another program (`tmux new -d '…'`).
- A command that removes, moves or replaces the link itself does not reach behind it: `rm d`, `mv d e` and `ln -sfn other d` run. With a slash at the end (`rm -r d/`) the command works on the folder behind the link.
- A link to a place the call may use changes nothing: `ln -s src s && echo x > s/new.ts` runs, and so does `ln -s src out && tar -xf a.tar -C out`.

A broken link leads to a place that is gone. GuardMe refuses a write through it, because the write would make a file at that place, and asks once for a read. `rm NAME`, `ln -sfn TARGET NAME` and `ln -sfT TARGET NAME` work on the link itself, so they run, and the path rules judge the place of the link. `ln -sf TARGET NAME` without `-n` or `-T` runs when only `rm` stands before it in the call: another command could make the missing folder first, and then `ln` would put the new link into that folder. The call is refused when it also uses the same name in another way, such as `echo x > NAME; rm NAME`, and when the name ends with a slash.

GuardMe works out where the link is made from what is there when the command runs. `ln -s ../docs dist` makes `dist` when nothing or a file is there. It makes `dist/docs` when `dist` is a folder, when the name ends with a slash (`dist/`), or when an earlier command of the call makes the folder with `mkdir` or `mktemp -d`. GuardMe reads `rm`, `rmdir`, `mv` and `mkdir` of the same call for this. A program it does not read can remove or make the folder before the link is made: a script, a package script, `make`, `git stash`. Then both places count, and a refusal says so and names the two ways out: end the folder name with `/`, or name the link in full.

A target the call does not give. GuardMe reads a target that the call spells in another way: a name that the call sets once to a plain text (`T=docs; ln -s $T d`), `$(pwd)`, and a pattern or braces that match files (`ln -s doc* d`). It cannot read a target from another variable or from `$(…)`, as in `ln -s "$DIR" out`. Such a link is made, and the rest of the call is judged by the names as typed: `ln -s "$DIR" out && echo x > out/file` runs. A later call reads the link from the disk.

Code. Inline code and a script file are checked for the same paths behind a link as without one: a full path, GuardMe's own files, and the hooks and settings of git. `ln -s .pi out && python3 -c "open('out/guardme.yaml','w')"` is refused like the same code with `.pi/guardme.yaml`.

Other commands that make a link are read the same way: a copy that keeps links (`cp -R`, `cp -a`, `cp -P`, `mv`, `rsync -a`), `cp -s`, and a link that an archive unpacks. `cp -R link out && echo x > out/file` is judged at the place `link` leads to, and so is a link under a new name: `ln -s docs a && mv a b && echo x > b/a.md`.

A hard link. `ln FILE NAME` and `cp -l FILE NAME` make a second name for the same file, and a write to either name changes the file. No later check can tell that the two names are one file. So a hard link needs the right to write the file it names: `ln docs/a.md copy.md` and `ln .pi/guardme.yaml x.yaml` are refused, and `ln one.txt two.txt` runs. `rsync --link-dest=FOLDER` makes hard links to the files of that folder, so it needs the right to write them. rsync reads a relative FOLDER from the folder it copies to: `rsync -a --link-dest=../docs plain/ out/`.

Not followed: a link with a target GuardMe cannot read, a link that code makes (`python3 -c`, `node -e`, a package script), a copy of a link whose source only a variable names (`cp -R "$L" out`), a link from an archive GuardMe cannot read, and a link to a file that does not exist yet when another program removes a folder first. A link made in a call of its own is read from the disk by every later call.

## Precedence

Deny always wins:

1. Built-in hard denials block first: cloud CLIs (`aws`, `az`, `gcloud`) even through common command wrappers, package runners such as `npx`, `npm exec`, `pnpm dlx`, `yarn dlx`, and `bunx`, `env -C`/`-S`/`--split-string`, shell `-c` option variants, ANSI-C quoted or line-continued command names, shell substitutions, command separators, `find -exec` forms, shell control-flow/grouping forms, `eval`/`exec`, and inline interpreter calls; the file of a process environment (`/proc/<pid>/environ`); disk formatting/raw disk operations; `.git` deletion; and credential-like path access, including common read/copy/archive commands, metadata edits, non-template `.env.*` variants such as `.env.local`, ambiguous glob operands such as `.env*` that could include `.env`, input-redirection forms such as `grep token < ~/.aws/credentials`, inline code that reads a credential path, and `dd if/of` operands. A command name that only a value gives (`$TOOL docs`) is no hard denial and asks once. Broad content searches (`grep -r`, `rg`, `find`) in the project are allowed after path protections pass; protected files such as `.env` stay unreadable directly, but their presence in a directory does not block searching it. A search outside the project is refused when it reaches a protected file. The name filters of the search (`--include`, `--exclude`, `--exclude-dir`, `--glob`, `-g`) decide which files it reaches, and `rg` skips hidden files and files that git ignores. A file of code or text that a search finds (`tokens.ts`, `secrets.md`) does not stop it. A search that asks for a secret file by name (`grep -r x . --include='.env'`, `rg -g '.env*' x`) is refused. A `find` that only lists such names is judged as in [Commands that only show names](#commands-that-only-show-names). A reviewed exact `allowCommands` rule for the whole command counts as sign-off.
2. `zeroAccessPaths`, `readOnlyPaths`, `noDeletePaths`, and `protectedCredentialPaths` hard-block matching protected actions, including delete/move/rename requests aimed at a directory containing protected descendants discovered by GuardMe's bounded scan. `zeroAccessPaths` also hard-block every shell command with a word that leads to a protected file, and a command that takes the files of a folder which holds one.
3. `denyPaths` and `denyCommands` block before allow rules.
4. Outside the project a read or a listing is allowed when no protection matches. Every other path action there is denied unless an explicit `allowPaths` rule permits it. Entering a folder outside the project asks once. Command allow rules do not override this path requirement.
5. `allowPaths` and segment-aware `allowCommands` can allow only if no deny/protection/outside-project path requirement matched. Exact command allow rules can persist approval for dangerous-but-not-hard-forbidden inside-project shell commands. Wildcard command families such as `pwd *` and `ls *` can allow `pwd && ls -lh`, but a single unallowed or unsafe segment blocks the full command: `pwd && unknown-tool` is policy-missing, `pwd && ls -lh && rm -rf build` is dangerous, `cat .env` is protected, `echo x > /etc/hosts` is outside-project, and `find . -delete` requires exact approval. Broad wildcard allow rules such as `npm test*` cannot approve appended guarded segments like `npm test && rm -rf build` or wrapped denied commands.
6. Proposed `write`/`edit` payloads that look command-bearing are scanned before mutation unless Insecure edits is on. Shell scripts, Makefile recipes, `package.json` scripts, Dockerfile `RUN`, CI `run:` blocks (including YAML block scalar chomping/indent headers such as `|+`), and obvious shell heredocs are evaluated with the same command policy; denied, hard-denied, dangerous, policy-missing, or uninspectable command-bearing content blocks the mutation. When Insecure edits is on, GuardMe skips only this proposed content/script scan for `write`/`edit`; path protections, deny rules, outside-project write requirements, and other guarded tools still run.
7. Local script execution such as `./script.sh`, `script.sh`, `bash script.sh`, `sh script`, or `zsh script.zsh` is inspected before execution when the script can be read through policy. For an unreadable, binary, too large or ambiguous local script GuardMe asks once, and a script that the path rules protect is refused: see [Scripts that a script starts](#scripts-that-a-script-starts). A shell script inside the project or the session scratch folder (`$TMPDIR`) is judged as its text typed as one command: the same allow, deny, dangerous and path rules rather than exact approval per line, and the scripts it runs are inspected in turn. A shell script anywhere else, and every other command-bearing file, keeps the line-by-line check in which each command needs an exact rule.
8. Package-manager script execution such as `npm test`, `npm run test`, `pnpm run build`, `yarn test`, or `bun run test` inspects the relevant `package.json` script plus matching `pre*`/`post*` lifecycle scripts when `package.json` can be read through policy. A script started without `run` (`yarn build`, `pnpm lint`, `bun dev`) is not inspected, except `test`, `start`, `stop` and `restart` of npm, pnpm and yarn. The scripts that `npm install`, `npm ci`, `npm pack`, `npm publish` and `npm version` start by themselves are not inspected either. Package-manager cwd/prefix options such as `npm --prefix packages/app test`, `npm test --prefix packages/app`, `pnpm -C packages/app run build`, `yarn --cwd packages/app test`, and `bun --cwd packages/app run test` point inspection at that package's `package.json` when they appear before the script argument separator `--`. `node --run <name>` inspects only the named script in the nearest `package.json` within the project; Node does not run npm-style lifecycle hooks. Hard-denied, dangerous, protected-path, or outside-project findings block before execution; ordinary script runner commands inherit the allowed package command instead of being default-denied solely because they came from `package.json`.
9. Dangerous commands, policy-missing commands, script-content findings, and default inside-project delete/move/rename behavior use warned-once coaching, then mode-specific approval when no exact allow matched. In explicit `agent` mode, only an identical later-turn retry of the call in the same process can receive a consumed automatic allow-once. GuardMe asks only when an approval can release the call: a call that stays refused with every question approved is refused at the first attempt with that reason, for example when a script holds one line to approve and one refused line. When a person approves one part of a call and another part needs an approval too, GuardMe asks for that part right away, in the same call. In `agent` mode a call that no retry can release says so at the first attempt, and nothing is recorded for its other parts. A call with several parts that a retry can release is blocked once, and one retry in a later turn releases it.
   `find … -exec` and `xargs` take file names at run time. See [Files that find hands to a command](#files-that-find-hands-to-a-command).
10. Default project policy allows direct built-in tool read/list/write/edit inside `ctx.cwd`; outside the project it allows only read and list. It does not implicitly allow generic `bash` commands.

Outside-project writes, edits, deletes, moves, and renames require explicit `allowPaths` and must not match any protection.

## Approval choices

For repeated dangerous-but-not-hard-forbidden actions or repeated policy-missing shell/script commands, GuardMe shows an approval flow only when the resolved approval mode permits it:

| Label | Decision | Lasts | Saved in |
| --- | --- | --- | --- |
| `Allow once`, `Deny once` | `allow-once`, `deny-once` | this call | nothing |
| `Allow for session`, `Deny for session` | `allow-session`, `deny-session` | the Pi session | the session source |
| `Allow for project`, `Deny for project` | `allow-local`, `deny-local` | always, in this project | `.pi/guardme.yaml` |
| `Allow globally`, `Deny globally` | `allow-global`, `deny-global` | always | `~/.pi/agent/guardme.yaml` |

The labels are fixed; orchestrators answer by them. The deny group is listed first unless the risk is low, so the first row, where the cursor starts, is `Deny once` for a medium or dangerous call and `Allow once` for a low-risk one. A scope the request may not use is left out: the project scope in an untrusted project, and every saving scope when a proposed command rule contains secret-like values or cannot be saved faithfully.

### What a saved choice writes

The prompt names the rule on its `Saves:` line and shows the blocked segment apart from the whole command. Unquoted spaces and tabs between words do not affect matching or saving; whitespace inside quoted words and program bodies is preserved.

- A policy-missing command saves its kind: the executable and ` *` (`pdftotext -v` saves `pdftotext *`). For tools whose first argument is a subcommand (`git`, `gh`, `npm`, `pnpm`, `yarn`, `npx`, `docker`, `kubectl`, `cargo`, `go`, `pip`, `apt`, `apt-get`, `brew`, `systemctl`, `terraform`, `make`) the subcommand stays in the rule: `git push origin x` saves `git push *`.
- An exact rule is used for dangerous segments, script or interpreter findings that require exact approval, and command names that cannot be generalized. Some wrappers and interpreters, such as `env`, `xargs`, `sh`, `python`, and `node`, are never generalized by the rule suggester. Other wrappers, such as `nice`, can save a wrapper family, but the wrapped command is still checked separately. Wildcard rules cannot approve dangerous segments.
- For a compound or wrapped command, a saved allow writes the primary rule and any distinct, non-dangerous policy-missing rules shown under `an allow also saves`. Only the first three additional failures are considered for saved rules. For example, `nice -n 5 acme-render --headless` can save `nice *` and `acme-render *` together; `nice *` alone does not approve any unallowed child. A saved deny writes only the primary rule. Saving extra rules never overrides a deny or skips path checks.
- Output redirects are omitted from single-segment approval patterns, so changing only the output filename does not require a new command rule. Redirect destinations still have to pass path policy.
- A path request saves the file's directory (`src/api/**`) when the file is inside the project and the risk is not dangerous, otherwise the exact path.

### Session source

Session rules are a fourth policy source, merged after the project policy. Deny still wins over allow. Without `GUARDME_SESSION_POLICY` they live in memory and end with the Pi session. When `GUARDME_SESSION_POLICY` names a file, session rules are read from and appended to that file (same YAML shape as a policy file), so an orchestrator can give every agent of one run the same file. GuardMe refuses a tool call that writes, moves or deletes this file. Code that an agent runs can still write it, so put the file where agents cannot write. Rules from this source are recorded with `source.kind: "session"`.

### Shared policy across processes

Before each guarded call GuardMe compares the size and modification time of the global, project and session files with what it loaded, and reloads when one changed. A rule saved by another Pi process or by hand applies to running sessions. In a linked git worktree the project policy is the `.pi/guardme.yaml` of the main checkout, for reading and for saving, so a project rule outlives the worktree it was approved in.

### Event for orchestrators

While a prompt is open GuardMe emits `herdr:blocked` on Pi's extension event bus: `{ active: true, id, label, guard }` when it opens and `{ active: false, id }` when it closes. `guard` holds `name: "guardme"`, `kind` (`command` or `path`), `title`, `risk`, `tool`, `command` (redacted, at most 4000 characters), `subject` (the blocked segment or the paths), `reason`, `rule` (`pattern`, `covers`, `exact`, `scopes`, and optional `alsoAllows`, a list of redacted extra command patterns for a saved allow) and `options` (the labels in drawn order).

Escape or the configured selection-cancel binding behaves as deny once. The custom TUI follows Pi's configured selection bindings and uses a height-bounded compact layout in short panes; every decision remains reachable and the current decision, count, description, and safe cancellation guidance remain visible. Under `auto` outside TUI, under `block`, or whenever required UI support is absent, approval-required calls fail closed as ordinary blocked tool results. GuardMe does not synthesize a user decision, write an allow/deny rule, or append a decision record. The result includes bounded, redacted `WARNINGS & DECISIONS` guidance with risk, tool/action, target or command, reason, matched rules, explicit approval unavailability, safer alternatives, and a direction not to retry the identical request unchanged. Persisted warned fingerprints follow the same mode check and cannot force RPC UI under `auto`.

Under explicit `agent` mode, blocks instead explain that the identical request may be retried in a later agent turn. The gate is process-local and keyed by the call (tool, input without `timeout`, folder), the policy fingerprint of each part with the paths it resolves to, and GuardMe's monotonically tracked Pi turn. The automatic allow-once is consumed before another execution can use it, never writes policy, and is audited separately from `decision` records created by users. For dangerous actions, a call after consumption starts a new block/later-turn-retry cycle; approved policy-missing commands keep a session-scoped allowance instead, and each reuse appends its own audit record.

Saved interactive decisions append narrow YAML rules, reload policy for the current session, and record a decision in JSONL state. Persistent compound-command decisions save segment rules, not a blanket rule for the whole compound. Decision records carry `toolName`, the redacted `target`, and the primary `rule`. Warning records include reason codes such as `dangerous-command`, `policy-missing-command`, `script-content-denied`, and `local-script-uninspectable`; blocked deny decisions are also recorded with redacted reason and matched-rule metadata for the `/guardme` warning details screen. Model-facing follow-up guidance includes a `WARNINGS & DECISIONS` block with the reason and relevant matched rules. GuardMe refuses to save allow rules for hard-denied actions, never writes a command rule containing secret-like values, validates loaded JSONL state enums before using records, skips project-local policy/settings/state until the project is trusted, refuses symlinked or oversized policy/settings/state reads, refuses policy and runtime-settings writes that would follow symbolic links out of the expected config path, and refuses generated state writes through project-local state symlinks.

## `/guardme` General pane

`/guardme` opens on General. The first row toggles GuardMe between `active` and `off`; disabling requires confirmation and writes `.pi/agent/guardme-settings.json`, while enabling writes the same project-local setting without an extra confirmation. When GuardMe is off in a trusted project, guarded tool calls bypass GuardMe enforcement for that project. In an untrusted project, the setting is saved but ignored until project trust is enabled.

The second row toggles **Insecure edits**, which is on by default. Turning it back on after disabling requires confirmation because `write` and `edit` will skip proposed content/script scanning. This is useful for authoring scripts that contain commands GuardMe should still block at execution time, but path protections, deny rules, and credential paths still apply. `bash`, `read`, `grep`, `find`, and `ls` remain guarded, so running a generated local script is still inspected and can be blocked. Disabling Insecure edits restores normal write/edit content scanning without a confirmation.

The `Pi project trust` row writes Pi's saved project trust through Pi's trust store. This writes Pi’s project trust and may enable other project-local Pi resources after reload/restart. GuardMe reloads local policy, runtime settings, and state for the current session with the chosen trust value, but Pi project-local resources may require a restart or reload to fully reflect the new saved trust decision. `Warned fingerprints` and `Diagnostics` open human-readable detail screens; `Esc` returns to General. The Policies pane shows the resolved approval mode and its global-policy → project-policy → environment precedence.

## Examples

Global base policy:

```yaml
version: 1
approvalMode: auto

denyCommands:
  - pattern: "sudo *"
    reason: "No privilege escalation"

zeroAccessPaths:
  - pattern: "~/.ssh/**"
    reason: "SSH material is unavailable"
```

Project-local overlay:

```yaml
version: 1

readOnlyPaths:
  - pattern: "docs/**"
    reason: "Read docs, do not edit them"

allowPaths:
  - pattern: "test/**"
    actions: [read, list, write, edit]
    reason: "Tests can be updated"
```

Segment-aware command examples:

```yaml
version: 1

allowCommands:
  - pattern: "pwd *" # matches pwd and pwd -L
  - pattern: "ls *"  # allows pwd && ls -lh only when pwd * is also allowed
  # cat * still cannot read .env or ~/.ssh/id_ed25519.
  # .env.example is allowed unless your policy denies it.
  - pattern: "cat *"
  - pattern: "find *" # still cannot approve find . -delete
```

Saved approval example:

```yaml
version: 1

allowCommands:
  - pattern: "rm -rf build"
    reason: "Saved from GuardMe approval decision 'allow-local'."
```

## Limitations

GuardMe only evaluates tool calls seen by Pi extension hooks. It does not sandbox the OS, stop commands run in another terminal, or provide broad network/git policy. For stronger isolation, use a container, VM, or OS-level sandbox in addition to GuardMe.

GuardMe cannot stop code that an agent runs (`python3 -c`, `node file.js`, `npm test`) from reading a file, not even one under `zeroAccessPaths`.

GuardMe inspects a script that the call names (`./x.sh`, `python3 x.py`, `awk -f x.awk`, `sed -f x.sed`, `npm run x`) and a script that a shell script or a code file starts. For a code file that another script starts, it looks only for a clear danger. It does not open a file that a package script starts (`"build": "./build.sh"`, `"test": "node --test test/*.test.mjs"`), a file that a program it does not read writes before the call starts it, or a module started with `python3 -m`. See [Scripts that a script starts](#scripts-that-a-script-starts).

The same holds for the gates above: code can print a variable, write GuardMe's policy file or signal Pi in a way no reading of the call shows. A new Pi session runs without a question, and GuardMe does not check whether it is guarded. A tool of another extension is checked only when `guardedTools` maps it.
