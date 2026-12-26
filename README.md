<p align="center">
  <img alt="GuardMe logo" src="img/icon.png" width="128">
</p>

<p align="center">
  <a href="https://pi.dev"><img alt="pi package" src="https://img.shields.io/badge/pi-package-6f42c1?style=flat-square" /></a>
  <a href="https://www.npmjs.com/package/@senad-d/guardme"><img alt="npm" src="https://img.shields.io/npm/v/%40senad-d%2Fguardme?style=flat-square" /></a>
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" /></a>
  <a align="center" href="https://sonarcloud.io/summary/new_code?id=senad-d_GuardMe"><img alt="Quality Gate Status" src="https://sonarcloud.io/api/project_badges/measure?project=senad-d_GuardMe&metric=alert_status" /></a>
</p>

<p align="center">
  IAM-like guardrails for <a href="https://pi.dev">pi</a>.
  <br />Protect shell and filesystem tool access with deny-first policy.
</p>

---

GuardMe is a Pi extension for LLM tool-call safety. It checks Pi shell and filesystem tool calls before execution, merges global and project YAML policy, blocks hard-denied actions, and asks for approval when risky or policy-missing actions repeat.

<table align="center">
  <tr>
    <th>GuardMe demo</th>
  </tr>
  <tr>
    <td align="center">
      <img src="img/demo.gif" alt="GuardMe demo: review and approve guarded Pi tool access" title="GuardMe demo" width="760">
    </td>
  </tr>
</table>

- **Deny-first:** deny rules and hard protections always win over allow rules.
- **Shell-aware:** compound commands are evaluated by executable segment, including common wrappers and package-manager scripts.
- **Filesystem-aware:** sensitive paths, `.git`, credentials, destructive moves/deletes, and unsafe generated file content are guarded.
- **Approval-based:** first risky attempts are blocked with coaching; repeated attempts use a mode-aware, fail-closed approval flow.
- **Pi-native:** install globally, project-locally, from git, or from a source checkout.
- **Configurable:** use `/guardme`, `~/.pi/agent/guardme.yaml`, and `.pi/guardme.yaml`.

> **Security:** pi packages run with your full system permissions. GuardMe reduces accidental or model-requested access inside Pi sessions, but it is not an OS sandbox or privilege boundary. It can read and write GuardMe files, including `.pi/guardme.yaml` and the settings and state under `.pi/agent/` or `~/.pi/agent/`. Read [`SECURITY.md`](SECURITY.md).

## Table of Contents

- [Quick Start](#quick-start)
- [Installation](#installation)
- [How GuardMe Works](#how-guardme-works)
  - [Diagram walkthroughs and editable sources](docs/DIAGRAMS.md)
- [Policy and State Files](#policy-and-state-files)
- [Configuration](#configuration)
- [Commands](#commands)
- [Approval Flow](#approval-flow)
- [Troubleshooting](#troubleshooting)
- [Diagnostics](#diagnostics)
- [Update and Uninstall](#update-and-uninstall)
- [Development](#development)
- [Publishing](#publishing)
- [License](#license)

---

## Quick Start

```bash
pi install npm:@senad-d/guardme
```

Start pi and open GuardMe:

```bash
pi
```

```text
/guardme
```

Use the General pane to review status, the Insecure edits escape hatch, project trust, warnings, diagnostics, and setup actions. GuardMe is active by default when no project-local runtime setting disables it.

Try it in a Pi session:

1. Ask Pi to run a normal project command such as `pwd && ls -lh`.
2. Ask Pi to run an unknown or risky command.
3. GuardMe blocks the first matching risky attempt and adds model-facing safety guidance.
4. Repeat the same action to trigger the approval flow when UI is available.

If the npm package is unavailable before a public release, use the source-checkout workflow below.

---

## Installation

| Scope | Command | Notes |
| --- | --- | --- |
| Global | `pi install npm:@senad-d/guardme` | Loads in every trusted pi project. |
| Project-local | `pi install npm:@senad-d/guardme -l` | Writes to `.pi/settings.json` in the current project. |
| One run | `pi -e npm:@senad-d/guardme` | Try without changing settings. |
| Git | `pi install git:github.com/senad-d/GuardMe@<tag>` | Pin a tag or commit. |
| Local checkout | `pi --no-extensions -e .` | Develop or test this repository in isolation. |

Source checkout:

```bash
git clone https://github.com/senad-d/GuardMe.git guardme
cd guardme
npm install
npm run validate
pi --no-extensions -e .
```

Use the checkout globally while developing:

```bash
pi install /absolute/path/to/guardme
```

GuardMe has no npm install-time setup step. Missing policy files are valid: the extension applies built-in defaults at runtime. To create an editable starter policy, run `/guardme` and choose a global or project policy from Setup.

---

## How GuardMe Works

[![GuardMe tool-call safety gate: built-in, global and trusted project policy feed pre-execution checks, leading to block, warning/review, or allow.](img/diagrams/guardme-tool-call-enforcement.png)](img/diagrams/guardme-tool-call-enforcement.png)

*GuardMe checks tool actions before execution, not prompts or LLM API traffic. [Text walkthrough and editable source](docs/DIAGRAMS.md#1-tool-call-safety-gate).*

GuardMe checks Pi LLM tool calls before they run:

- shell commands through `bash`
- file reads through `read`
- file discovery/listing through `grep`, `find`, and `ls`
- file writes/edits through `write` and `edit`
- generated shell-like content before mutation
- local script execution such as `./script.sh` or `bash script.sh`
- package-manager scripts such as `npm test`, `npm run test`, `pnpm run build`, `yarn test`, and `bun run test`
- deletes, renames, and moves detected from shell commands

Policy is deny-first, similar to AWS IAM: hard protections and deny rules always win. Shell commands are segment-aware and default-deny, so every executable segment in a `bash` command must match `allowCommands` or go through the warned-once approval path.

Defaults include `shasum *` and `curl *`: direct checksums and ordinary curl requests are allowed after local file protections pass. GuardMe does not filter network traffic; another extension can own that policy. Quoted interpreter heredocs are inspected as stdin code rather than misread as shell commands. See [checksums, curl, and heredoc details](docs/POLICY.md#checksums-curl-and-heredocs) for conservative approval gates and static-analysis limits.

Examples:

- `pwd && ls -lh` can run when both `pwd *` and `ls *` are allowed.
- `pwd && unknown-tool` is blocked as policy-missing.
- `cat .env` is refused. `find build -delete` needs an approval, and is refused when the folder holds a protected file.
- `source "$X"`, `ls | xargs cat`, `psql db <<'EOF'` and `cd ../other && npm test` ask once, because GuardMe cannot check them. One approval, or one identical retry in `agent` mode, releases the call.
- Cloud CLIs such as `aws`, `az`, and `gcloud` are hard-denied, including common wrapper and package-runner forms.
- `ps e`, `gh auth status --show-token`, `pi auth print-api-key` and `echo $API_TOKEN` are refused, because they print inherited secrets or stored tokens.
- `env`, `printenv` and `export -p` run. In the result of such a listing GuardMe hides every value that could be a secret, also under a plain name: `ACME_LICENSE=[hidden by GuardMe: $ACME_LICENSE]`. The names and values such as `PATH` stay visible.
- `terraform output -json`, `terraform state pull` and `docker compose config` run, and GuardMe hides the secret values in their result: `[hidden by GuardMe: db_password in terraform-output]`.
- The value of a secret variable is hidden in what any tool returns. `basename "$API_TOKEN"` runs, and the model gets `[hidden by GuardMe: $API_TOKEN]`.
- A secret value of a `.env` file of the project is hidden the same way, also when code reads the file under a name that no rule can see. The model gets `[hidden by GuardMe: API_TOKEN in .env]`.
- The private keys in `~/.ssh` and the tokens of the credential stores of the home folder are hidden too, such as Pi's `auth.json`, `~/.aws/credentials` and the token of `gh`. GuardMe reads these files itself to know the values. The model gets `[hidden by GuardMe: private-key in ~/.ssh/id_ed25519]`.
- A private key is hidden in every result, whatever file it comes from: `cat server.key`, `cat service-account.json`. The model gets `[hidden by GuardMe: private-key in server.key]`.
- An `apiKey`, `token` or `password` in a config file of the project (`config.json`, `docker-compose.yml`, `prod.tfvars`, `src/config.ts`) is hidden, and so is an API key with a known form (`ghp_…`, `sk-…`, `AIza…`) in any result. The files stay readable. The model gets `[hidden by GuardMe: apiKey in config.json]` or `[hidden by GuardMe: github-token]`.
- A script that a call writes and then runs is judged by its new text: `echo 'sudo ls' > run.sh && sh run.sh` is refused, and `echo 'npm test' > run.sh && sh run.sh` runs.
- `sort closed/one.txt` is refused like `cat closed/one.txt` when `denyPaths` covers `closed/**`: these rules hold for every command. A command that only names the folder runs, such as `npx prettier --check closed`.
- `git rebase --exec 'sudo ls'` and `node -e "require('child_process').execSync('sudo ls')"` are refused like `sudo ls`.
- `pi -p "…"` and `pi install …` run without a question. `pi remove npm:@senad-d/guardme` needs a person, because it takes GuardMe out of Pi.

See [`docs/POLICY.md`](docs/POLICY.md) for the full policy reference.

---

## Policy and State Files

| Scope | Policy YAML | Generated state | Runtime settings |
| --- | --- | --- | --- |
| Global | `~/.pi/agent/guardme.yaml` | `~/.pi/agent/guardme-state.jsonl` | n/a |
| Project local | `.pi/guardme.yaml` | `.pi/agent/guardme-state.jsonl` | `.pi/agent/guardme-settings.json` |

Global policy loads first. Project-local policy, runtime settings, and generated state load only after the project is trusted. Missing runtime settings mean GuardMe is active and Insecure edits is on. Existing settings that omit `insecureEdits` also default to on; an explicit `"insecureEdits": false` is preserved. Turning GuardMe off from `/guardme` writes project-local settings and bypasses GuardMe enforcement for that trusted project until you turn it active again. Insecure edits makes only `write`/`edit` skip proposed content/script scanning; path protections and deny rules still apply, and `bash`, reads, and discovery tools stay guarded. Turn Insecure edits off in `/guardme` to enable proposed content/script scanning; the choice is saved in the same project-local settings file.

Policy YAML also accepts `guardedTools`, a mapping from third-party tool names to the built-in contract GuardMe should use. For example, a PowerShell replacement and a read-tool alias can be protected with:

```yaml
guardedTools:
  pwsh: bash
  file_viewer: read
```

The built-ins `bash`, `read`, `write`, `edit`, `grep`, `find`, and `ls` are always guarded and cannot be remapped. Global aliases load before aliases from trusted project policy; identical mappings are deduplicated, while a conflicting later mapping reports an error and leaves the earlier mapping effective. Untrusted project aliases are not loaded. Unknown third-party tools are not inferred and remain outside GuardMe enforcement until explicitly mapped. Inspect the effective built-ins and aliases in `/guardme diagnostics` or the Policies pane.

Policy YAML also accepts the validated top-level key `approvalMode: auto | interactive | list | agent | block`. Built-in `auto` is the safe default: only TUI sessions can request GuardMe approval UI. The explicit `agent` mode never opens an approval prompt in any run mode: GuardMe blocks the first attempt with a short agent-facing notification and automatically allows one identical retry in a later agent turn. Trusted project policy overrides global policy, and the process environment variable `GUARDME_APPROVAL_MODE` overrides both for managed child launches.

YAML rule sections:

- `allowPaths`
- `denyPaths`
- `zeroAccessPaths`
- `readOnlyPaths`
- `noDeletePaths`
- `allowCommands`
- `denyCommands`
- `dangerousCommands`
- `protectedCredentialPaths`

GuardMe refuses unsafe policy/state paths such as symlinks, oversized files, or policy writes that would capture secret-like command values. New policy writes use owner-only file permissions.

---

## Configuration

The usual setup path is to run:

```text
/guardme
```

Use the in-session TUI to:

- turn GuardMe `active` or `off` for the current project
- turn **Insecure edits** off to scan proposed `write`/`edit` content, or leave it on (the default) to author scripts containing otherwise blocked commands
- review or enable Pi project trust
- inspect warnings and diagnostics
- review the resolved approval mode and effective guarded tool mappings in Policies
- create starter global or project policy files
- save approval decisions as project or global rules

Minimal policy example:

```yaml
version: 1
approvalMode: auto

allowCommands:
  - pattern: "pwd *"
    reason: "Working-directory discovery"
  - pattern: "ls *"
    reason: "Project file listing after path protections pass"
  - pattern: "npm run validate*"
    reason: "Project validation"

denyCommands:
  - pattern: "sudo *"
    reason: "Privilege escalation is blocked"
  - pattern: "sudoedit *"
    reason: "Privilege escalation is blocked"

dangerousCommands:
  - pattern: "rm -rf *"
    reason: "Recursive deletion requires approval"

zeroAccessPaths:
  - pattern: "~/.ssh/**"
    reason: "SSH material is unavailable"

readOnlyPaths:
  - pattern: "docs/**"
    reason: "Documentation is read-only"
```

Common built-in protections include cloud CLIs, privilege escalation, disk formatting/raw disk operations, `.git` deletion, credential-like files, `.env` and non-template `.env.*` variants such as `.env.local`, the file of a process environment (`/proc/<pid>/environ`), credential-printing subcommands (`gh auth token`, `git credential`), Pi's own `~/.pi/agent/auth.json`, SSH keys, the files below `.pi` that Pi or GuardMe loads, unsafe generated script content, and destructive commands aimed at protected descendants. Other files below `.pi`, such as notes and logs, can be written, and the folder itself cannot be removed or moved. `export PATH=…` asks once. A file name with `secret`, `credential` or `token` is judged by its words and type: code and `.tf` files pass, `client_secret.json` is refused, and an unclear name such as `token-rotation.yaml` asks once. Broad content searches such as `rg` and `grep -r` are allowed even in repos containing `.env`; direct reads of protected files stay blocked. A command that only shows names, such as `git ls-files .env`, runs. **Insecure edits** is on by default and deliberately skips proposed content/script scanning only for `write` and `edit`; protected paths such as `.env` remain blocked. Turn it off if you want generated content scanned before mutation. Local scripts and package.json scripts are still inspected before `bash` execution, including allowed package-manager commands such as `npm test`.

---

## Commands

| Command | Description |
| --- | --- |
| `/guardme` | Open the GuardMe configuration TUI on the General pane. |
| `/guardme help` | Show compact command usage. |

The General pane includes project active/off state, Pi project-trust controls, warning detail screens, diagnostic detail screens, policy setup, and rule views.

---

## Approval Flow

[![GuardMe approval flow: block and coach the first eligible attempt, then handle an identical retry using auto, interactive, agent or block mode. Hard denials never become approvals.](img/diagrams/guardme-approval-flow.png)](img/diagrams/guardme-approval-flow.png)

*Compare the four approval modes, including agent mode’s later-turn retry gate. [Text walkthrough and editable source](docs/DIAGRAMS.md#2-warning-and-approval-flow).*

For dangerous-but-not-hard-forbidden actions, policy-missing shell/script commands, and calls that GuardMe cannot check:

1. First matching attempt: GuardMe blocks the tool call, records a warned fingerprint, and gives the model safer-behavior guidance.
2. Repeated matching attempt: GuardMe resolves `approvalMode` before touching any approval UI method.
3. If interactive approval is unavailable, GuardMe returns an ordinary blocked tool result with bounded, redacted `WARNINGS & DECISIONS` guidance so the agent can continue safely.

GuardMe asks only when an approval can release the call. A call that stays refused with every question approved is refused at the first attempt, with the reason.

Approval modes:

- `auto` (default): preserve TUI approval; RPC, JSON, print, and other non-interactive modes fail closed without an approval UI request.
- `interactive`: allow approval UI when Pi exposes the relevant method, including RPC controllers that implement `extension_ui_request` / `extension_ui_response`.
- `list`: like `interactive`, and in TUI the prompt is Pi's plain selection list instead of GuardMe's drawn box. For orchestrators that answer the prompt with arrow keys.
- `agent`: never show an approval prompt in any run mode (TUI included); block the first in-process attempt and same-turn duplicates with a short notification, then automatically allow the identical call once, with all its parts, when it is retried in a later agent turn.
- `block`: never call an interactive GuardMe approval UI method.

Managed child processes can explicitly opt into later-turn automatic approval:

```bash
GUARDME_APPROVAL_MODE=agent pi --mode json ...
```

`agent` approvals never save policy rules and are recorded as `automatic-decision` audit entries rather than user decisions. Dangerous actions are approved once per block/retry cycle, while an approved policy-missing command stays allowed for the rest of the session (each reuse is still audited). Hard denials, explicit command/path deny rules, protected credentials/paths, and writes outside the project are never eligible. Persisted warning state cannot skip the first in-process block, and duplicate calls in one assistant response cannot satisfy the later-turn requirement.

Pi exposes the current run mode but no reliable subagent marker, so GuardMe never auto-detects children or enables `agent` mode for them. Set `GUARDME_APPROVAL_MODE=agent` only in explicitly managed child processes. Use `GUARDME_APPROVAL_MODE=block` to force all children to fail closed, or `GUARDME_APPROVAL_MODE=interactive` only when an RPC controller explicitly completes the extension approval round trip. Invalid YAML or environment values report diagnostics and resolve safely to `block` for that source/override.

Interactive approval choices are allow or deny, each in one of four scopes:

| Choice | Lasts | Saved in |
| --- | --- | --- |
| Allow once / Deny once | this call | nothing |
| Allow for session / Deny for session | until the Pi session ends | memory, or the file named by `GUARDME_SESSION_POLICY` |
| Allow for project / Deny for project | always, in this project | `.pi/guardme.yaml` of the main checkout |
| Allow globally / Deny globally | always, everywhere | `~/.pi/agent/guardme.yaml` |

The prompt's `Saves:` line previews the rules. An ordinary policy-missing command saves a command family: `pdftotext -v` saves `pdftotext *`, and `git push origin x` saves `git push *`. Dangerous commands and inspected script findings use exact rules. For a compound or wrapped command, a saved allow also writes the eligible rules listed under `an allow also saves`; a saved deny writes only the primary rule. If a proposed rule contains secret-like values, only the two "once" choices are shown. The deny choices are listed first unless the risk is low. Details: [docs/POLICY.md](docs/POLICY.md#approval-choices).

Saved decisions append YAML rules and record redacted state. A running session reloads its policy when a policy file changes, so a rule saved by another Pi process applies without a restart. GuardMe refuses to save allow rules for hard-denied actions.

---

## Troubleshooting

| Problem | Try |
| --- | --- |
| Expected command is blocked | Open `/guardme`, inspect the warning, then allow once or save a narrow project/global rule if appropriate. |
| Approval prompt does not appear | `auto` prompts only in TUI, and `agent` never prompts anywhere — it blocks once and auto-allows an identical later-turn retry. Use `interactive` only for an RPC controller that handles the extension UI round trip. |
| Project policy or settings are ignored | Trust the project from `/guardme` and reload/restart pi if needed. |
| Cloud CLI is blocked | This is a hard protection. Run cloud commands outside Pi or use a separate, intentionally isolated workflow. |
| A broad command allow still blocks | GuardMe evaluates every executable segment and protected path first; allow `ls *` cannot approve `ls && rm -rf build` or `cat .env`. `find -L` follows symlinks, so it needs an exact reviewed command allow or user approval even when `find *` is allowed. |
| `cd "$dir"` asks once | Nothing in the call says which folder that is. Write the folder out, or set it in the same call: `dir=sub; cd "$dir" && ls`. |
| A command that prints a variable is refused | GuardMe refuses a print of a set variable named like a secret. Test it without printing: `[ -n "$NAME" ] && echo set`. |
| `pi remove npm:@senad-d/guardme` asks every time | It takes GuardMe out of Pi, so no saved rule or agent retry replaces the approval. Run it yourself in a terminal. |
| Saved rule is refused | GuardMe will not persist hard-denied actions or command rules containing secret-like values. Use allow once or add a sanitized rule manually. |
| Need a starter policy file | Run `/guardme`, open Setup, and create global or project defaults. Missing files are okay because built-in defaults still apply. |

---

## Diagnostics

Use `/guardme` to open warning and diagnostic detail screens. Diagnostics include policy load problems, unsafe symlink or size checks, skipped project-local resources, malformed YAML/state, refused policy writes, and other fail-closed conditions. They also name the tools that Pi can call and GuardMe does not check, such as the tools of an MCP server. Map a tool that runs commands or takes file paths under `guardedTools`.

Validation from a source checkout:

```bash
npm run validate
```

Useful focused checks:

```bash
npm run typecheck
npm run test
npm run check:pack
```

See [`docs/VALIDATION.md`](docs/VALIDATION.md) for isolated and manual smoke scenarios.

---

## Update and Uninstall

```bash
pi update --extensions                  # update installed pi packages
pi update npm:@senad-d/guardme          # update GuardMe only
pi remove npm:@senad-d/guardme          # remove global install
pi remove npm:@senad-d/guardme -l       # remove project-local install
```

Removing the package does not automatically delete policy or state files under `~/.pi/agent/` or `.pi/agent/`. Review those files before deleting them manually.

---

## Development

```bash
npm ci
npm run typecheck
npm run test
npm run check:pack
npm run validate
```

Run GuardMe from this checkout in an isolated Pi session:

```bash
pi --no-extensions -e .
```

Additional checks:

```bash
npm run format:check
npm run test:e2e
```

Implementation references:

- [`docs/PROJECT_DEFINITION_BRIEF.md`](docs/PROJECT_DEFINITION_BRIEF.md)
- [`docs/POLICY.md`](docs/POLICY.md)
- [`docs/VALIDATION.md`](docs/VALIDATION.md)
- [`specs/spec-architecture.md`](specs/spec-architecture.md)
- [`specs/spec-guidelines.md`](specs/spec-guidelines.md)
- [`specs/spec-tasks.md`](specs/spec-tasks.md)

---

## Publishing

GuardMe publishes to npm as `@senad-d/guardme`. You need an npm account with publish access to the `@senad-d` scope.

```bash
npm login
npm whoami
node scripts/publish-npm.mjs
```

The publish script requires a clean working tree, asks for the version number, runs validation, updates `package.json` and `package-lock.json` with `npm version <version>`, creates the `v<version>` git tag, publishes with `npm publish --access public`, and then offers to push the release commit and tag.

Run it only from a clean working tree after updating `CHANGELOG.md`.

## License

MIT
