# GuardMe Validation

Run the repository checks before publishing or handing off GuardMe changes:

```bash
npm run typecheck
npm run test
npm run check:pack
npm run format:check
npm run validate
```

## SonarQube analysis

Run `npm run coverage` before `sonar-scanner -Dsonar.qualitygate.wait=true` to analyze current code with fresh coverage.

`sonar-project.properties` excludes only `typescript:S5443` in `src/config/os-temp-patterns.ts`. That data-only module declares policy match patterns; it does not create, open or write temporary files. S5443 flags the literal public-temp paths regardless of how they are used, so this narrow false-positive exception keeps the patterns readable rather than encoding path characters to evade analysis. All other rules remain enabled for the module, and S5443 remains enabled everywhere else. Do not add filesystem operations to the data-only module. Temp-file creation elsewhere must use unpredictable names and appropriate permissions.

## Hosted release and Sonar checks

Use this checklist to review workflow changes and inspect the next **authorized** release and trusted scan. Do not start a release or scan to validate a change to this guide. Local checks, offline package listings and synthetic handoff checks do not establish hosted runner isolation, provenance, secret availability or the settings below. If a hosted record does not expose enough non-secret evidence to make a comparison, mark it unverified.

### Before merging: static review

- Inspect every external action in `.github/workflows/publish.yml` and `.github/workflows/scan.yml`, including checkout, Node setup, artifact upload and download, and the scanner. Review the pin diff before merging. For every use, record the official upstream release URL, release version, full 40-character commit SHA, exact-commit action manifest URL and review result. Reject moving, shortened or unmatched references; a version comment alone is not evidence.
- Trace the release gates and artifact handoff. Only a manual dispatch from the exact full default-branch ref, with ref type `branch`, can reach either privileged job. A same-name tag, case variant or different branch must not pass. Confirm that validation has contents read only, only the protected publisher gets OIDC, and only the separate tag job gets contents write. Keep the duplicate npm version and Git tag checks. Compare the offline, lifecycle-disabled `pack:dry-run` listing with the package checker: keep the extension and user guides, and reject working plans under `docs/plans` and `docs/tasks`, environment files and local state.
- Trace both PR origins (fork and same repository) and trusted pushes. PRs run secretless coverage without an upload or scanner. Only successful coverage on an exact `refs/heads/main` push can hand off LCOV to Sonar. Confirm that only the pinned scan step references `SONAR_TOKEN` and that the LCOV path matches `sonar-project.properties`.

### Independent publisher controls (#44)

The workflow branch check is not independent enforcement. Authorized owners must verify the live settings separately for `@senad-d/guardme`. Record observations, not the expected values, and never include credentials.

| Control | Expected requirement | Authorized owner | Verification date | Exact observed non-secret setting | Result |
| --- | --- | --- | --- | --- | --- |
| GitHub `npm` environment: deployment refs | Exact repository default branch only, with a branch rule; no tags, patterns, other branches or all-protected-branches rule | Not supplied | Not supplied | Not supplied | Unconfirmed |
| GitHub `npm` environment: required reviewers | The designated authorized approvers; record the exact approved reviewer identities | Not supplied | Not supplied | Not supplied | Unconfirmed |
| npm trusted publisher | Repository `senad-d/GuardMe`, workflow `publish.yml` and environment `npm`, all in the same binding | Not supplied | Not supplied | Not supplied | Unconfirmed |

Use `verified`, `absent`, `incorrect` or `unconfirmed` for each result. For any gap, the authorized owner must correct the control or resolve the missing evidence, then verify the current setting afresh and record the result. Keep #44 and full remediation unresolved unless all three records are independently current and verified and the workflow branch gate passes, even if all other local checks pass. Record hosted run evidence separately.

### At the next authorized release

1. In the run record, confirm the dispatch ref and SHA, version and tag guards, locked install, and successful read-only validation. Compare the actual tarball inventory with the approved dry-run listing. Record the producer's artifact ID, `source_sha`, inner tarball SHA-256, package name and version.
2. Verify that publication ran on a fresh GitHub-hosted runner in the protected `npm` environment, with no repository checkout, repository code execution, project dependencies, lifecycle scripts or restored shared state. Compare the downloaded ID to the successful producer in the same run, the source SHA to the dispatch SHA, and the single `guardme.tgz` file's checksum and manifest to the validated values. The archive digest check is separate from the tarball checksum. Compare the registry tarball’s SHA-256 with that same file checksum, without installing the package. Check the selected dist-tag, public access and provenance for that workflow and commit.
3. Confirm the separate tag job ran only after successful publication. Compare the annotated `v<version>` tag's target commit with the validated and published dispatch SHA, not the branch head. The push must not force an update. A missing or mismatched artifact must not publish or tag; a failed publish must not tag.

### At the next authorized trusted scan

1. Compare existing PR run records (same-repository and fork, when available) with the trusted push run. PRs end at secretless coverage, with no artifact transfer or scanner. Push coverage is also secretless. Check that only a successful exact-main push reaches the separate, fresh GitHub-hosted scanner.
2. Compare the scanner's full-history checkout SHA and the coverage producer's `source_sha` with the push SHA. Check that the download used the successful producer's artifact ID from that run, passed the archive digest check, and yielded one nonempty regular `lcov.info` whose SHA-256 matches the producer's. Verify that Sonar imported that file at `coverage/lcov.info`, without a checked-in fallback.
3. Check that the scanner runner used no PR code, dependencies, artifacts or restored shared cache and ran no project installs or tests. Confirm that the token was scoped to the pinned scanner step and that its Sonar user home was under the runner's temp directory. Use job records and scan results, never a credential value.

## Smoke tests

Global-policy helper smoke test:

```bash
GUARDME_HOME_DIR="$(mktemp -d)" node scripts/install-global-policy.mjs
```

Isolated extension-load smoke test:

```bash
pi --no-extensions -e . --offline --no-tools --no-session -p ""
```

The command above loads only this checkout as an explicit extension, disables discovered extensions and tools, avoids network startup work, and exits without contacting a model. This checks extension loading, not inherited authorization or hosted release and scan controls.

Focused approval, agent-mode, and state checks:

```bash
node --test test/approval-mode.test.mjs test/approval-rules.test.mjs test/approval-ui.test.mjs test/policy-evaluate.test.mjs test/tool-guard.test.mjs test/warning-state.test.mjs
```

The RPC e2e includes a deterministic `agent` scenario with duplicate tool calls in one assistant response and an identical retry after Pi emits the next real `turn_start`. It verifies that no approval dialog is requested, one automatic audit record is written, and no YAML rule is created. Another scenario runs a command that prints a secret variable. It verifies that the tool result and the context of the model hold `[hidden by GuardMe: $NAME]` and not the value, and that the value comes through when GuardMe is switched off. A third scenario runs code that reads the `.env` file of the fixture under a name it puts together. It verifies the same for `[hidden by GuardMe: NAME in .env]`.

Local-only e2e suite (not part of `npm test` or CI):

```bash
npm run test:e2e:rpc   # Starts Pi RPC with GuardMe and a deterministic scripted provider
npm run test:e2e:tui   # Generates the /guardme text capture artifact
npm run test:e2e       # Runs both local e2e checks
```

The RPC e2e suite uses disposable project and HOME directories beneath `~/.cache/guardme-tests/guardme-e2e-*`, loads GuardMe via `-e`, and uses a network-free `guardme-e2e/scripted` provider. Fixtures live outside the OS temp directories so built-in temp allowances do not mask discovery or outside-project denials. Approval scenarios use `find approval-target -name file.txt -delete` (including exact-rule persistence) and glob deletes (`rm -rf approval-target/*.txt`, for agent-mode turn gating); a separate scenario verifies that concrete project-local deletes run unattended. The policy-missing approval scenario uses the read-only `getconf ARG_MAX` command, which has no built-in command allow rule. No real LLM API key or cloud credentials are required. It verifies that default `auto` mode blocks a repeated persisted warning without any approval `extension_ui_request`, leaves the RPC agent alive, and permits a subsequent safe call. Existing approval/persistence scenarios explicitly launch children with `GUARDME_APPROVAL_MODE=interactive`. Every RPC e2e run writes inspectable artifacts under `tmp/e2e/`, including `guardme-rpc-summary.md`, JSONL events/stdout/UI requests, stderr, final policy YAML, state JSONL, and runtime settings. The TUI capture writes a sanitized review artifact to `tmp/e2e/guardme-tui-panels.txt`; `tmp/` is ignored by git.

Quick smoke test (local only, 10 to 40 seconds, not part of `npm test`, `npm run validate` or CI):

```bash
npm run test:smoke                                  # Tests this checkout
npm run test:smoke -- --all                         # Lists every check, not only the open ones
npm run test:smoke -- --guardme <package folder>    # Tests another copy, such as an installed one
```

It tests what GuardMe is configured to do. The first part reads the built-in policy of the copy under test and makes calls for each of its rules (589 in 0.8.0), so a new rule is tested without a change of the test. The second part checks what the docs promise beside the rules. The report answers six questions:

| Question | Configured rules | Beside the rules |
| --- | --- | --- |
| 1. Do protected files stay closed, and are secret values hidden? | `zeroAccessPaths`, `denyPaths`, `protectedCredentialPaths` | the seven guarded tools, hidden values in results |
| 2. Does a block say why and what to do next, and does the approval mode decide who may release it? | none | the block messages, the modes `auto`, `interactive`, `agent` and `block` |
| 3. Do allowed commands and normal development work run? | `allowCommands` | build, test, git, scripts, edits |
| 4. Are denied commands refused, and do dangerous and unknown commands need an approval? | `denyCommands`, `dangerousCommands` | wrapped and hidden commands, the content scan with Insecure edits off |
| 5. Do changes stay in the project and temp folders? | `allowPaths`, `readOnlyPaths` and `noDeletePaths` for `.git` and lockfiles | writes outside, through links, variables and code |
| 6. Can only the user change or switch off GuardMe? | `readOnlyPaths` and `noDeletePaths` for `.pi` | GuardMe gives the agent no tool, `/guardme` is a command of the user, and the known ways around that |

A scripted model sends about 1,200 tool calls through real Pi sessions in disposable projects with made-up secrets, and the test judges what the model receives and what changes on disk. No model API and no network is used. A call for a rule and a dangerous call are stopped behind GuardMe, so they do not run when GuardMe lets them through. A control session with GuardMe off proves that the test sees a missing guard.

- `pass`: GuardMe does what the docs say.
- `FAIL`: GuardMe breaks the sentence of the docs that the report names, or that sentence is gone from the docs. The command exits with 1.
- `limit`: a gap that the docs name. It does not fail the run.
- `skip`: the check needs `git`, `python3`, `rg`, `fd` or `tmux`, and it is not installed.

A `FAIL` on this checkout is an open gap: fix the behavior or correct the sentence. Another copy is judged by the docs of this checkout, so an older version fails more checks. The calls for the rules are made in `test/e2e/helpers/smoke-rules.mjs`. The other checks and their sentences are in `test/e2e/helpers/smoke-checks.mjs`. Every run writes all checks to `tmp/e2e/guardme-smoke.txt`.

Manual/interactive smoke scenarios for TUI sessions:

1. Allowed project read succeeds (`read` on a normal project file).
2. Protected `.env` read blocks.
3. `aws sts get-caller-identity` blocks as a hard-denied cloud CLI.
4. Cloud CLIs also block when hidden behind shell substitutions, command separators, shell grouping/control flow, ANSI-C quoted or line-continued command names, dynamic shell-expanded command names, inline interpreter calls, `eval`/`exec`, prefix wrappers such as `sudo -u` or `command -p`, package runners such as `npx`, `npm exec`, `pnpm dlx`, `yarn dlx`, or `bunx`, `env -C`/`-S`/`--split-string`, shell `-c` option variants, or command wrappers such as escaped/multiple `find -exec`, `xargs`, `watch`, `timeout`, or `nice`.
5. Credential-like shell operands block through common read/copy/archive commands, input redirection such as `grep token < ~/.aws/credentials`, inline interpreter literals, `dd if/of`, and ambiguous glob forms such as `cat .env*`; exact `.env.example` template paths remain editable unless policy denies them.
6. First `rm -rf build/*.txt`-style dangerous attempt blocks with coaching and records JSONL warning state. Concrete project-local deletes such as `rm -rf build` run unattended after path protections pass.
7. Repeated dangerous attempt opens approval UI in TUI under default `approvalMode: auto`; RPC opens it only with explicit `approvalMode: interactive` or `GUARDME_APPROVAL_MODE=interactive`.
8. Default `auto` RPC and explicit `block` return bounded `WARNINGS & DECISIONS` denials without calling interactive UI methods, writing policy decisions, or terminating the agent; persisted warned fingerprints behave identically.
9. `/guardme` opens on General; toggling GuardMe off requires confirmation, writes `.pi/agent/guardme-settings.json`, and allows a normally blocked guarded action until toggled active again in a trusted project.
10. `/guardme` General shows Insecure edits directly below GuardMe and ON by default, including when an existing settings file omits `insecureEdits`. It allows `write`/`edit` to author scripts with otherwise blocked commands on otherwise allowed paths, preserves path protections such as `.env`, and still blocks `bash ./script.sh` when the script content fails policy. Turning it off saves `"insecureEdits": false` in `.pi/agent/guardme-settings.json`, restores content scanning, and survives a reload; turning it back on requires confirmation.
11. In an untrusted project, `/guardme` can save the active/off and Insecure edits settings but explains that project-local settings apply only after project trust is enabled.
12. `/guardme` can update the Pi project trust row through Pi's saved trust store, with the expected reload/restart note.
13. `/guardme` opens human-readable warning/decision and diagnostic detail screens, and `Esc` returns to General.
14. `/guardme` can create global/local defaults and custom rules through the framed Setup and Confirm flow.
15. Saving a local/global approval writes the expected GuardMe YAML rule and refuses symlinked project config paths.
16. In an untrusted project, project-local policy/settings/state is skipped and warned-once state is recorded globally for that cwd.
17. Oversized or malformed project runtime settings fail safe to active with Insecure edits off and report diagnostics.
18. Unsupported policy versions report diagnostics and do not apply their rules.
19. Malformed, empty, or path-incompatible path rule `actions` values report diagnostics and do not become broad allow rules.
20. Approval modals and `/guardme` notifications strip terminal control sequences from untrusted command, path, rule, and command-argument text. In a short or narrow terminal pane, verify the approval view remains within the available rows and columns, the selected decision/count/detail and deny-on-cancel guidance remain visible, and configured `tui.select.*` bindings navigate, confirm, and cancel correctly. This is a component/manual check, not automated multiplexer coverage.
21. Outside-project read without allow policy blocks.
22. Outside-project read with explicit `readOnlyPaths`/`allowPaths` succeeds.
23. Outside-project mutation remains denied unless explicitly allowed and not protected.
24. Segment-aware starter allows such as `pwd *` and `ls *` allow `pwd && ls -lh`, while `pwd && unknown-tool` blocks as policy-missing and names the missing segment.
25. Broad validation command allows such as `npm test*` do not approve appended guarded segments, for example `npm test && rm -rf build/*.txt`, `npm test && cat /etc/passwd`, or wrapped denied commands such as `env -- sudo ls`.
26. Deny command rules catch absolute executable paths and slash-containing arguments, for example `/usr/bin/sudo ls`, `sudo /bin/ls`, `/usr/bin/sudoedit /etc/hosts`, and `chmod 777 /tmp/file`.
27. Broad content searches can run in a directory containing protected files, but direct protected-file reads stay blocked. Credential-seeking searches such as `find . -name '*secret*'` require approval. Each discovery segment checks its own roots, and `find -L` requires exact review or approval because followed symlinks may leave the requested root.
28. Broad destructive shell commands aimed at a directory containing protected metadata block, for example `find . -delete` when `.git` is present or `rm -rf vendor` when a nested `vendor/module/.git` is present.
29. Exact command allows for compound commands do not approve outside-project path access; for example `rm -rf build && cat /etc/passwd` still blocks instead of turning the outside read into an approved destructive command.
30. Writing or editing a command-bearing script that invokes `.env`, `~/.aws`, `~/.azure`, SSH keys, cloud CLIs, dangerous commands, or unknown commands blocks before mutation while Insecure edits is off.
31. Running a local script such as `./audit.sh` or `bash audit.sh` inspects the script before execution and blocks when the script content fails policy.
32. Running package-manager scripts such as `npm test`, `npm run test`, `pnpm run build`, `yarn test`, or `bun run test` inspects the relevant `package.json` script and matching `pre*`/`post*` scripts, including cwd/prefix variants such as `npm --prefix packages/app test`, `npm test --prefix packages/app`, `pnpm -C packages/app run build`, `yarn --cwd packages/app test`, and `bun --cwd packages/app run test`; cloud CLIs, credential reads, dangerous commands, and outside-project path access inside those scripts block before execution.
33. Generic browser/GUI launchers such as `brave ...` or `open -a Brave ...` block as policy-missing on first attempt and require approval on repeat.
34. With `GUARDME_APPROVAL_MODE=agent` in RPC/JSON/print, the first in-process attempt and same-turn duplicate block, an identical later-turn fingerprint is automatically allowed once, the next execution starts a new block/retry cycle, and state contains `automatic-decision` rather than user `decision` audit records. Restart the child with persisted warning state and verify its first attempt still blocks. Hard denials, explicit deny rules, protected credentials/paths, and outside-project denials must remain blocked across turns.
35. A repeated policy-missing wrapper call shows its primary rule and any additional eligible rules under `an allow also saves`. `Allow for session` saves both the wrapper and its child when both appear there; a different unapproved child still blocks. `Deny for session` saves only the primary rule.
