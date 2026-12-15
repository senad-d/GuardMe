# GuardMe security audit 12: High findings roadmap

Kind: roadmap

## Purpose and scope

“Fix the high findings (59) of security audit 12. Only the high ones now; medium and low come later. Read the code at each cited line before changing it.”

This is a planning-only roadmap. [roadmap.yaml](roadmap.yaml) is the schedule Mission runs. The [reviewed plan](plan.yaml) supplies requirements, contracts and checks for each delivery, not a single 21-task build. No product, release or account changes are part of publishing this roadmap.

## Goal

Resolve all 59 final High IDs, with a record of the current code read before each change and a benign check of each security invariant. R1–R59 match B1–B59 in the [source ledger](audit-12-high-bug.md#cause) and H1–H59 in the [target matrix](audit-12-high-hardening.md#findings). The original report, stable IDs and current symbols control when lines move.

The target is zero unresolved High findings, not a smaller scan total. Report each missing check and each owner-dependent control separately. Without independent evidence for H44, H44 and full remediation remain open even if the workflow passes local review.

## State today

| What exists | File |
| --- | --- |
| Audit 12 records 59 High findings at revision 23362af01f17b3ee2e3950bbdade53817fcdcdf5. Its incomplete coverage is not a clean-audit claim. | [Baseline](audit-12-high-hardening.md#baseline), from FINAL-REPORT.md:1–16 |
| The reviewed plan spans multiple independent releases of policy and infrastructure changes. | [plan.yaml](plan.yaml), requirements R1–R64 and checks V1–V19 |
| Publication and coverage have separate workflow files but still need internal privilege separation. | `.github/workflows/publish.yml:16–120`, `.github/workflows/scan.yml:17–44` |
| Defaults and the command classifier feed the same policy decision. | `src/config/schema.ts:createBuiltInDefaultPolicy`, `src/policy/commands.ts:classifyShellCommand`, `src/policy/evaluate.ts:evaluatePolicyRequest` |
| Tool mapping, path normalization and traversal form the file access boundary. | `src/events/register-guard.ts:mapToolCallToPolicyRequest`, `src/policy/paths.ts:normalizePolicyPath`, `src/policy/recursive-search.ts:recursiveSearchRoots` |
| Transfer and interpreter inspection already expose facts that later decisions use. | `src/policy/curl.ts:curlFileAccess`, `src/policy/interpreter-scripts.ts:analyzeInterpreterScript`, `src/policy/script-content.ts:extractScriptCommandsFromContent` |
| Consent presentation and persistence already support one-call scopes. | `src/ui/approval-modal.ts:approvalChoices`, `src/config/write-policy.ts:approvalRule` |

## Phases

| Id | Horizon | What the user has when it is done | Size |
| --- | --- | --- | --- |
| workflow-trust | now | Release validation has no publishing or write privileges. Pull-request coverage never shares a runner with authenticated scanning. | 1 day |
| path-identity | next | Direct and shell reads share the same protection for sensitive process files and aliases. | 0.75 days |
| shell-boundaries | next | The shell classifier and rule matcher agree on executable words, input sources and redirect effects. | 1 day |
| child-commands | next | Child effects count even when the child is low risk, and incomplete command inspection cannot authorize execution. | 0.75 days |
| disclosure-gates | next | Listing and credential-returning modes are blocked while known safe assignments and status checks remain eligible. | 0.75 days |
| privilege-gates | next | Docker daemon access, sensitive infrastructure output and unverified child sessions no longer inherit a broad command grant. | 0.75 days |
| execution-scope | next | Identically named files or executables in different directories receive only their own permissions. | 1 day |
| script-locations | later | Package scripts and local entries are inspected in the directory in which they will run. | 0.75 days |
| transfer-policy | later | Transfers retain independent read and write permissions, and ordinary file access cannot grant access to a local service. | 1 day |
| content-search | later | Both search surfaces apply direct read policy to every file they may open, including inside the project. | 1 day |
| file-utilities | later | File utilities check each real input and final output, including files inside copied or archived directories. | 1 day |
| finding-consent | later | A command approval no longer approves other findings or later versions of a script. | 0.75 days |
| runtime-dispatch | later | Inline code, entry files and startup sources are checked under the actual interpreter. | 1 day |
| interpreter-secrets | later | Inline and file-based interpreter programs face the same inherited-secret protections. | 0.75 days |
| interpreter-files | later | Interpreter file reads, mutations and child commands use the same path rules as direct requests. | 1 day |
| script-formats | later | Known shell and Make content receives complete inspection, and the final report names every unresolved High ID. | 1 day |

Sizes are estimates of agent work, not waiting time for merges or owner confirmation.

## Phase detail

### Phase workflow-trust: Separate validation from publishing and scanning

- Outcomes: A verified package passes from read-only validation to an isolated publisher. Tagging is separate. The handoff distinguishes local workflow checks from evidence that the authorized GitHub and npm owners must provide.
- Kinds of plan: hardening, bug, infrastructure
- Left for later: Runtime command and file authorization. Publisher trust remains open wherever evidence is missing.

### Phase path-identity: Authorize the actual filesystem object

- Outcomes: The path resolver respects filesystem component order and preserves both the requested name and checked identity. Ambiguous resolution cannot confer access.
- Kinds of plan: hardening, bug
- Left for later: Per-command working directories and recursive coverage.

### Phase shell-boundaries: Keep shell words and input boundaries intact

- Outcomes: Literal data remains distinct from executable input. Uncertain document boundaries cannot produce an empty success.
- Kinds of plan: hardening, bug
- Left for later: Nested execution, command-family restrictions and runtime-specific source selection.

### Phase child-commands: Preserve nested command effects and inspection limits

- Outcomes: All consumers agree on the program selected by a wrapper. Repeated occurrences remain distinguishable for downstream authorization.
- Kinds of plan: hardening, bug
- Left for later: Directory-specific resolution and family-level capability decisions.

### Phase disclosure-gates: Protect inherited values and account credentials

- Outcomes: The classifier and harmless shortcut share the same decision about whether an argument is static. Human review cannot be replaced by an agent retry.
- Kinds of plan: hardening, bug
- Left for later: Daemon, infrastructure state and child-session permissions.

### Phase privilege-gates: Require review for privileged command families

- Outcomes: Client-only information remains eligible. No restricted daemon has been established, so daemon operations require fresh human review.
- Kinds of plan: hardening, bug
- Left for later: Local service connections made through curl and other file effects.

### Phase execution-scope: Bind each policy decision to its execution directory

- Outcomes: The policy root stays fixed while the runtime base changes. Each scoped decision uses its own targets, access flags and tracked and native facts.
- Kinds of plan: hardening, bug
- Left for later: Package and interpreter lookup in the verified execution scope.

### Phase script-locations: Resolve package and script locations once

- Outcomes: Caller, wrapper, manager and runner directory changes compose once. Manifest discovery and script execution use their respective checked bases.
- Kinds of plan: hardening, bug
- Left for later: Runtime-specific source selection and interpreter effects.

### Phase transfer-policy: Check each transfer and local service independently

- Outcomes: Mandatory review survives known file effects. Privileged and unresolved services are refused; other endpoints require one-call consent.
- Kinds of plan: hardening, bug
- Left for later: Finding-specific interpreter approval and script inspection.

### Phase content-search: Authorize the complete set of search reads

- Outcomes: One set of option facts defines operands and traversal. An incomplete walk cannot count as a clean search.
- Kinds of plan: hardening, bug
- Left for later: Copy and archive traversal and other file-reading utilities.

### Phase file-utilities: Check reader inputs and final copy and archive effects

- Outcomes: Only supported, side-effect-free text operations retain unattended eligibility. A directory grant cannot stand in for all descendants.
- Kinds of plan: hardening, bug
- Left for later: File operations inside interpreted programs.

### Phase finding-consent: Bind consent to one inspected script finding

- Outcomes: Consent covers only the inspected identity, content and displayed finding for the current call. Ordinary command approval scopes remain available.
- Kinds of plan: hardening, bug
- Left for later: Runtime dispatch and the effects reported by each interpreter.

### Phase runtime-dispatch: Inspect the program sources the runtime selects

- Outcomes: File and option boundaries are shared by the classifier and guard. Uncertain dispatch cannot be accepted by ordinary grants.
- Kinds of plan: hardening, bug
- Left for later: Inherited-secret isolation decisions, file APIs and child execution effects.

### Phase interpreter-secrets: Refuse unverified interpreter access to inherited secrets

- Outcomes: The guard refuses opaque exposure when isolation is not independently established. A short text scan cannot prove the environment safe.
- Kinds of plan: hardening, bug
- Left for later: Literal file and child-directory effects and command-bearing content formats.

### Phase interpreter-files: Authorize interpreter files and child working directories

- Outcomes: Supported literal operands retain runtime meaning. Child directories are checked once, and unresolved effects cannot be omitted.
- Kinds of plan: hardening, bug
- Left for later: Format-specific extraction and the cumulative High comparison.

### Phase script-formats: Enforce command-bearing content and reconcile the High set

- Outcomes: The comparison uses the original 59 IDs and separate owner evidence. No claim of full remediation follows from a local pass alone.
- Kinds of plan: hardening, bug
- Left for later: No High finding is deferred by design. Medium and Low remain outside this roadmap.

## Order

| Phases | Can swap or run side by side | Why |
| --- | --- | --- |
| Workflow isolation, path identity and shell boundaries | Can swap; not concurrent | These checks have separate entry points and no shared new API. |
| Capability decisions and directory tracking | Can swap after the common invocation work | Both consume ordered words; one decides permissions, the other binds targets. |
| Search and transfers | Can swap once their shared inputs exist | The effects differ even where the mapper is shared. |
| Utility and interpreter work | Independent when their own prerequisites hold | File traversal and runtime source selection have distinct acceptance checks. |
| Interpreter environment and file effects | Can swap; keep separate reviews | Both use the same runtime selection and retain each other’s denials. |
| Content enforcement and the final comparison | Cannot precede the remaining evidence | Closing the High set requires results from every branch of work. |

The schedule favors complete decisions at the tool boundary over unconnected helper modules. Each phase delivers its part of shared classification, mapping, evaluation and tests together. Mission runs one phase at a time. The dispatcher asks before starting the first; on GitHub, merging each phase’s pull request advances the next eligible one. A stopped or incomplete phase holds subsequent work.

## Risks

| Risk | Phase it threatens | Trigger | What limits it |
| --- | --- | --- | --- |
| A citation moves between merges | Every phase | The current symbol differs from the ledger | Check the original High entry and current behavior before the first edit. Missing or later reads do not count. |
| Local checks mistaken for publisher trust | workflow-trust and script-formats | A control is missing, incorrect or unconfirmed | Require authorized owner evidence per control, correction and reverification. Keep H44 open, not the local job waiting for a deployment. |
| One phase imports an unfinished helper | All policy phases | A shared task in the reviewed plan spans deliveries | Use only the applicable contract slice. Keep each merge testable with current code and conservative decisions on unknowns. |
| Facts transfer between commands | execution-scope and script-locations | Repeated names have different execution bases | Check occurrence-specific facts in either order and confirm successful lookup at the intended base. |
| Working files enter the package or checkout policy | workflow-trust and every merged change | A public package or review diff contains planning inputs or unrelated setup | Apply R61–R64: isolate verification setup, exclude working plans from npm, and never activate hooks. |

## Decisions

| Decision | Chosen | Rejected | Why |
| --- | --- | --- | --- |
| Delivery unit | Small, independently checked changes | Run the reviewed plan as one build | The cross-cutting work exceeds one delivery. Each phase can be reviewed and merged on its own. |
| Traceability | One owning phase per original High ID | Reclassify or count overlapping reports once | Shared fixes still need evidence for every listed ID. |
| Checks | Static source and job-graph review with inert records, mock boundaries and benign temporary files | Live services, real credentials or attack reproduction | Decision results are observable without executing the reported operations. This scope governs the referenced checks too. |
| Evidence | Reconcile pre-edit reads and outcomes cumulatively | Treat an earlier planning read as sufficient | The code at each cited location can change with each merge. |
| Scope | Only High remediation, its necessary verification and directly affected policy wording | Medium, Low, unrelated configuration or a fresh audit | The user deferred other severities. |

## Open questions

| Question | Who can answer | What waits for it |
| --- | --- | --- |
| Unverified: are exact default-branch restrictions and authorized approvers enforced on the GitHub npm environment, and is npm trust bound to this repository, publish.yml and environment? | Authorized GitHub and npm owners | H44 and full remediation. Record the owner, date, setting and result for each control after any corrections. |
| Unverified: what did the hosted Sonar and release jobs actually do? | Authorized workflow owners | Hosted confirmation only. Record it separately; no live run or release is requested. |
