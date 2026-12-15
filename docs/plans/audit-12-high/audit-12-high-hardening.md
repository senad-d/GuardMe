# GuardMe audit 12: High remediation targets

Kind: hardening

## Purpose and scope

Fix the high findings (59) of security audit 12. Only the high ones now; medium and low come later. Read the code at each cited line before changing it.

Use the final ranking in `security-audits/12/FINAL-REPORT.md` (Findings 1–59), not the original severity. H, B and R numbers 1–59 denote the same report ordinal. The [report ledger](audit-12-high-bug.md#cause) gives all cited locations. No new audit scope, releases or live credential use.

## Baseline

| Measured or found | How | When | Result |
| --- | --- | --- | --- |
| Mission security audit 12, `FINAL-REPORT.md:1–16` | Unit review, second check, cross-unit, lifecycle and variant passes. No reproducible scan invocation recorded; the report merge instruction is not the scan. | `23362af01f17b3ee2e3950bbdade53817fcdcdf5` | Incomplete: 14/14 units; 185 findings, 0 critical, 59 High, 89 Medium, 37 Low. Audit gaps remain outside this comparison. |
| High-only source comparison | Static checks at `FINAL-REPORT.md:22–691` citations; see the report ledger | Planning checkout, same revision per investigator-run | 59/59 anchors present; no claim discarded as stale. No runtime reproduction or fresh full audit. |

## Target

| Measure or rule | Today | Target | Check that decides it |
| --- | --- | --- | --- |
| Reported High findings still unresolved | 59 | 0 of these 59, no severity changes or accepted exceptions | Repeat the same-ID defensive source and regression comparison; list each unresolved or externally unverified item separately. |
| Findings with all cited code read before edits | 59 located in planning | 59/59 checked again by makers | Reconcile source reads to the original High entries and B1–B59, including supporting work. Reject any missing or late read. |

## Findings

| Id | Rank | Area | Where | What is wrong | Cost or exposure | Certainty |
| --- | --- | --- | --- | --- | --- | --- |
| H1 | High | V13 Configuration | `.github/workflows/publish.yml:42` · `jobs.publish` | Mutable action tags in release and scan jobs | Unreviewed code in trusted runners | high |
| H2 | High | V8 Authorization | `src/config/schema.ts:269` · `createBuiltInDefaultPolicy` | Unqualified Docker family grant | Unattended daemon administration | high, conditional |
| H3 | High | V14 Data Protection | `src/config/schema.ts:287` · `createBuiltInDefaultPolicy` | Unrestricted export and envsubst rules | Disclosure of inherited values | high, conditional |
| H4 | High | V14 Data Protection | `src/config/schema.ts:390` · `createBuiltInDefaultPolicy` | State and routine IaC operations share one grant | Sensitive state in command output | high, conditional |
| H5 | High | V14 Data Protection | `src/config/schema.ts:637` · `createBuiltInDefaultPolicy` | One auth prefix substitutes for output classification | Stored token in auth diagnostics | high, conditional |
| H6 | High | V14 Data Protection | `src/config/schema.ts:706` · `createBuiltInDefaultPolicy` | Pseudo-files absent from credential protections | Process and thread environment disclosure | high, conditional |
| H7 | High | V8 Authorization | `src/config/schema.ts:279` · `createBuiltInDefaultPolicy` | Pi family admits child sessions | Loss of parent enforcement | high, conditional |
| H8 | High | V14 Data Protection | `src/config/schema.ts:235` · `createBuiltInDefaultPolicy` | Process display options unchecked | Environment values in process listings | high, conditional |
| H9 | High | V8 Authorization | `src/events/register-guard.ts:1795` · `outsideSearchTarget` | Content tool skips in-project descendants | Protected project file read | high |
| H10 | High | V8 Authorization | `src/events/register-guard.ts:1754` · `shellCommandTargets` | One directory supplied for every shell target | Authorization against a different file | high |
| H11 | High | V8 Authorization | `src/events/register-guard.ts:1770` · `shellCommandTargets` | Shell search reuses outside-only discovery | Protected in-project content read | high |
| H12 | High | V2 Validation and Business Logic | `src/policy/commands.ts:393` · `codeSourceFromArgs` | Here-string test depends on substitution | Executable stdin left unreviewed | high |
| H13 | High | V15 Secure Coding and Architecture | `src/policy/commands.ts:478` · `classifyShellCommandInternal` | Depth cutoff returns an empty success | Executable remainder unchecked | high |
| H14 | High | V2 Validation and Business Logic | `src/policy/commands.ts:757` · `isRedirectionOnlySegment` | First redirect mistaken for a whole segment | Executable omitted from policy | high |
| H15 | High | V14 Data Protection | `src/policy/commands.ts:1331` · `classifyPreWrapperSegment` | Builtin dump classifier covers only external tools | Shell values disclosed by listing | high |
| H16 | High | V8 Authorization | `src/policy/commands.ts:1728` · `classifyReadListSegment` | Program operands classified as passive data | Unreviewed file and process effects | high |
| H17 | High | V8 Authorization | `src/policy/commands.ts:2117` · `aggregateCommandClassification` | Path deduplication loses directory provenance | Different objects treated as one | high |
| H18 | High | V8 Authorization | `src/policy/commands.ts:2651` · `riskyWrapperCommandClassification` | Only dangerous child classifications survive | Ordinary child reads and writes missed | high |
| H19 | High | V5 File Handling | `src/policy/commands.ts:3141` · `genericPathOperands` | Generic fallback returns no inputs for readers | Custom read restrictions ignored | high |
| H20 | High | V8 Authorization | `src/policy/commands.ts:1808` · `segmentClassification` | Aggregate curl action used for every path | Read restriction lost in mixed transfer | high |
| H21 | High | V8 Authorization | `src/policy/commands.ts:3054` · `inlineCodeSnippets` | Inline source selection ignores runtime-specific option roles | Cloud denial missed | high |
| H22 | High | V14 Data Protection | `src/policy/commands.ts:181` · `ENV_DUMP_INLINE_CODE_MARKERS` (used by `containsEnvDumpLiteral` at 3405–3407) | Inline environment checks omit language APIs | Secret-bearing interpreter output | high, conditional |
| H23 | High | V8 Authorization | `src/policy/commands.ts:1899` · `addSegmentCommandRuleCandidates` | Rule candidates include redirect syntax instead of argv | Explicit command deny missed | high |
| H24 | High | V8 Authorization | `src/policy/commands.ts:2522` · `packageScriptExecutionFromSegment` | Script and child selectors receive redirect tokens | Wrong package code selected | high |
| H25 | High | V2 Validation and Business Logic | `src/policy/commands.ts:2747` · `shellCommandString` | Program operand selected by raw token offset | Wrong code inspected | high |
| H26 | High | V8 Authorization | `src/policy/curl.ts:28` · `LONG_OPTIONS` | IPC endpoints classified as ordinary reads | Privileged service access | high, conditional |
| H27 | High | V8 Authorization | `src/policy/evaluate.ts:526` · `segmentRequiresApproval` | Path mutation exception cancels mandatory review | Indirect effects left unreviewed | high |
| H28 | High | V8 Authorization | `src/policy/evaluate.ts:143` · `scriptFindingDecision` | Invocation-wide command allow signs off every finding | New or changed script findings authorized | high |
| H29 | High | V14 Data Protection | `src/policy/harmless-segments.ts:34` · `isHarmlessShellSegment` | Token count stands in for static set mode | Implicit variable listing | high, conditional |
| H30 | High | V2 Validation and Business Logic | `src/policy/heredocs.ts:242` · `consumeDelimiterEscape` | Delimiter quote removal disagrees with shell | Trailing commands hidden from inspection | high |
| H31 | High | V2 Validation and Business Logic | `src/policy/interpreter-scripts.ts:131` · `interpreterExecutionsFromTokens` | Whole argv searched for interpreter switches | File entry point missed | high |
| H32 | High | V2 Validation and Business Logic | `src/policy/interpreter-scripts.ts:142` · `interpreterExecutionsFromTokens` | Extension overrides explicit runtime | Wrong language policy | high |
| H33 | High | V8 Authorization | `src/policy/interpreter-scripts.ts:173` · `scriptPositionals` | Loaders and preloads treated as inert values | Executable dependencies unchecked | high |
| H34 | High | V5 File Handling | `src/policy/interpreter-scripts.ts:289` · `credentialFindings` | Recognized reads only tested for credential-like strings | Policy-only paths read | high |
| H35 | High | V5 File Handling | `src/policy/interpreter-scripts.ts:346` · `literalPathAccesses` | Only absolute and home mutations collected | Relative protected files changed | high |
| H36 | High | V2 Validation and Business Logic | `src/policy/interpreter-scripts.ts:187` · `interpreterScriptLanguage` | Suffix chosen before direct-execution shebang | Direct code routed to an incorrect parser | high |
| H37 | High | V8 Authorization | `src/policy/interpreter-scripts.ts:468` · `subprocessCommand` | Subprocess reconstruction drops directory options | Child authorized at parent location | high |
| H38 | High | V14 Data Protection | `src/policy/interpreter-scripts.ts:270` · `envDumpFindings` (report anchor at 270; function starts at 271) | Fixed line window used as environment authorization | Delayed disclosure of inherited secrets | high, conditional |
| H39 | High | V5 File Handling | `src/policy/paths.ts:79` · `normalizePolicyPath` | Parent components collapsed before resolving links | Wrong canonical policy object | high |
| H40 | High | V8 Authorization | `src/policy/recursive-search.ts:78` · `protectedRuleUnderRoot` | Equal anchored base skipped as disjoint | Descendant protection omitted | high |
| H41 | High | V2 Validation and Business Logic | `src/policy/script-content.ts:171` · `extractRecognizedScriptCommands` | CI content hint precedes known shell mode | Wrong content extractor | high |
| H42 | High | V2 Validation and Business Logic | `src/policy/script-content.ts:263` · `extractMakefileRecipes` | Only tab recipes and some Make expansions understood | Executable Make content skipped | high |
| H43 | High | V2 Validation and Business Logic | `src/policy/script-content.ts:556` · `shellLineLooksEvaluable` | Leading control word suppresses the rest of a line | Additional commands omitted | high |
| H44 | High | V10 OAuth and OIDC | `.github/workflows/publish.yml:32` · `jobs.publish` | Dispatched workflow checks a short ref itself | Untrusted release identity | medium, conditional |
| H45 | High | V8 Authorization | `.github/workflows/publish.yml:106` · `jobs.publish` | Validation, publishing and tagging share privilege | Untrusted validation in release identity | medium |
| H46 | High | V14 Data Protection | `.github/workflows/scan.yml:44` · `jobs.sonarqube` | PR coverage runner also handles scanner secret | Trusted analysis shares PR state | medium, conditional |
| H47 | High | V14 Data Protection | `src/config/schema.ts:269` · `createBuiltInDefaultPolicy` | Compose diagnostics inherit general Docker allow | Interpolation environment disclosure | medium, conditional |
| H48 | High | V14 Data Protection | `src/config/schema.ts:637` · `createBuiltInDefaultPolicy` | Credential helper not covered by auth-token prefix | Stored credentials returned | medium, conditional |
| H49 | High | V8 Authorization | `src/events/register-guard.ts:1318` · `scriptCommandPolicyRequest` | Nested inspection falls back to request root | Wrong script or target inspected | medium |
| H50 | High | V5 File Handling | `src/policy/commands.ts:1665` · `copyClassification` | Copy operands stop at directory names | Descendants read or overwritten | medium |
| H51 | High | V2 Validation and Business Logic | `src/policy/commands.ts:2815` · `skipPrefixWrapper` | Prefix parser lacks exec option arity | Wrong executable checked | medium |
| H52 | High | V2 Validation and Business Logic | `src/policy/commands.ts:3054` · `inlineCodeSnippets` | Standalone-option test misses attached program text | Inline checks omitted | medium |
| H53 | High | V5 File Handling | `src/policy/commands.ts:1573` · `classifyFilesystemMutationCommand` | Archive creation modeled as write-only mutation | Protected content bundled | medium |
| H54 | High | V5 File Handling | `src/policy/curl.ts:214` · `addLocalUrl` | Local URLs always entered as reads | Write policy omitted for upload | medium, conditional |
| H55 | High | V2 Validation and Business Logic | `src/policy/curl.ts:210` · `addLocalUrl` | Literal-only scheme test ignores URL expansion | Local transfer unclassified | medium, conditional |
| H56 | High | V8 Authorization | `src/policy/grep-args.ts:28` · `RG_LONG_VALUE_OPTIONS` | Executable search option treated as inert | Unreviewed child execution | medium |
| H57 | High | V2 Validation and Business Logic | `src/policy/grep-args.ts:121` · `readLongOptionValue` | Unrecognized long options shift operand roles | Real search input omitted | medium, conditional |
| H58 | High | V2 Validation and Business Logic | `src/policy/interpreter-scripts.ts:537` · `literalText` | Literal decoder covers only a few escapes | Different child argv evaluated | medium |
| H59 | High | V8 Authorization | `src/policy/recursive-search.ts:36` · `recursiveSearchRoots` | Independent exact-flag tests infer visibility | Visited files absent from search checks | medium |

## Fix per finding

| Id | Change | What it could break | Finding it must not reopen |
| --- | --- | --- | --- |
| H1 | Pin and independently verify every action in both job graphs. | Known scanner and checkout versions | H45 |
| H2 | Limit automatic eligibility to client-only information. No restricted daemon is established; daemon queries require fresh human review. | Client-only help and version | H47 |
| H3 | Remove automatic substitution and distinguish assignment from listing. | Static non-loader assignments | H15 |
| H4 | Separate redacted operations from state disclosure by subcommand and mode. | IaC validate and formatting | H2 |
| H5 | Classify token-returning status with its actual option values before allows. | Ordinary account status | H48 |
| H6 | Apply process-identity protection to direct and canonical targets centrally. | Non-sensitive process metadata | H39 |
| H7 | Admit only proven informational Pi modes by default. | Pi help and version | H2 |
| H8 | Parse only known safe process selections and fields for unattended runs. | Narrow PID and status views | H6 |
| H9 | Apply the direct read gate to the complete tool search set. | Complete clean searches | H11 |
| H10 | Bind normalized path effects to their own proven base directory. | In-project directory changes | H17 |
| H11 | Remove the project exemption for shell content traversal. | Direct named-file reads | H9 |
| H12 | Classify effective interpreter stdin independently of expansion. | Stdin used as data | H25 |
| H13 | Propagate an explicit inspection-limit failure to the top-level denial. | Fully inspected nesting | H18 |
| H14 | Parse words and redirects as different ordered roles. | Redirect-only file checks | H23 |
| H15 | Hard-deny builtin listing semantics, not just tool names. | Loader restrictions | H29 |
| H16 | Recognize a bounded pure program subset; gate the remainder. | Pure field selection | H19 |
| H17 | Carry ordered directory state with scope and effect identity. | Child scope isolation | H10 |
| H18 | Merge ordinary child effects; never discard unknowns as low risk. | Known wrapper inputs | H13 |
| H19 | Model default reader operands by utility or withhold unattended permission. | Stdin and literal expressions | H16 |
| H20 | Build curl accesses directly from each action set. | Separate authorized transfers | H27 |
| H21 | Route actual runtime code through existing cloud-process checks. | Process-name mentions in prose | H52 |
| H22 | Unify language environment restrictions and gate arbitrary inline code. | Literal-only output | H38 |
| H23 | Compare denials to original and effective words without dropping redirects. | Independent redirect denial | H14 |
| H24 | Select scripts and children from actual package-manager words. | Ordinary script selection | H49 |
| H25 | Bind the program operand after redirection separation. | Quoted operator text | H21 |
| H26 | Distinguish local services from reads; check endpoint identity and privilege. | Ordinary HTTP client policy | H2 |
| H27 | Make review a separate decision prerequisite, never a path exception. | Known output handling | H20 |
| H28 | Use content- and finding-bound one-call consent, not command sign-off. | Unrelated policy persistence | H38 |
| H29 | Require proven non-listing set arguments; reject unknown expansion. | Static shell options | H15 |
| H30 | Use exact delimiter rules or stop on unsupported quoting. | Valid quoted delimiters | H12 |
| H31 | Stop runtime option interpretation at the true program boundary. | Inline mode before the entry | H52 |
| H32 | Let an explicit runtime determine inspection language. | Same-language dispatch | H36 |
| H33 | Treat all executable startup sources as entries, not data. | Non-code option values | H31 |
| H34 | Emit supported reads and mark unresolved file effects. | Authorized project reads | H35 |
| H35 | Emit relative mutations for the ordinary runtime path gate. | Permitted project writes | H39 |
| H36 | Dispatch direct files by shebang and gate unsupported conflicts. | Extensionless dispatch | H32 |
| H37 | Pass checked child directory metadata through subprocess evaluation. | Inherited parent cwd | H49 |
| H38 | Refuse inherited-secret exposure at the guard, independent of lexical distance. | Proven non-sensitive programs | H22 |
| H39 | Walk components before reducing parents or stop on unsafe resolution. | New-file normalization | H6 |
| H40 | Count equal-base descendant patterns in overlap tests. | Unrelated sibling roots | H59 |
| H41 | Resolve definite shell and file modes before heuristics. | Real CI extraction | H43 |
| H42 | Mark any unsupported executable Make construct uninspectable. | Recipe line numbers | H41 |
| H43 | Give shell analysis the entire logical statement with source span. | Comments and structural lines | H14 |
| H44 | Check full branch identity. Authorized owners must enforce exact default-branch and reviewer restrictions on GitHub’s npm environment and bind npm trust to the repository, workflow and environment. Correct and reverify any gaps. | Approved default-branch dispatch | H45 |
| H45 | Split read-only validation, verified artifact publishing and tag creation. | Existing publish safeguards | H1 |
| H46 | Separate secretless coverage from trusted push-only scanning. | Trusted coverage import | H1 |
| H47 | Deny Compose environment reports even before ordinary daemon review. | Client-only Docker information | H3 |
| H48 | Reject credential-producing helper modes by semantics. | Ordinary account status | H5 |
| H49 | Use runtime base for all entry lookups without changing policy root. | Caller-relative script semantics | H10 |
| H50 | Map each source to its final output, rejecting uncertain traversal. | Known clean file copies | H53 |
| H51 | Share one option-aware exec result across all consumers. | Simple exec forwarding | H14 |
| H52 | Resolve attached and separate program options with runtime-specific arity. | Runtime data options | H21 |
| H53 | Separate creation inputs and output; authorize all descendant reads. | Extraction mode | H50 |
| H54 | Pair local URL direction and filename with each upload group. | Local download direction | H20 |
| H55 | Gate uncertain URL expansion independently of known file arguments. | Plain non-expanded URLs | H27 |
| H56 | Treat executable search options as active, not passive. | Data-only search filters | H57 |
| H57 | Recognize supported long options exactly or require review. | Full option spellings | H59 |
| H58 | Decode literal argv faithfully, rejecting unsupported transformations. | Empty, quoted and raw words | H37 |
| H59 | Use the operand parser's traversal and hidden-file facts everywhere. | Default dot-file exclusion | H40 |

## Proof

| Id | Check that shows it is fixed | Measurement to repeat |
| --- | --- | --- |
| H1 | R1: Reject it; all external steps have upstream-verified 40-hex commit pins. | Recheck F-ba7c5290d9 at jobs.publish |
| H2 | R2: Daemon-backed status requires human review even under legacy grants. | Recheck F-f7b9ff477f at createBuiltInDefaultPolicy |
| H3 | R3: Listing is hard-denied; substitution never gets an unattended allow. | Recheck F-76d028a966 at createBuiltInDefaultPolicy |
| H4 | R4: Not allowed unattended even if a family matches. | Recheck F-afe6faf84a at createBuiltInDefaultPolicy |
| H5 | R5: Hard denial before command allows. | Recheck F-c28ff0667e at createBuiltInDefaultPolicy |
| H6 | R6: Hard denial for each read; no real environment opened. | Recheck F-526d7212bd at createBuiltInDefaultPolicy |
| H7 | R7: No unattended authorization or later-turn automatic approval. | Recheck X-44aced5c89 at createBuiltInDefaultPolicy |
| H8 | R8: Deny disclosure and do not auto-allow the unknown mode. | Recheck X-57441b899e at createBuiltInDefaultPolicy |
| H9 | R9: Block before content access, regardless of root allowance. | Recheck F-e3d943f1cf at outsideSearchTarget |
| H10 | R10: Both resolve at the new location and the request is blocked. | Recheck X-073edd0238 at shellCommandTargets |
| H11 | R11: Deny even with broad command and root allows. | Recheck X-582cce5d1a at shellCommandTargets |
| H12 | R12: Inspect as code or withhold unattended permission, even without expansion. | Recheck F-7f14b51e4a at codeSourceFromArgs |
| H13 | R13: Typed failure and hard refusal, not an empty success. | Recheck F-ef55fefd2b at classifyShellCommandInternal |
| H14 | R14: Keep the executable and target; deny by command. | Recheck F-19f244c379 at isRedirectionOnlySegment |
| H15 | R15: Hard denial for every listing variant. | Recheck F-c288b6e819 at classifyPreWrapperSegment |
| H16 | R16: Require explicit review, never a generic read allow. | Recheck F-74c0dedff5 at classifyReadListSegment |
| H17 | R17: Distinct bases survive; uncertain transitions fail closed. | Recheck F-30f67995e5 at aggregateCommandClassification |
| H18 | R18: Keep the child effect and gate uncertainty, never empty success. | Recheck F-bdb9481e36 at riskyWrapperCommandClassification |
| H19 | R19: Emit each read or require review; none silently pass. | Recheck F-712d471a3f at genericPathOperands |
| H20 | R20: Both actions survive and a read-only denial still blocks. | Recheck X-97bbaa7c0c at segmentClassification |
| H21 | R21: Select the real program and return the same hard denial for each. | Recheck X-e2468ddf76 at inlineCodeSnippets |
| H22 | R22: Hard-deny reports and prevent unattended execution of opaque code. | Recheck X-4bba7bfd37 at containsEnvDumpLiteral |
| H23 | R23: Deny on the executable words; the redirect still has its own effect. | Recheck X-954de597fb at addSegmentCommandRuleCandidates |
| H24 | R24: Select the intended script or child and its directory; retain the file check. | Recheck X-f73ed15458 at packageScriptExecutionFromSegment |
| H25 | R25: Inspect the true program as one argument and check the target separately. | Recheck X-5835620f67 at shellCommandString |
| H26 | R26: Deny the first two; require endpoint-specific approval for the third. | Recheck X-7f90342c93 at LONG_OPTIONS |
| H27 | R27: Review remains mandatory, with protected paths still taking priority. | Recheck F-55ff89302c at segmentRequiresApproval |
| H28 | R28: No inherited consent; each unseen finding needs separate review. | Recheck X-6a81071a62 at scriptFindingDecision |
| H29 | R29: Deny listing and reject any uncertain transition to listing. | Recheck X-9ecfeadd08 at isHarmlessShellSegment |
| H30 | R30: Reject the boundary or retain and inspect the trailing command. | Recheck F-cdb1fbd85a at consumeDelimiterEscape |
| H31 | R31: Still select and inspect the file, not the later argument. | Recheck F-595410ab25 at interpreterExecutionsFromTokens |
| H32 | R32: Use the invoked runtime's checks or block ambiguous dispatch. | Recheck F-a94412d050 at interpreterExecutionsFromTokens |
| H33 | R33: Inspect all resolved sources before use and gate unknown code. | Recheck F-7aa751f07b at scriptPositionals |
| H34 | R34: Submit the literal to read policy and gate the unknown case. | Recheck F-6cc85c3bb1 at credentialFindings |
| H35 | R35: Emit and deny the correct action at its effective target. | Recheck F-a4e97dca6f at literalPathAccesses |
| H36 | R36: Honor the runtime or refuse, never permit on suffix alone. | Recheck X-c14b518fa7 at interpreterScriptLanguage |
| H37 | R37: Resolve the first under the child directory and gate the second. | Recheck X-19bd12d2a3 at subprocessCommand |
| H38 | R38: Refuse both before execution regardless of intervening lines or saved rules. | Recheck X-cd22d8de31 at envDumpFindings |
| H39 | R39: Resolve to the actual parent or block, never grant on a lexical shortcut. | Recheck F-c7e6f44cc2 at normalizePolicyPath |
| H40 | R40: Detect overlap and enforce the matching protection. | Recheck F-99fdfc374a at protectedRuleUnderRoot |
| H41 | R41: Extract the full shell commands, not a subset of CI run fields. | Recheck F-88a1013bc0 at extractRecognizedScriptCommands |
| H42 | R42: Emit the commands or mark content uninspectable for review. | Recheck F-a95328365b at extractMakefileRecipes |
| H43 | R43: Retain executable content and original range for shell analysis. | Recheck F-e6204cf15c at shellLineLooksEvaluable |
| H44 | R44: Record authorized owner confirmation for each external setting. Any absent, incorrect or unconfirmed control blocks H44 and the zero-unresolved target even after local checks pass. | Recheck F-b22dbb4c75 at jobs.publish and the independent settings after correction. |
| H45 | R45: Separate runners and rights; missing or changed artifact cannot publish or tag. | Recheck F-71b93cecfc at jobs.publish |
| H46 | R46: Only trusted push can reach a fresh scanner job; PR tests have no secret or privileged handoff. | Recheck F-1045052e9d at jobs.sonarqube |
| H47 | R47: Refuse disclosure before general Docker grants. | Recheck X-3bcec24abe at createBuiltInDefaultPolicy |
| H48 | R48: Hard denial before either grant. | Recheck X-64b87046ec at createBuiltInDefaultPolicy |
| H49 | R49: Inspect the executed file and its targets in that scope or block. | Recheck F-4727ca07b2 at scriptCommandPolicyRequest |
| H50 | R50: Block each unsafe case before copying. | Recheck F-17e3df8ccf at copyClassification |
| H51 | R51: All consumers select the script, never the label; unknown option fails closed. | Recheck F-ed0970556d at skipPrefixWrapper |
| H52 | R52: Same code source for equivalents and a refusal on ambiguity. | Recheck F-764bf87d4b at inlineCodeSnippets |
| H53 | R53: Emit source reads and output write, blocking the tree before creation. | Recheck X-b28ea28a2e at classifyFilesystemMutationCommand |
| H54 | R54: Write, then read, with mandatory review for an unknown derived name. | Recheck F-380f36ee68 at addLocalUrl |
| H55 | R55: No automatic allow; preserve output and require exact review. | Recheck F-5343d82160 at addLocalUrl |
| H56 | R56: Emit a mandatory review or refusal, not passive read classification. | Recheck F-f229f7162d at RG_LONG_VALUE_OPTIONS |
| H57 | R57: Keep the file as a read or explicitly gate the uncertain form. | Recheck F-45afdd4217 at readLongOptionValue |
| H58 | R58: Classify identical runtime words alike and mark unsupported decoding unresolved. | Recheck F-25ff179447 at literalText |
| H59 | R59: Report actual recursion and hidden reach; gate unknown modes. | Recheck F-73398b6f5e at recursiveSearchRoots |

## Accepted

None.

## Decisions

| Decision | Chosen | Rejected | Why |
| --- | --- | --- | --- |
| Baseline | Repeat the 59 static checks and local regressions | Treat an unrelated scanner total as the baseline | The incomplete audit is a fixed list, not a clean bill of health. |
| Policy uncertainty | Preserve known hard denials; block ambiguous executable boundaries and incomplete file coverage | Infer no effect from no extracted paths | Silence is not evidence that access is safe. |
| Execution boundary | Refuse unsafe inherited-environment runs at `register-guard.ts:evaluateGuardedToolCall` | Alter the host or trust a bounded text scan | The hook can block calls, not attest Pi child environment isolation. |
| Interpreter consent | One call per reviewed finding with canonical identity and digest | Persistent invocation grants | A later inspection must stand on its own. |

## Open questions

| Question | Who can answer | What waits for it |
| --- | --- | --- |
| Unverified: exact GitHub environment branch rules, reviewers and npm publisher binding (H44) | Authorized GitHub and npm owners | H44 and full remediation remain unresolved until each control is evidenced; owners must correct and reverify gaps. |
| Unverified: hosted secret availability and trusted scanner isolation (H46) | GitHub and Sonar administrators | Hosted confirmation, not local checks |
| Unverified: exact original scan command and any later independent rerun | Audit operator | Comparability of a new audit, not the fixed-ID comparison |
