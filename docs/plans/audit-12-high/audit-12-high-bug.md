# GuardMe audit 12: High report and regression ledger

Kind: bug

## Purpose and scope

Fix the high findings (59) of security audit 12. Only the high ones now; medium and low come later. Read the code at each cited line before changing it.

B numbers follow `FINAL-REPORT.md` headings. Use static source inspection and inert synthetic inputs only. Never execute fixture commands or inspect real credentials. Changes and exposure are recorded once in the [hardening matrix](audit-12-high-hardening.md#findings).

## Reports

| Id | Reported, in the reporter's words | Where |
| --- | --- | --- |
| B1 | Credentialed workflows execute actions from movable release tags | `FINAL-REPORT.md:22` · F-ba7c5290d9 |
| B2 | Default Docker rule grants access to a privileged daemon without approval | `FINAL-REPORT.md:33` · F-f7b9ff477f |
| B3 | The default shell policy allows commands that print inherited environment values | `FINAL-REPORT.md:45` · F-76d028a966 |
| B4 | Terraform and OpenTofu can display sensitive state under the default wildcard | `FINAL-REPORT.md:57` · F-afe6faf84a |
| B5 | GitHub CLI can disclose the stored token through an unblocked auth subcommand | `FINAL-REPORT.md:69` · F-c28ff0667e |
| B6 | Default file policy leaves Linux process environments readable | `FINAL-REPORT.md:81` · F-526d7212bd |
| B7 | Default Pi wildcard can start a child session without GuardMe | `FINAL-REPORT.md:93` · X-44aced5c89 |
| B8 | Default process inspection can reveal process environments | `FINAL-REPORT.md:105` · X-57441b899e |
| B9 | In-project recursive grep does not check protected descendants | `FINAL-REPORT.md:117` · F-e3d943f1cf |
| B10 | Shell path authorization uses the wrong working directory | `FINAL-REPORT.md:128` · X-073edd0238 |
| B11 | Recursive shell searches skip protected files inside the project | `FINAL-REPORT.md:139` · X-582cce5d1a |
| B12 | Interpreters can execute literal here-string programs without review | `FINAL-REPORT.md:150` · F-7f14b51e4a |
| B13 | Nested commands disappear from policy at the inspection depth limit | `FINAL-REPORT.md:161` · F-ef55fefd2b |
| B14 | Leading redirections hide the executable from command policy | `FINAL-REPORT.md:173` · F-19f244c379 |
| B15 | Shell export listing is not covered by the environment-dump ban | `FINAL-REPORT.md:184` · F-c288b6e819 |
| B16 | Sed and awk programs are treated as ordinary file reads | `FINAL-REPORT.md:195` · F-74c0dedff5 |
| B17 | Filesystem policy does not follow shell working-directory changes | `FINAL-REPORT.md:206` · F-30f67995e5 |
| B18 | Wrapper classification discards ordinary child filesystem accesses | `FINAL-REPORT.md:217` · F-bdb9481e36 |
| B19 | Default-allowed file utilities are missing from path extraction | `FINAL-REPORT.md:228` · F-712d471a3f |
| B20 | Mixed curl transfers lose read authorization for their input files | `FINAL-REPORT.md:239` · X-97bbaa7c0c |
| B21 | Inline interpreter program detection leaves gaps in the cloud CLI hard deny | `FINAL-REPORT.md:251` · X-e2468ddf76 |
| B22 | Inline PHP and Ruby environment access falls outside the dump classifier | `FINAL-REPORT.md:262` · X-4bba7bfd37 |
| B23 | Command denies match redirection syntax instead of the executed arguments | `FINAL-REPORT.md:274` · X-954de597fb |
| B24 | Package script inspection uses redirections as package-manager arguments | `FINAL-REPORT.md:285` · X-f73ed15458 |
| B25 | Inline code inspection can bind a redirection token as program text | `FINAL-REPORT.md:296` · X-5835620f67 |
| B26 | Curl treats access to a privileged daemon socket as a file read | `FINAL-REPORT.md:307` · X-7f90342c93 |
| B27 | An ordinary write can waive curl's explicit review requirement | `FINAL-REPORT.md:319` · F-55ff89302c |
| B28 | Saving approval for one interpreter finding authorizes unreviewed findings | `FINAL-REPORT.md:331` · X-6a81071a62 |
| B29 | The harmless set rule counts arguments that can disappear at runtime | `FINAL-REPORT.md:342` · X-9ecfeadd08 |
| B30 | Quoted heredoc delimiter escape handling can hide trailing commands | `FINAL-REPORT.md:354` · F-cdb1fbd85a |
| B31 | Script arguments are mistaken for interpreter mode switches | `FINAL-REPORT.md:365` · F-595410ab25 |
| B32 | File suffix overrides the interpreter actually executing a script | `FINAL-REPORT.md:376` · F-a94412d050 |
| B33 | Interpreter preload options can run code that is never inspected | `FINAL-REPORT.md:387` · F-7aa751f07b |
| B34 | Direct interpreter file reads never reach path-policy evaluation | `FINAL-REPORT.md:398` · F-6cc85c3bb1 |
| B35 | Relative interpreter mutations bypass path checks | `FINAL-REPORT.md:409` · F-a4e97dca6f |
| B36 | Direct script inspection trusts the extension over the shebang | `FINAL-REPORT.md:420` · X-c14b518fa7 |
| B37 | Interpreter subprocess cwd is omitted from file authorization | `FINAL-REPORT.md:431` · X-19bd12d2a3 |
| B38 | Interpreter script checks miss environment data carried to later output | `FINAL-REPORT.md:442` · X-cd22d8de31 |
| B39 | Lexical normalization hides symlink traversal through parent components | `FINAL-REPORT.md:454` · F-c7e6f44cc2 |
| B40 | Recursive search skips protections anchored at the search root itself | `FINAL-REPORT.md:465` · F-99fdfc374a |
| B41 | A CI-looking line can select the wrong parser for known shell content | `FINAL-REPORT.md:476` · F-88a1013bc0 |
| B42 | Valid Makefile shell forms are omitted from content enforcement | `FINAL-REPORT.md:487` · F-a95328365b |
| B43 | Shell control words suppress executable commands on the same line | `FINAL-REPORT.md:498` · F-e6204cf15c |
| B44 | The default-branch publish check is controlled by the dispatched ref | `FINAL-REPORT.md:509` · F-b22dbb4c75 |
| B45 | Release validation runs with publishing and repository-write permissions | `FINAL-REPORT.md:521` · F-71b93cecfc |
| B46 | Pull request coverage shares a runner with the Sonar credential | `FINAL-REPORT.md:532` · F-1045052e9d |
| B47 | Docker Compose interpolation diagnostics can expose the shell environment | `FINAL-REPORT.md:544` · X-3bcec24abe |
| B48 | GitHub CLI credential-helper operation can return the stored token | `FINAL-REPORT.md:556` · X-64b87046ec |
| B49 | Relative paths are checked from a different directory than execution | `FINAL-REPORT.md:568` · F-4727ca07b2 |
| B50 | Recursive copy does not authorize the files under its source and destination | `FINAL-REPORT.md:579` · F-17e3df8ccf |
| B51 | Exec wrapper mistakes the argument-zero label for the program | `FINAL-REPORT.md:590` · F-ed0970556d |
| B52 | Attached interpreter code arguments can skip inline inspection | `FINAL-REPORT.md:601` · F-764bf87d4b |
| B53 | Archive creation can copy protected descendants into a readable artifact | `FINAL-REPORT.md:612` · X-b28ea28a2e |
| B54 | Curl file uploads are classified as reads at the destination | `FINAL-REPORT.md:623` · F-380f36ee68 |
| B55 | Curl URL globbing can hide a local transfer from the scanner | `FINAL-REPORT.md:635` · F-5343d82160 |
| B56 | Ripgrep preprocessors are treated as passive search options | `FINAL-REPORT.md:647` · F-f229f7162d |
| B57 | GNU grep long-option abbreviations can hide real input files | `FINAL-REPORT.md:658` · F-45afdd4217 |
| B58 | Subprocess inspection checks source escape spellings instead of runtime arguments | `FINAL-REPORT.md:670` · F-25ff179447 |
| B59 | Recursive-search flag detection understates which files grep and ripgrep visit | `FINAL-REPORT.md:681` · F-73398b6f5e |

## Reproduction

| Id | Steps or input | What happens | What should happen |
| --- | --- | --- | --- |
| B1 | An action at a movable tag in either workflow | Mutable action tags in release and scan jobs | Reject it; all external steps have upstream-verified 40-hex commit pins. |
| B2 | Daemon-backed status or administration under defaults or legacy grants | Unqualified Docker family grant | With no independent proof of a restricted daemon, require fresh human review. |
| B3 | Default export listing and an inherited-value template substitution | Unrestricted export and envsubst rules | Listing is hard-denied; substitution never gets an unattended allow. |
| B4 | Sensitive-output mode for either tool, with or without a global directory option | State and routine IaC operations share one grant | Not allowed unattended even if a family matches. |
| B5 | Auth status request with token display and global options | One auth prefix substitutes for output classification | Hard denial before command allows. |
| B6 | Synthetic process and thread environment targets plus canonical aliases, even with explicit allows | Pseudo-files absent from credential protections | Hard denial for each read; no real environment opened. |
| B7 | Pi session or execution request with startup options | Pi family admits child sessions | No unattended authorization or later-turn automatic approval. |
| B8 | Process listing requesting environment fields, or an unknown display format | Process display options unchecked | Deny disclosure and do not auto-allow the unknown mode. |
| B9 | Grep tool on project tree containing a custom zero-access child | Content tool skips in-project descendants | Block before content access, regardless of root allowance. |
| B10 | A directory transition followed by a relative protected target and redirect | One directory supplied for every shell target | Both resolve at the new location and the request is blocked. |
| B11 | Recursive shell search whose project root contains a read-denied file | Shell search reuses outside-only discovery | Deny even with broad command and root allows. |
| B12 | Literal here-string sent to a stdin interpreter | Here-string test depends on substitution | Inspect as code or withhold unattended permission, even without expansion. |
| B13 | Nested inert command beyond the inspection budget with an exact allow | Depth cutoff returns an empty success | Typed failure and hard refusal, not an empty success. |
| B14 | A redirect before a policy-denied fixture command | First redirect mistaken for a whole segment | Keep the executable and target; deny by command. |
| B15 | Parsed builtin listing in direct and wrapped forms with an exact allow | Builtin dump classifier covers only external tools | Hard denial for every listing variant. |
| B16 | A program with extra file or process effects, or unsupported program syntax | Program operands classified as passive data | Require explicit review, never a generic read allow. |
| B17 | Same relative word used on both sides of a directory change and in a scoped wrapper | Path deduplication loses directory provenance | Distinct bases survive; uncertain transitions fail closed. |
| B18 | Low-risk wrapper child with a protected path, plus unknown destination variant | Only dangerous child classifications survive | Keep the child effect and gate uncertainty, never empty success. |
| B19 | Table of default file readers with a policy-only protected operand, including sort, nl, paste and cmp | Generic fallback returns no inputs for readers | Emit each read or require review; none silently pass. |
| B20 | Curl transfer with input and output, then the same file in both roles | Aggregate curl action used for every path | Both actions survive and a read-only denial still blocks. |
| B21 | Supported inline forms with the same prohibited cloud-process fixture | Inline source selection ignores runtime-specific option roles | Select the real program and return the same hard denial for each. |
| B22 | PHP and Ruby inline environment-reporting fixtures plus opaque inline code | Inline environment checks omit language APIs | Hard-deny reports and prevent unattended execution of opaque code. |
| B23 | Denied fixture arguments interleaved with a redirect | Rule candidates include redirect syntax instead of argv | Deny on the executable words; the redirect still has its own effect. |
| B24 | Package script or runner selection with a redirect among the words | Script and child selectors receive redirect tokens | Select the intended script or child and its directory; retain the file check. |
| B25 | Inline program whose option and operand are separated by a redirect | Program operand selected by raw token offset | Inspect the true program as one argument and check the target separately. |
| B26 | Synthetic privileged socket, its canonical alias and an ordinary local endpoint | IPC endpoints classified as ordinary reads | Deny the first two; require endpoint-specific approval for the third. |
| B27 | Indirect curl configuration with otherwise allowed output and a family allow | Path mutation exception cancels mandatory review | Review remains mandatory, with protected paths still taking priority. |
| B28 | Two findings then changed content or identity under identical invocation and an exact rule | Invocation-wide command allow signs off every finding | No inherited consent; each unseen finding needs separate review. |
| B29 | Empty, listing and expansion-dependent set forms | Token count stands in for static set mode | Deny listing and reject any uncertain transition to listing. |
| B30 | Quoted heredoc delimiter containing an unsupported escape before a trailing command | Delimiter quote removal disagrees with shell | Reject the boundary or retain and inspect the trailing command. |
| B31 | File entry followed by a mode-like argument, including an option terminator variant | Whole argv searched for interpreter switches | Still select and inspect the file, not the later argument. |
| B32 | Explicit interpreter with a file named for another language | Extension overrides explicit runtime | Use the invoked runtime's checks or block ambiguous dispatch. |
| B33 | A preload, loader and normal entry in one invocation, including an unresolved variant | Loaders and preloads treated as inert values | Inspect all resolved sources before use and gate unknown code. |
| B34 | Supported file API reading a custom protected literal or computed operand | Recognized reads only tested for credential-like strings | Submit the literal to read policy and gate the unknown case. |
| B35 | Relative script mutation of a read-only or no-delete fixture | Only absolute and home mutations collected | Emit and deny the correct action at its effective target. |
| B36 | Direct file whose suffix disagrees with its shebang or whose runtime is unknown | Suffix chosen before direct-execution shebang | Honor the runtime or refuse, never permit on suffix alone. |
| B37 | Subprocess with a relative input and its own directory, then a dynamic directory | Subprocess reconstruction drops directory options | Resolve the first under the child directory and gate the second. |
| B38 | Script retaining an environment collection for later output, and opaque code with no isolation guarantee | Fixed line window used as environment authorization | Refuse both before execution regardless of intervening lines or saved rules. |
| B39 | Fixture link followed by a parent component, including a not-yet-created leaf | Parent components collapsed before resolving links | Resolve to the actual parent or block, never grant on a lexical shortcut. |
| B40 | Descendant-only rule whose fixed base equals the recursive root | Equal anchored base skipped as disjoint | Detect overlap and enforce the matching protection. |
| B41 | Known shell file or forced shell content containing CI-like text | CI content hint precedes known shell mode | Extract the full shell commands, not a subset of CI run fields. |
| B42 | Make content with a custom recipe prefix or brace-form shell expansion | Only tab recipes and some Make expansions understood | Emit the commands or mark content uninspectable for review. |
| B43 | Control word followed by a command on one logical line with continuation | Leading control word suppresses the rest of a line | Retain executable content and original range for shell analysis. |
| B44 | Tag with the default branch's short name, or dispatch on another branch | Dispatched workflow checks a short ref itself | No privileged jobs; independently require exact branch, approvers and npm binding. |
| B45 | Validation, artifact handoff, publication and tag jobs inspected as a graph | Validation, publishing and tagging share privilege | Separate runners and rights; missing or changed artifact cannot publish or tag. |
| B46 | Pull request and trusted main-push job graphs | PR coverage runner also handles scanner secret | Only trusted push can reach a fresh scanner job; PR tests have no secret or privileged handoff. |
| B47 | Compose environment-report mode with project-selection options | Compose diagnostics inherit general Docker allow | Refuse disclosure before general Docker grants. |
| B48 | Credential-returning helper request with a family or exact allow | Credential helper not covered by auth-token prefix | Hard denial before either grant. |
| B49 | Two directories with same-named scripts or package entries under a scoped directory option | Nested inspection falls back to request root | Inspect the executed file and its targets in that scope or block. |
| B50 | Copy tree with a denied inner source or protected final output, then an uncertain link | Copy operands stop at directory names | Block each unsafe case before copying. |
| B51 | Exec invocation carrying an argument-zero label and a script | Prefix parser lacks exec option arity | All consumers select the script, never the label; unknown option fails closed. |
| B52 | Equivalent separate and attached inline program forms, plus ambiguous compact options | Standalone-option test misses attached program text | Same code source for equivalents and a refusal on ambiguity. |
| B53 | Create-mode archive with an allowed output and protected source subtree | Archive creation modeled as write-only mutation | Emit source reads and output write, blocking the tree before creation. |
| B54 | Local upload and ordinary download in distinct groups with a directory-only destination variant | Local URLs always entered as reads | Write, then read, with mandatory review for an unknown derived name. |
| B55 | Expandable URL with uncertain scheme or local path plus known output | Literal-only scheme test ignores URL expansion | No automatic allow; preserve output and require exact review. |
| B56 | Search specifying a preprocessor in either supported value spelling | Executable search option treated as inert | Emit a mandatory review or refusal, not passive read classification. |
| B57 | GNU long-option abbreviation with a value then a protected file | Unrecognized long options shift operand roles | Keep the file as a read or explicitly gate the uncertain form. |
| B58 | Equivalent literal and escaped subprocess words, then unsupported syntax | Literal decoder covers only a few escapes | Classify identical runtime words alike and mark unsupported decoding unresolved. |
| B59 | Recursive directory mode by option value and repeated visibility flags | Independent exact-flag tests infer visibility | Report actual recursion and hidden reach; gate unknown modes. |

## Cause

| Id | File and symbol | Why | Certainty |
| --- | --- | --- | --- |
| B1 | `.github/workflows/publish.yml:42` · `jobs.publish` | [H1](audit-12-high-hardening.md#findings) · Read `.github/workflows/publish.yml:16–18,24–28,42,45,108–111`; `.github/workflows/scan.yml:29–33,41–44` | high |
| B2 | `src/config/schema.ts:269` · `createBuiltInDefaultPolicy` | [H2](audit-12-high-hardening.md#findings) · Read `src/config/schema.ts:269,698–704`; `src/events/register-guard.ts:264–273`; `src/policy/commands.ts:3128–3142`; `src/policy/evaluate.ts:265–293` | high, conditional |
| B3 | `src/config/schema.ts:287` · `createBuiltInDefaultPolicy` | [H3](audit-12-high-hardening.md#findings) · Read `src/config/schema.ts:287,328`; `src/events/register-guard.ts:264–273`; `src/policy/commands.ts:180`; `src/policy/evaluate.ts:291–293,464–471` | high, conditional |
| B4 | `src/config/schema.ts:390` · `createBuiltInDefaultPolicy` | [H4](audit-12-high-hardening.md#findings) · Read `src/config/schema.ts:390–391,669`; `src/events/register-guard.ts:264–273`; `src/policy/commands.ts:3128–3142`; `src/policy/evaluate.ts:275,291–293` | high, conditional |
| B5 | `src/config/schema.ts:637` · `createBuiltInDefaultPolicy` | [H5](audit-12-high-hardening.md#findings) · Read `src/config/schema.ts:277,637,720`; `src/events/register-guard.ts:264–273`; `src/policy/evaluate.ts:82,265–293` | high, conditional |
| B6 | `src/config/schema.ts:706` · `createBuiltInDefaultPolicy` | [H6](audit-12-high-hardening.md#findings) · Read `src/config/schema.ts:706–753`; `src/events/register-guard.ts:233–253`; `src/policy/evaluate.ts:760,919–927,1439–1458` | high, conditional |
| B7 | `src/config/schema.ts:279` · `createBuiltInDefaultPolicy` | [H7](audit-12-high-hardening.md#findings) · Read `src/config/schema.ts:279,539–541`; `src/events/register-guard.ts:157–161,264–273,467–495`; `src/policy/commands.ts:1220–1225,1791–1802`; `src/policy/evaluate.ts:275–288`; `README.md:97`; `docs/VALIDATION.md:28–33` | high, conditional |
| B8 | `src/config/schema.ts:235` · `createBuiltInDefaultPolicy` | [H8](audit-12-high-hardening.md#findings) · Read `src/config/schema.ts:235`; `src/events/register-guard.ts:264`; `src/policy/commands.ts:180–181,1331–1356,1791–1802,3125–3141`; `src/policy/evaluate.ts:290–293` | high, conditional |
| B9 | `src/events/register-guard.ts:1795` · `outsideSearchTarget` | [H9](audit-12-high-hardening.md#findings) · Read `src/events/register-guard.ts:243–253,1794–1796`; `src/policy/evaluate.ts:87–99,112–122` | high |
| B10 | `src/events/register-guard.ts:1754` · `shellCommandTargets` | [H10](audit-12-high-hardening.md#findings) · Read `src/events/register-guard.ts:264–273,1748–1767`; `src/policy/paths.ts:69–82`; `src/policy/evaluate.ts:87–104,919–927` | high |
| B11 | `src/events/register-guard.ts:1770` · `shellCommandTargets` | [H11](audit-12-high-hardening.md#findings) · Read `src/events/register-guard.ts:160,188–198,265–273,1769–1771,1794–1800`; `src/policy/commands.ts:3089–3091,3188–3195`; `src/policy/recursive-search.ts:24–42`; `src/policy/evaluate.ts:87–118`; `src/config/schema.ts:174–177,504–508` | high |
| B12 | `src/policy/commands.ts:393` · `codeSourceFromArgs` | [H12](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:389–393`; `src/policy/interpreter-scripts.ts:136–143`; `src/policy/evaluate.ts:269–272` | high |
| B13 | `src/policy/commands.ts:478` · `classifyShellCommandInternal` | [H13](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:478,509`; `src/policy/evaluate.ts:208–216` | high |
| B14 | `src/policy/commands.ts:757` · `isRedirectionOnlySegment` | [H14](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:757,2347`; `src/events/register-guard.ts:264`; `src/policy/evaluate.ts:208–210` | high |
| B15 | `src/policy/commands.ts:1331` · `classifyPreWrapperSegment` | [H15](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:180,1331`; `src/policy/evaluate.ts:464–471`; `src/config/schema.ts:287–288` | high |
| B16 | `src/policy/commands.ts:1728` · `classifyReadListSegment` | [H16](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:1728,3550–3575`; `src/config/schema.ts:199–200`; `src/policy/evaluate.ts:281–284` | high |
| B17 | `src/policy/commands.ts:2117` · `aggregateCommandClassification` | [H17](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:1850,2117`; `src/events/register-guard.ts:273,1754` | high |
| B18 | `src/policy/commands.ts:2651` · `riskyWrapperCommandClassification` | [H18](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:557,1219,2650–2651,2664–2685`; `src/events/register-guard.ts:1754`; `src/policy/evaluate.ts:73,257–284,291` | high |
| B19 | `src/policy/commands.ts:3141` · `genericPathOperands` | [H19](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:182,1791,3128–3141`; `src/config/schema.ts:203–205,324`; `src/events/register-guard.ts:1754`; `src/policy/evaluate.ts:87–104` | high |
| B20 | `src/policy/commands.ts:1808` · `segmentClassification` | [H20](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:1448–1466,1804–1813,3119–3122`; `src/policy/curl.ts:52–70`; `src/events/register-guard.ts:1760–1767`; `src/policy/evaluate.ts:97–99,1068–1080`; `docs/POLICY.md:49` | high |
| B21 | `src/policy/commands.ts:3054` · `inlineCodeSnippets` | [H21](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:1256–1268,1307–1329,3044–3069`; `src/events/register-guard.ts:264–273,484–489`; `src/policy/interpreter-scripts.ts:124–142,160–178`; `src/config/schema.ts:187,245–246` | high |
| B22 | `src/policy/commands.ts:181` · `ENV_DUMP_INLINE_CODE_MARKERS` (used by `containsEnvDumpLiteral` at 3405–3407) | [H22](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:181,1268,3044–3057,3405–3407`; `src/events/register-guard.ts:264`; `src/policy/interpreter-scripts.ts:120–148,246–248`; `src/config/schema.ts:347–349`; `src/policy/evaluate.ts:291` | high, conditional |
| B23 | `src/policy/commands.ts:1899` · `addSegmentCommandRuleCandidates` | [H23](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:289,1898–1899`; `src/events/register-guard.ts:264`; `src/policy/evaluate.ts:82,291,1133`; `src/config/schema.ts:639` | high |
| B24 | `src/policy/commands.ts:2522` · `packageScriptExecutionFromSegment` | [H24](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:433,2522,2604,3004,3019`; `src/events/register-guard.ts:264,491,1225,1282`; `src/config/schema.ts:178–182` | high |
| B25 | `src/policy/commands.ts:2747` · `shellCommandString` | [H25](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:549,2361,2747,3054`; `src/events/register-guard.ts:264`; `src/policy/evaluate.ts:78`; `src/policy/interpreter-scripts.ts:131` | high |
| B26 | `src/policy/curl.ts:28` · `LONG_OPTIONS` | [H26](audit-12-high-hardening.md#findings) · Read `src/policy/curl.ts:28,128–160`; `src/events/register-guard.ts:264–273`; `src/policy/commands.ts:1448–1464`; `src/policy/evaluate.ts:275–288,290–293,917–926`; `src/config/schema.ts:172,269,698–704` | high, conditional |
| B27 | `src/policy/evaluate.ts:526` · `segmentRequiresApproval` | [H27](audit-12-high-hardening.md#findings) · Read `src/policy/evaluate.ts:274–291,526,548,1144`; `src/policy/curl.ts:137,143`; `src/policy/commands.ts:1451–1465`; `src/config/schema.ts:173`; `docs/POLICY.md:49` | high |
| B28 | `src/policy/evaluate.ts:143` · `scriptFindingDecision` | [H28](audit-12-high-hardening.md#findings) · Read `src/policy/evaluate.ts:142–156`; `src/events/register-guard.ts:200–216,359–364,484–485,731–740,781–787,841–850,1453–1466`; `src/policy/interpreter-scripts.ts:210–215`; `src/ui/approval-modal.ts:223–232,374–377`; `src/config/write-policy.ts:145–163,667–672` | high |
| B29 | `src/policy/harmless-segments.ts:34` · `isHarmlessShellSegment` | [H29](audit-12-high-hardening.md#findings) · Read `src/policy/harmless-segments.ts:22–35`; `src/events/register-guard.ts:264`; `src/policy/commands.ts:819–833`; `src/policy/evaluate.ts:275–279` | high, conditional |
| B30 | `src/policy/heredocs.ts:242` · `consumeDelimiterEscape` | [H30](audit-12-high-hardening.md#findings) · Read `src/policy/heredocs.ts:61,170,227–248,259–284`; `src/policy/commands.ts:447–462,820–824` | high |
| B31 | `src/policy/interpreter-scripts.ts:131` · `interpreterExecutionsFromTokens` | [H31](audit-12-high-hardening.md#findings) · Read `src/policy/interpreter-scripts.ts:96–100,124–142`; `src/events/register-guard.ts:200–207,484–489`; `src/config/schema.ts:245`; `src/policy/commands.ts:2396` | high |
| B32 | `src/policy/interpreter-scripts.ts:142` · `interpreterExecutionsFromTokens` | [H32](audit-12-high-hardening.md#findings) · Read `src/policy/interpreter-scripts.ts:124–142,185–197,200,275`; `src/events/register-guard.ts:529–535,731–740` | high |
| B33 | `src/policy/interpreter-scripts.ts:173` · `scriptPositionals` | [H33](audit-12-high-hardening.md#findings) · Read `src/policy/interpreter-scripts.ts:79–85,124–142,160–178`; `src/config/schema.ts:187`; `src/events/register-guard.ts:484–489,725–740` | high |
| B34 | `src/policy/interpreter-scripts.ts:289` · `credentialFindings` | [H34](audit-12-high-hardening.md#findings) · Read `src/policy/interpreter-scripts.ts:39–45,200–223,281–303,341–357`; `src/events/register-guard.ts:802–835` | high |
| B35 | `src/policy/interpreter-scripts.ts:346` · `literalPathAccesses` | [H35](audit-12-high-hardening.md#findings) · Read `src/policy/interpreter-scripts.ts:200–209,338–357`; `src/events/register-guard.ts:802–835`; `src/policy/evaluate.ts:1012–1040` | high |
| B36 | `src/policy/interpreter-scripts.ts:187` · `interpreterScriptLanguage` | [H36](audit-12-high-hardening.md#findings) · Read `src/policy/interpreter-scripts.ts:187–197,394–400`; `src/policy/commands.ts:2417–2418`; `src/events/register-guard.ts:529–535,781–808`; `src/policy/harmless-segments.ts:78–92` | high |
| B37 | `src/policy/interpreter-scripts.ts:468` · `subprocessCommand` | [H37](audit-12-high-hardening.md#findings) · Read `src/policy/interpreter-scripts.ts:210–217,372–413,445–471,484–509`; `src/events/register-guard.ts:791–797,869–879,1315–1320` | high |
| B38 | `src/policy/interpreter-scripts.ts:270` · `envDumpFindings` (report anchor at 270; function starts at 271) | [H38](audit-12-high-hardening.md#findings) · Read `src/policy/interpreter-scripts.ts:202–222,270–278`; `src/config/runtime-settings.ts:38–42`; `src/events/register-guard.ts:213–214,484,725–740,781–809`; `src/config/schema.ts:245–246` | high, conditional |
| B39 | `src/policy/paths.ts:79` · `normalizePolicyPath` | [H39](audit-12-high-hardening.md#findings) · Read `src/policy/paths.ts:69–94,229–236`; `src/events/register-guard.ts:264–273,1754–1767,2025–2039`; `src/policy/evaluate.ts:87–104,1521–1542` | high |
| B40 | `src/policy/recursive-search.ts:78` · `protectedRuleUnderRoot` | [H40](audit-12-high-hardening.md#findings) · Read `src/policy/recursive-search.ts:69–98`; `src/events/register-guard.ts:1769–1811,1979–1992`; `src/policy/evaluate.ts:836–861`; `src/config/schema.ts:720` | high |
| B41 | `src/policy/script-content.ts:171` · `extractRecognizedScriptCommands` | [H41](audit-12-high-hardening.md#findings) · Read `src/policy/script-content.ts:112–121,163–186,354–389,670–672,763–766`; `src/events/register-guard.ts:212–214,454–459,529–551,869–887` | high |
| B42 | `src/policy/script-content.ts:263` · `extractMakefileRecipes` | [H42](audit-12-high-hardening.md#findings) · Read `src/policy/script-content.ts:112–121,163–167,261–323`; `src/events/register-guard.ts:212–214,445–459,467–498,854–894`; `src/config/schema.ts:262` | high |
| B43 | `src/policy/script-content.ts:556` · `shellLineLooksEvaluable` | [H43](audit-12-high-hardening.md#findings) · Read `src/policy/script-content.ts:63–76,479–487,541–556`; `src/events/register-guard.ts:212–214,529–551,854–894` | high |
| B44 | `.github/workflows/publish.yml:32` · `jobs.publish` | [H44](audit-12-high-hardening.md#findings) · Read `.github/workflows/publish.yml:3–18,24–42,108–111`; `package.json:61–64` | medium, conditional |
| B45 | `.github/workflows/publish.yml:106` · `jobs.publish` | [H45](audit-12-high-hardening.md#findings) · Read `.github/workflows/publish.yml:16–28,41–42,102–120`; `package.json:48,51,59,70–73`; `package-lock.json:1924–1931` | medium |
| B46 | `.github/workflows/scan.yml:44` · `jobs.sonarqube` | [H46](audit-12-high-hardening.md#findings) · Read `.github/workflows/scan.yml:7–8,17–27,35–44`; `scripts/coverage.mjs:12–22,37–43`; `package.json:52` | medium, conditional |
| B47 | `src/config/schema.ts:269` · `createBuiltInDefaultPolicy` | [H47](audit-12-high-hardening.md#findings) · Read `src/config/schema.ts:269,698`; `src/events/register-guard.ts:264`; `src/policy/commands.ts:1331`; `src/policy/evaluate.ts:291` | medium, conditional |
| B48 | `src/config/schema.ts:637` · `createBuiltInDefaultPolicy` | [H48](audit-12-high-hardening.md#findings) · Read `src/config/schema.ts:277,637,720`; `src/events/register-guard.ts:264–273,1754–1771`; `src/policy/evaluate.ts:82–84,291–293` | medium, conditional |
| B49 | `src/events/register-guard.ts:1318` · `scriptCommandPolicyRequest` | [H49](audit-12-high-hardening.md#findings) · Read `src/events/register-guard.ts:188,271–273,477–492,869–890,1184–1192,1228–1234,1315–1318,1754`; `src/policy/paths.ts:79–82` | medium |
| B50 | `src/policy/commands.ts:1665` · `copyClassification` | [H50](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:1646–1669`; `src/events/register-guard.ts:1754–1771,1833–1838`; `src/config/schema.ts:236`; `src/policy/recursive-search.ts:20–30` | medium |
| B51 | `src/policy/commands.ts:2815` · `skipPrefixWrapper` | [H51](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:195–203,1943–1956,1984–1986,2354–2356,2674–2676,2723–2726,2814–2843`; `src/policy/evaluate.ts:265–266,291–294` | medium |
| B52 | `src/policy/commands.ts:3054` · `inlineCodeSnippets` | [H52](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:357–370,1256–1268,1319–1355,3044–3069`; `src/policy/interpreter-scripts.ts:130–142,160–178`; `src/config/schema.ts:245–246` | medium |
| B53 | `src/policy/commands.ts:1573` · `classifyFilesystemMutationCommand` | [H53](audit-12-high-hardening.md#findings) · Read `src/policy/commands.ts:1573–1574,1673–1690,3128–3139`; `src/events/register-guard.ts:265–273,1754–1771,1835–1839`; `src/policy/evaluate.ts:87–99,117–118`; `src/config/schema.ts:217–219`; `src/policy/recursive-search.ts:24` | medium |
| B54 | `src/policy/curl.ts:214` · `addLocalUrl` | [H54](audit-12-high-hardening.md#findings) · Read `src/policy/curl.ts:21,131,214`; `src/events/register-guard.ts:264`; `src/policy/commands.ts:1449–1453,1804–1810`; `src/policy/evaluate.ts:924,1029` | medium, conditional |
| B55 | `src/policy/curl.ts:210` · `addLocalUrl` | [H55](audit-12-high-hardening.md#findings) · Read `src/policy/curl.ts:64,159–161,210–225`; `src/events/register-guard.ts:264`; `src/policy/commands.ts:1448–1465,3119–3122`; `src/policy/evaluate.ts:87–99,291–294`; `src/config/schema.ts:173` | medium, conditional |
| B56 | `src/policy/grep-args.ts:28` · `RG_LONG_VALUE_OPTIONS` | [H56](audit-12-high-hardening.md#findings) · Read `src/policy/grep-args.ts:28,93–110`; `src/events/register-guard.ts:264`; `src/policy/commands.ts:1727–1729,3186–3192`; `src/config/schema.ts:177`; `src/policy/evaluate.ts:287–293` | medium |
| B57 | `src/policy/grep-args.ts:121` · `readLongOptionValue` | [H57](audit-12-high-hardening.md#findings) · Read `src/policy/grep-args.ts:81–110,121–132,161–172`; `src/events/register-guard.ts:264`; `src/policy/commands.ts:3088–3093,3186–3193`; `src/policy/paths.ts:69–88,229–236`; `src/config/schema.ts:174–175` | medium, conditional |
| B58 | `src/policy/interpreter-scripts.ts:537` · `literalText` | [H58](audit-12-high-hardening.md#findings) · Read `src/policy/interpreter-scripts.ts:445–471,514–540`; `src/events/register-guard.ts:791–797,1308–1338` | medium |
| B59 | `src/policy/recursive-search.ts:36` · `recursiveSearchRoots` | [H59](audit-12-high-hardening.md#findings) · Read `src/policy/recursive-search.ts:22–50,70–84`; `src/events/register-guard.ts:1765–1808`; `src/policy/evaluate.ts:845–849`; `src/config/schema.ts:174–177` | medium |

R60 (high-pre-edit-citations): Before the first edit, compare this ledger with the original High entries. Read all primary and supporting ranges for assigned IDs and every citation to a file you will change, even for supporting work. Grouped ranges merge contiguous lines. Follow moved symbols; stop and report any missing reference.

Record the finding, file, range, current behavior and read-before-write order in task evidence. This includes B44–B46 before any package edit and B7 before editing validation guidance. A later read does not qualify. Certainty reflects the final audit, not a live experiment.

## Fix

| Id | What changes | What stays although it looks related |
| --- | --- | --- |
| B1 | [H1](audit-12-high-hardening.md#fix-per-finding) · Pin and independently verify every action in both job graphs. | Known scanner and checkout versions |
| B2 | [H2](audit-12-high-hardening.md#fix-per-finding) · Limit automatic eligibility to client-only information. No restricted daemon is established; daemon queries require fresh human review. | Client-only help and version |
| B3 | [H3](audit-12-high-hardening.md#fix-per-finding) · Remove automatic substitution and distinguish assignment from listing. | Static non-loader assignments |
| B4 | [H4](audit-12-high-hardening.md#fix-per-finding) · Separate redacted operations from state disclosure by subcommand and mode. | IaC validate and formatting |
| B5 | [H5](audit-12-high-hardening.md#fix-per-finding) · Classify token-returning status with its actual option values before allows. | Ordinary account status |
| B6 | [H6](audit-12-high-hardening.md#fix-per-finding) · Apply process-identity protection to direct and canonical targets centrally. | Non-sensitive process metadata |
| B7 | [H7](audit-12-high-hardening.md#fix-per-finding) · Admit only proven informational Pi modes by default. | Pi help and version |
| B8 | [H8](audit-12-high-hardening.md#fix-per-finding) · Parse only known safe process selections and fields for unattended runs. | Narrow PID and status views |
| B9 | [H9](audit-12-high-hardening.md#fix-per-finding) · Apply the direct read gate to the complete tool search set. | Complete clean searches |
| B10 | [H10](audit-12-high-hardening.md#fix-per-finding) · Bind normalized path effects to their own proven base directory. | In-project directory changes |
| B11 | [H11](audit-12-high-hardening.md#fix-per-finding) · Remove the project exemption for shell content traversal. | Direct named-file reads |
| B12 | [H12](audit-12-high-hardening.md#fix-per-finding) · Classify effective interpreter stdin independently of expansion. | Stdin used as data |
| B13 | [H13](audit-12-high-hardening.md#fix-per-finding) · Propagate an explicit inspection-limit failure to the top-level denial. | Fully inspected nesting |
| B14 | [H14](audit-12-high-hardening.md#fix-per-finding) · Parse words and redirects as different ordered roles. | Redirect-only file checks |
| B15 | [H15](audit-12-high-hardening.md#fix-per-finding) · Hard-deny builtin listing semantics, not just tool names. | Loader restrictions |
| B16 | [H16](audit-12-high-hardening.md#fix-per-finding) · Recognize a bounded pure program subset; gate the remainder. | Pure field selection |
| B17 | [H17](audit-12-high-hardening.md#fix-per-finding) · Carry ordered directory state with scope and effect identity. | Child scope isolation |
| B18 | [H18](audit-12-high-hardening.md#fix-per-finding) · Merge ordinary child effects; never discard unknowns as low risk. | Known wrapper inputs |
| B19 | [H19](audit-12-high-hardening.md#fix-per-finding) · Model default reader operands by utility or withhold unattended permission. | Stdin and literal expressions |
| B20 | [H20](audit-12-high-hardening.md#fix-per-finding) · Build curl accesses directly from each action set. | Separate authorized transfers |
| B21 | [H21](audit-12-high-hardening.md#fix-per-finding) · Route actual runtime code through existing cloud-process checks. | Process-name mentions in prose |
| B22 | [H22](audit-12-high-hardening.md#fix-per-finding) · Unify language environment restrictions and gate arbitrary inline code. | Literal-only output |
| B23 | [H23](audit-12-high-hardening.md#fix-per-finding) · Compare denials to original and effective words without dropping redirects. | Independent redirect denial |
| B24 | [H24](audit-12-high-hardening.md#fix-per-finding) · Select scripts and children from actual package-manager words. | Ordinary script selection |
| B25 | [H25](audit-12-high-hardening.md#fix-per-finding) · Bind the program operand after redirection separation. | Quoted operator text |
| B26 | [H26](audit-12-high-hardening.md#fix-per-finding) · Distinguish local services from reads; check endpoint identity and privilege. | Ordinary HTTP client policy |
| B27 | [H27](audit-12-high-hardening.md#fix-per-finding) · Make review a separate decision prerequisite, never a path exception. | Known output handling |
| B28 | [H28](audit-12-high-hardening.md#fix-per-finding) · Use content- and finding-bound one-call consent, not command sign-off. | Unrelated policy persistence |
| B29 | [H29](audit-12-high-hardening.md#fix-per-finding) · Require proven non-listing set arguments; reject unknown expansion. | Static shell options |
| B30 | [H30](audit-12-high-hardening.md#fix-per-finding) · Use exact delimiter rules or stop on unsupported quoting. | Valid quoted delimiters |
| B31 | [H31](audit-12-high-hardening.md#fix-per-finding) · Stop runtime option interpretation at the true program boundary. | Inline mode before the entry |
| B32 | [H32](audit-12-high-hardening.md#fix-per-finding) · Let an explicit runtime determine inspection language. | Same-language dispatch |
| B33 | [H33](audit-12-high-hardening.md#fix-per-finding) · Treat all executable startup sources as entries, not data. | Non-code option values |
| B34 | [H34](audit-12-high-hardening.md#fix-per-finding) · Emit supported reads and mark unresolved file effects. | Authorized project reads |
| B35 | [H35](audit-12-high-hardening.md#fix-per-finding) · Emit relative mutations for the ordinary runtime path gate. | Permitted project writes |
| B36 | [H36](audit-12-high-hardening.md#fix-per-finding) · Dispatch direct files by shebang and gate unsupported conflicts. | Extensionless dispatch |
| B37 | [H37](audit-12-high-hardening.md#fix-per-finding) · Pass checked child directory metadata through subprocess evaluation. | Inherited parent cwd |
| B38 | [H38](audit-12-high-hardening.md#fix-per-finding) · Refuse inherited-secret exposure at the guard, independent of lexical distance. | Proven non-sensitive programs |
| B39 | [H39](audit-12-high-hardening.md#fix-per-finding) · Walk components before reducing parents or stop on unsafe resolution. | New-file normalization |
| B40 | [H40](audit-12-high-hardening.md#fix-per-finding) · Count equal-base descendant patterns in overlap tests. | Unrelated sibling roots |
| B41 | [H41](audit-12-high-hardening.md#fix-per-finding) · Resolve definite shell and file modes before heuristics. | Real CI extraction |
| B42 | [H42](audit-12-high-hardening.md#fix-per-finding) · Mark any unsupported executable Make construct uninspectable. | Recipe line numbers |
| B43 | [H43](audit-12-high-hardening.md#fix-per-finding) · Give shell analysis the entire logical statement with source span. | Comments and structural lines |
| B44 | [H44](audit-12-high-hardening.md#fix-per-finding) · Use complete branch identity plus independently protected publisher trust. | Approved default-branch dispatch |
| B45 | [H45](audit-12-high-hardening.md#fix-per-finding) · Split read-only validation, verified artifact publishing and tag creation. | Existing publish safeguards |
| B46 | [H46](audit-12-high-hardening.md#fix-per-finding) · Separate secretless coverage from trusted push-only scanning. | Trusted coverage import |
| B47 | [H47](audit-12-high-hardening.md#fix-per-finding) · Deny Compose environment reports even before ordinary daemon review. | Client-only Docker information |
| B48 | [H48](audit-12-high-hardening.md#fix-per-finding) · Reject credential-producing helper modes by semantics. | Ordinary account status |
| B49 | [H49](audit-12-high-hardening.md#fix-per-finding) · Use runtime base for all entry lookups without changing policy root. | Caller-relative script semantics |
| B50 | [H50](audit-12-high-hardening.md#fix-per-finding) · Map each source to its final output, rejecting uncertain traversal. | Known clean file copies |
| B51 | [H51](audit-12-high-hardening.md#fix-per-finding) · Share one option-aware exec result across all consumers. | Simple exec forwarding |
| B52 | [H52](audit-12-high-hardening.md#fix-per-finding) · Resolve attached and separate program options with runtime-specific arity. | Runtime data options |
| B53 | [H53](audit-12-high-hardening.md#fix-per-finding) · Separate creation inputs and output; authorize all descendant reads. | Extraction mode |
| B54 | [H54](audit-12-high-hardening.md#fix-per-finding) · Pair local URL direction and filename with each upload group. | Local download direction |
| B55 | [H55](audit-12-high-hardening.md#fix-per-finding) · Gate uncertain URL expansion independently of known file arguments. | Plain non-expanded URLs |
| B56 | [H56](audit-12-high-hardening.md#fix-per-finding) · Treat executable search options as active, not passive. | Data-only search filters |
| B57 | [H57](audit-12-high-hardening.md#fix-per-finding) · Recognize supported long options exactly or require review. | Full option spellings |
| B58 | [H58](audit-12-high-hardening.md#fix-per-finding) · Decode literal argv faithfully, rejecting unsupported transformations. | Empty, quoted and raw words |
| B59 | [H59](audit-12-high-hardening.md#fix-per-finding) · Use the operand parser's traversal and hidden-file facts everywhere. | Default dot-file exclusion |

## Regression checks

| Id | Behaviour a test must prove | Nearby behaviour that must still hold |
| --- | --- | --- |
| B1 | R1: Reject it; all external steps have upstream-verified 40-hex commit pins. | The pinned scanner and checkout still run their intended versions. |
| B2 | R2: Daemon-backed status requires human review even under legacy grants. | Client-only version and help remain eligible. |
| B3 | R3: Listing is hard-denied; substitution never gets an unattended allow. | A literal, non-loader assignment is still eligible. |
| B4 | R4: Not allowed unattended even if a family matches. | Ordinary validate and formatting remain eligible. |
| B5 | R5: Hard denial before command allows. | Non-secret account status remains usable. |
| B6 | R6: Hard denial for each read; no real environment opened. | An ordinary non-sensitive metadata path still follows policy. |
| B7 | R7: No unattended authorization or later-turn automatic approval. | Pi help and version queries remain available. |
| B8 | R8: Deny disclosure and do not auto-allow the unknown mode. | Static PID and status columns remain usable. |
| B9 | R9: Block before content access, regardless of root allowance. | A complete clean tree remains searchable. |
| B10 | R10: Both resolve at the new location and the request is blocked. | A clean in-project transition keeps its original policy root. |
| B11 | R11: Deny even with broad command and root allows. | Non-recursive access to a clean named file is unchanged. |
| B12 | R12: Inspect as code or withhold unattended permission, even without expansion. | A data-only stdin consumer remains data. |
| B13 | R13: Typed failure and hard refusal, not an empty success. | A fully consumed command at the bound still works. |
| B14 | R14: Keep the executable and target; deny by command. | A true redirect-only segment still checks its file. |
| B15 | R15: Hard denial for every listing variant. | Existing loader-variable restrictions still win. |
| B16 | R16: Require explicit review, never a generic read allow. | Pure selection or field projection on allowed input works. |
| B17 | R17: Distinct bases survive; uncertain transitions fail closed. | A child directory does not change its parent. |
| B18 | R18: Keep the child effect and gate uncertainty, never empty success. | A fully known permitted wrapped read works. |
| B19 | R19: Emit each read or require review; none silently pass. | Stdin and literal expressions are not file operands. |
| B20 | R20: Both actions survive and a read-only denial still blocks. | Independent permitted input and output succeed. |
| B21 | R21: Select the real program and return the same hard denial for each. | An inert mention is not classified as process execution. |
| B22 | R22: Hard-deny reports and prevent unattended execution of opaque code. | A literal-only diagnostic without sensitive effects remains eligible. |
| B23 | R23: Deny on the executable words; the redirect still has its own effect. | An allowed command cannot write a protected redirect. |
| B24 | R24: Select the intended script or child and its directory; retain the file check. | Ordinary package script selection remains unchanged. |
| B25 | R25: Inspect the true program as one argument and check the target separately. | Quoted operator text stays a word. |
| B26 | R26: Deny the first two; require endpoint-specific approval for the third. | Plain network transfers gain no new host restriction. |
| B27 | R27: Review remains mandatory, with protected paths still taking priority. | A simple known output alone can proceed. |
| B28 | R28: No inherited consent; each unseen finding needs separate review. | Hard findings cannot be approved; ordinary command saves still work. |
| B29 | R29: Deny listing and reject any uncertain transition to listing. | Static strict-mode options and fixed positional inputs work. |
| B30 | R30: Reject the boundary or retain and inspect the trailing command. | Supported quoted and tab-stripped documents keep their ranges. |
| B31 | R31: Still select and inspect the file, not the later argument. | Real inline mode selected before the operand remains inline. |
| B32 | R32: Use the invoked runtime's checks or block ambiguous dispatch. | Unambiguous same-language entry points keep working. |
| B33 | R33: Inspect all resolved sources before use and gate unknown code. | Ordinary non-code option values remain data. |
| B34 | R34: Submit the literal to read policy and gate the unknown case. | A permitted ordinary project input remains readable. |
| B35 | R35: Emit and deny the correct action at its effective target. | Known writable relative project output stays eligible. |
| B36 | R36: Honor the runtime or refuse, never permit on suffix alone. | A known extensionless shebang still dispatches. |
| B37 | R37: Resolve the first under the child directory and gate the second. | No override inherits the parent runtime directory. |
| B38 | R38: Refuse both before execution regardless of intervening lines or saved rules. | A proven harmless literal-only program stays eligible. |
| B39 | R39: Resolve to the actual parent or block, never grant on a lexical shortcut. | A simple new file below a real parent still resolves. |
| B40 | R40: Detect overlap and enforce the matching protection. | Unrelated sibling roots stay independent. |
| B41 | R41: Extract the full shell commands, not a subset of CI run fields. | A real workflow still uses CI extraction. |
| B42 | R42: Emit the commands or mark content uninspectable for review. | Simple tab recipes still have accurate line numbers. |
| B43 | R43: Retain executable content and original range for shell analysis. | Pure structure and comments alone add no executable. |
| B44 | R44: Missing owner evidence for any independent control keeps H44 and full remediation open even if the workflow passes. | Authorized default-branch dispatch remains possible. |
| B45 | R45: Separate runners and rights; missing or changed artifact cannot publish or tag. | Keep metadata, version and tag checks, provenance and dist-tag choices. |
| B46 | R46: Only trusted push can reach a fresh scanner job; PR tests have no secret or privileged handoff. | Trusted analysis still imports same-commit coverage. |
| B47 | R47: Refuse disclosure before general Docker grants. | Client-only information remains eligible; daemon status requires review. |
| B48 | R48: Hard denial before either grant. | Plain account status does not return a credential decision. |
| B49 | R49: Inspect the executed file and its targets in that scope or block. | No override continues from the caller, not automatically the script's folder. |
| B50 | R50: Block each unsafe case before copying. | A fully known clean copy leaves unrelated entries untouched. |
| B51 | R51: All consumers select the script, never the label; unknown option fails closed. | Unadorned exec still forwards all actual arguments. |
| B52 | R52: Same code source for equivalents and a refusal on ambiguity. | Options that merely take data are not interpreted as programs. |
| B53 | R53: Emit source reads and output write, blocking the tree before creation. | A clean create is distinct from extraction. |
| B54 | R54: Write, then read, with mandatory review for an unknown derived name. | An ordinary static local download is still a read. |
| B55 | R55: No automatic allow; preserve output and require exact review. | A non-expanded ordinary HTTPS URL remains allowed. |
| B56 | R56: Emit a mandatory review or refusal, not passive read classification. | Ordinary type and glob filters still behave as data. |
| B57 | R57: Keep the file as a read or explicitly gate the uncertain form. | A known full spelling separates text from files. |
| B58 | R58: Classify identical runtime words alike and mark unsupported decoding unresolved. | Quoted spaces, empty words and raw strings retain their semantics. |
| B59 | R59: Report actual recursion and hidden reach; gate unknown modes. | A proven default hidden exclusion is respected. |

## Decisions

| Decision | Chosen | Rejected | Why |
| --- | --- | --- | --- |
| Reproduction | Use the source and a failing policy assertion or job-graph check per report | Run the reported operations | Decisions and static workflow permissions are observable without invoking the programs. |
| Host checks | Keep hosted configuration open until confirmed independently | Treat a workflow condition as external trust | Local inspection cannot prove administrator settings. |

## Open questions

| Question | Who can answer | What waits for it |
| --- | --- | --- |
| Unverified: exact GitHub environment branch rules, reviewers and npm publisher binding (H44) | Authorized GitHub and npm owners | H44 and full remediation remain unresolved until each control is evidenced; owners must correct and reverify gaps. |
| Unverified: hosted secret availability and trusted scanner isolation (H46) | GitHub and Sonar administrators | Hosted confirmation, not local checks |
