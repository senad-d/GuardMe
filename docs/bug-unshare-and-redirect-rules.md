# Bug: `unshare` asks every time, and a session approval breaks when the log file changes

Found 2026-12-03 in Mission (project snote-rerun3): 49 approval prompts, 71 minutes of agents waiting. Agents ran checks network-isolated with `unshare --user --map-current-user --net -- <cmd>`. Fixed in 0.4.3.

## What happened

1. `unshare --user --map-current-user --net -- /usr/bin/npm --version` asked for approval and offered `Saves: unshare * (every unshare command)`. `npm --version` alone needs none. Saving `unshare *` would have allowed any wrapped command, because the wrapped command was never checked.
2. After `Allow for session` on `unshare ... -- node --test ... > /tmp/mission/x/1/first.log 2>&1`, the same command with `> debug.log`, or with no redirect, asked again.

## Cause

1. `wrapperInvokedCommandText` (`src/policy/commands.ts`) did not know `unshare`, so the segment was only `unshare ...`: no allow rule, policy-missing, and `suggestCommandRule` (`src/policy/evaluate.ts`) generalised it to `unshare *`.
2. A redirect is part of its segment (`... ">" /tmp/.../first.log "2>&" 1`). A redirect outside the project makes the segment dangerous, so the saved rule is the exact segment text, redirect included (`coachableDecision`, `src/policy/evaluate.ts`). Rule matching compares rules with `commandSegmentRuleMatchCandidates` (`src/policy/commands.ts`), whose candidates all kept the redirect, so the exact rule matched only that one log path.

## Fix

1. `unshare` is a wrapper (`unshareCommandText`): options are skipped up to `--` or the first non-option (`-S`, `-G`, `-R`, `-w`, `--setgroups`, `--map-user`, ... take a value), and the command is checked as its own segment, like `xvfb-run`. A built-in `unshare *` rule allows the wrapper itself. Without a command, `unshare` starts a shell and is judged as `sh` (asks); `--help`/`--version` only print. `--root`, `--wd` (`-R`, `-w`) change what the command's relative paths mean, and `--net=FILE` style options mount onto a file, so those make the segment dangerous (`riskyWrapperCommandClassification`). Removing a namespace only takes capabilities away; the wrapped command keeps every check it had.
2. `withoutOutputRedirections` (moved from `evaluate.ts` to `commands.ts`, now also dropping `2>&1`-style duplications) builds an extra match candidate without output redirects, and the rule an approval saves leaves them out. Redirect targets stay in the segment's paths, so credential, protected-path, deny and outside-project write checks still run before any command rule is consulted. A wildcard rule such as `cowsay *` already matched any redirect; this gives an exact rule the same reach.

## Not changed

The live dialogs showed `Saves:` prefixes ending at `-- node`. GuardMe 0.4.2 offers either `name *` or the whole segment, never such a prefix, so that text was cut in display, not by GuardMe. `node "$ARG" ... run journey` is allowed by the classifier; any prompt there came from script inspection, not from the scope offer.

## Test

`test/qa-mission-live-gate.test.mjs`: `wrappers: unshare is judged by the command it runs` and `rules: a saved command rule holds whatever its output redirect, and the redirect target is still checked`. Both fail on 777e819.
