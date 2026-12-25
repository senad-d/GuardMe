---
"@senad-d/guardme": patch
---

A `denyPaths` rule that denies reading and a `protectedCredentialPaths` rule hold for every shell command. With `denyPaths: closed/**`, GuardMe refuses `sort closed/one.txt`, `jq . closed/one.txt`, `git add closed/one.txt` and `cd closed && sort one.txt` like `cat closed/one.txt`. Before, these rules held only for the commands GuardMe knew to read files. A listing, a text and a name without a file stay allowed.

A rule that covers every entry of a folder holds for a command that reads or changes the folder. With `closed/**` or `docs/**`, GuardMe refuses `cp -r closed out`, `tar -cf a.tar closed`, `grep -r x closed`, `cp x docs`, `mv x docs`, `rm -rf docs` and `mv docs old`. Before, `cp x docs/` was refused and `cp x docs` ran. A rule for some files of a folder does not close the folders above them. See "Path rules for every word of a command" in `docs/POLICY.md`.
