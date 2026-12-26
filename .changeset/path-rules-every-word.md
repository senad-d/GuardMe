---
"@senad-d/guardme": minor
---

A `denyPaths` rule that denies reading and a `protectedCredentialPaths` rule hold for every shell command that names a file. With `denyPaths: closed/**`, GuardMe refuses `sort closed/one.txt`, `jq . closed/one.txt`, `git add closed/one.txt` and `cd closed && sort one.txt` like `cat closed/one.txt`. Before, these rules held only for the commands GuardMe knew to read files. A listing and a name without a file stay allowed, and so does a text: `echo`, a search pattern, a commit message, the title of a pull request, the name of a test.

A rule that covers every entry of a folder holds for a command that takes the files of the folder. With `closed/**` or `docs/**`, GuardMe refuses `cp -r closed out`, `tar -cf a.tar closed`, `grep -r x closed`, `cp x docs`, `mv x docs`, `rm -rf docs` and `mv docs old`. Before, `cp x docs/` was refused and `cp x docs` ran. A command that only names the folder runs: `npx prettier --check closed`, `git add closed`, `npm --prefix closed ls`. A rule for some files of a folder does not close the folders above them. See "Path rules for every word of a command" in `docs/POLICY.md`.
