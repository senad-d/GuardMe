---
"@senad-d/guardme": patch
---

`zeroAccessPaths` hold for every shell command. GuardMe refuses a command with a word that leads to a protected file (an argument, option value, redirect, variable, pattern or link), and every command except a listing on a folder that holds one, content searches included. A relative name or search counts from every folder the call can start it in. Before, GuardMe checked only the files of commands it knew, and only from the project folder: `sort`, `jq`, `git diff --no-index`, `cp -r` of the folder and `cd src && cat ../../keys.env` got through, and a search of the folder ran after an approval. Code that an interpreter or script runs is still not covered, see `docs/POLICY.md`.
