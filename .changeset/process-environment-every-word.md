---
"@senad-d/guardme": patch
---

The file of a process environment on Linux (`/proc/<pid>/environ`, `/proc/self/environ`, and the same file of a thread) is refused for every shell command. Before, the refusal held for the commands GuardMe knew to read files: `sort /proc/1/environ`, `nl`, `jq -R .`, `paste` and `sort /proc/*/environ` read it. It now holds for a word of any command, for a pattern that can match such a file, behind a folder change, in a variable, and for the name inside inline code or a script. A listing or a test of the file shows no value and stays allowed.

`cut` runs like every other text utility. 0.7.4 refused each call of it, also `git log --oneline | cut -c1-80`, because GuardMe could not tell which files it read. A protected file is refused for `cut` as for `sort`.

A listing or a test of a file no longer opens it for another command of the same call: with a `denyPaths` rule for `[read]`, `ls closed/one.txt; sort closed/one.txt` is refused.
