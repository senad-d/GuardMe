---
"@senad-d/guardme": patch
---

A tool mapped to the `bash` contract with `guardedTools` is judged in the folder it starts its command in. With `cwd`, `workdir`, `workingDirectory` or `working_directory` in its input, GuardMe judges `cd <folder> && <command>`. Before, the folder was ignored: a relative name was judged from the project folder while the program ran elsewhere.
