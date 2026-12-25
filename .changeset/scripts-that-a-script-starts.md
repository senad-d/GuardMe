---
"@senad-d/guardme": patch
---

GuardMe inspects code that a shell script or a code file starts.

Before, GuardMe inspected a code file that a call names, and a shell script that another script starts. A one-line shell script around a code file kept the file unread: `python3 x.py` was inspected and refused, while `sh run.sh` with the line `python3 x.py` ran the same file. The same held for `node x.js`, `awk -f x.awk`, `sed -f x.sed`, `npm run x` and `node -e 'CODE'` in a shell script, and for a code file that starts another one (`subprocess.run(["python3", "x.py"])`).

- Code that a shell script starts is inspected like code that the call names. The place of the line makes no difference: behind `NAME=value`, inside `if`, a function, `{ … }`, `( … )` or a heredoc for a shell, behind `cd FOLDER`, or handed to another program (`PAGER='python3 x.py' git log`).
- A script that a code file starts is inspected too: a code file, an awk or sed file and a package script, at any depth. A shell script that a code file starts was inspected before.
- A shell script that a shell script starts is found in more places: behind `then`, `else` and `do`, inside `{ … }` and `( … )`, and as `NAME=value sh x.sh`. Before, it was found on a line of its own.
- Each file is inspected once per call. Scripts that start each other end, and a person is asked once for one piece of code.
- A script that starts more than 500 code files is refused.

Not changed: a file that a package script starts is not opened. `npm run build` with `"build": "./build.sh"` and `npm test` with `"test": "node --test test/*.test.mjs"` are judged by the line in `package.json`, as before. With those files opened, 65 of the 240 package scripts in local repositories that start a file would be stopped, 17 `test` scripts among them. Most hold code GuardMe cannot read to its end.

Also not followed: a code file that is not there when the call starts, because the script builds it first, and a file that the script changes before it starts it.

Changed for existing commands: none measured. Of 7,369 recorded agent commands whose folder still exists, 158 shell scripts and 1,499 code files of local repositories, each run through the whole guard, none gets another outcome. A shell script that starts a code file GuardMe cannot inspect (over 256 KB, or binary) is refused now, as the direct call of that file was before.
