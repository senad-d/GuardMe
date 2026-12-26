---
"@senad-d/guardme": minor
---

GuardMe inspects code that a shell script or a code file starts.

Before, GuardMe inspected a code file that a call names, and a shell script that another script starts. A one-line shell script around a code file kept the file unread: `python3 x.py` was inspected and refused, while `sh run.sh` with the line `python3 x.py` ran the same file. The same held for `node x.js`, `awk -f x.awk`, `sed -f x.sed`, `npm run x` and `node -e 'CODE'` in a shell script, and for a code file that starts another one (`subprocess.run(["python3", "x.py"])`).

- Code that a shell script starts is opened. A clear danger in it refuses the call: a command that is refused for good, such as `sudo`, or one that your rules deny. What would only ask in a direct call does not stop it. The place of the line makes no difference: behind `NAME=value`, inside `if`, a function, `{ … }`, `( … )` or a heredoc for a shell, behind `cd FOLDER`, or handed to another program (`PAGER='python3 x.py' git log`).
- A script that a code file starts is opened too: a code file, an awk or sed file and a package script, at any depth. A shell script that a code file starts was inspected before.
- A shell script that a shell script starts is found in more places: behind `then`, `else` and `do`, inside `{ … }` and `( … )`, and as `NAME=value sh x.sh`. Before, it was found on a line of its own.
- Each file is inspected once per call. Scripts that start each other end.
- A code file that GuardMe cannot open (over 256 KB, binary) is passed over when a script starts it. Of the code files that a script starts, the first 500 are opened.

Not changed: a file that a package script starts is not opened. `npm run build` with `"build": "./build.sh"` and `npm test` with `"test": "node --test test/*.test.mjs"` are judged by the line in `package.json`, as before. With those files opened, 65 of the 240 package scripts in local repositories that start a file would be stopped, 17 `test` scripts among them. Most hold code GuardMe cannot read to its end.

Also not followed: a code file that is not there when the call starts, because the script builds it first, and a file that the script changes before it starts it.
