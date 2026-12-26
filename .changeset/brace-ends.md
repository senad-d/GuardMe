---
"@senad-d/guardme": minor
---

GuardMe closes six ways to hide a command or a file name from every rule.

- A backslash and a new line between `$`, `<` or `>` and the bracket, quote or `$` behind it are refused. The shell drops both before it reads on, so `echo "$\` + new line + `(sudo ls)"` ran `sudo ls` unseen in every bash version, and `sort $\` + new line + `"keys.env"` read a file under `zeroAccessPaths`.
- `$$` is the shell's process id, and a `{` behind it is text. `echo $${x` ran the command on the next line unseen in every bash version. GuardMe reads it as the shell does now. Between double quotes and inside `${...}`, bash 3.2 and later versions read a bracket behind `$$` in different ways: `echo "$${x"` ran the next line unseen in bash 5, so GuardMe refuses such text where the two readings end at different places. `echo "$${x}"` runs.
- A `${...}` that bash 3.2 ends at another place than later versions is refused. bash 3.2 ends one at the first `}` outside quotes, also inside a `$(...)` or `$((...))`, and ran the line behind `echo ${x:-$((1 }` unseen.
- A bracket outside quotes inside a `${...}` in `$(...)` is refused. bash 3.2 counts it for the end of the substitution and ran the line behind `echo $(x=${y:-)` unseen. `"${y%)}"` between double quotes is read as before.
- A comment inside `$(...)` that ends with a backslash is refused. bash 3.2 joins the next line to it, so the substitution ended later and the text behind it ran.
- `${ command; }`, which bash 5.3 runs, is refused.

A `${...}` that every version ends at the same place is read as before, and a line can go on at any other place.
