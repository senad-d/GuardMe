---
"@senad-d/guardme": patch
---

GuardMe judges a path behind a link that the same call makes at the place the link leads to.

Before, a link that an earlier command of a call made hid where a later command landed. GuardMe judged `out/guardme.yaml` as a new file, because `out` did not exist when it checked. `ln -s .pi out && echo x > out/guardme.yaml` replaced GuardMe's own policy, `ln -s docs d && echo x > d/a.md` wrote under `readOnlyPaths: docs/**`, and `ln -s /etc e && echo x > e/x` wrote outside the project. A hard link gave a protected file a second name: after `ln .pi/guardme.yaml x.yaml`, `echo x > x.yaml` in a later call changed the policy.

Symbolic links:

- A path at or behind a link that `ln -s` makes in the same call is judged at the name as typed and at the place the link leads to. A refusal has the reason of the rule and names the file the command reaches.
- This holds behind `cd`, for a link to a link, for `env ln` and `bash -c 'ln …'`, in a shell script, for a path that inline code or a script file names in full, and in a command handed to another program.
- A copy that keeps links (`cp -R`, `cp -a`, `cp -P`, `mv`, `rsync -a`), `cp -s`, and a link that an archive unpacks are read the same way. So is a link under a new name: `ln -s docs a && mv a b && echo x > b/a.md`.
- A command that removes, moves or replaces the link itself does not reach behind it: `rm d`, `mv d e`, `ln -sfn other d`.
- GuardMe works out where the link is made from what is there when the command runs: `ln -s ../docs dist` makes `dist/docs` when `dist` is a folder or an earlier `mkdir` makes it, and `dist` when nothing or a file is there.

A target the call does not give:

- GuardMe reads a target that the call spells in another way: a name the call sets once to a plain text (`T=docs; ln -s $T d`), `$(pwd)`, and a pattern or braces that match files (`ln -s doc* d`).
- For a target from another variable or from `$(…)`, the link is made and a read through it runs. A command of the same call that changes a file behind it is refused: `ln -s "$DIR" out && echo x > out/file`. The reason says to make the link in a call of its own, or to write its target in full. No person is asked.
- A program that GuardMe does not read (a script, a package script, `make`, `git stash`) can remove or make a folder before the link is made. Then GuardMe counts the name as the link and as a folder that holds it, and a refusal names the two ways out: end the folder name with `/`, or name the link in full.
- Code that changes GuardMe's own files or a git hook through a link is refused like the same code with the full name: `ln -s .pi out && python3 -c "open('out/guardme.yaml','w')"`.

Hard links:

- `ln FILE NAME` and `cp -l FILE NAME` need the right to write the file they name. `ln docs/a.md copy.md` and `ln .pi/guardme.yaml x.yaml` are refused, `ln one.txt two.txt` runs.
- `rsync --link-dest=FOLDER` needs the right to write the files of that folder.

Changed for existing commands:

- A copy or an archive that lands behind a link of the same call is judged where the link leads, and runs when nothing there is protected: `ln -s src out && tar -xf a.tar -C out`, `ln -s src out && cp -r lib out/`. 0.7.5 asked a person for each of these calls. When it cannot read the link (`ln -s "$dir" out && …`), the call is refused, where it asked a person before.
- A link to a place the call may use changes nothing: `ln -s src s && echo x > s/new.ts`, `ln -s docs d && cat d/a.md` and `ln -s .pi out` run as before.

Not followed: a read behind a link GuardMe cannot read, a link that code makes, a copy of a link whose source only a variable names, and a link from an archive GuardMe cannot read.

On 12,952 recorded commands no outcome changes. Six of them make a link, and none makes a hard link.
