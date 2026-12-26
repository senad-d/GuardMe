---
"@senad-d/guardme": minor
---

GuardMe checks the files that more default-allowed commands write: the link of `ln`, `wget -O` and `-P`, `unzip -d`, `sort -o`, the second file of `uniq`, `awk '{ print > "file" }'`, and the git forms that name a file of the working tree (`git mv`, `git rm`, `git checkout <tree> -- <file>`, `git restore`, `git archive -o`, `--output=`). Before, `ln -sf x ~/.bashrc`, `wget -O ~/.bashrc …`, `unzip a.zip -d /etc` and `git mv -f x .pi/guardme.yaml` ran.

`git clone`, `git init` and `git worktree` run as before, also for a folder outside the project.

A tool call cannot remove or move a `.pi` folder, and it cannot remove, move or replace the file that `GUARDME_SESSION_POLICY` names. Files in `.pi` that neither Pi nor GuardMe loads can be written and removed.
