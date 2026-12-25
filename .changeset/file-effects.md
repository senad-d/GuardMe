---
"@senad-d/guardme": patch
---

GuardMe checks the files that more default-allowed commands write: the link of `ln`, `wget -O` and `-P`, `unzip -d`, `sort -o`, the second file of `uniq`, `awk '{ print > "file" }'`, and the git forms that name a file of the working tree (`git mv`, `git rm`, `git checkout <tree> -- <file>`, `git restore`, `git clone <url> <folder>`, `git init <folder>`, `git worktree add`). Before, `ln -sf x ~/.bashrc`, `wget -O ~/.bashrc …`, `unzip a.zip -d /etc` and `git mv -f x .pi/guardme.yaml` ran.

`git worktree add ../name` writes outside the project and now needs an `allowPaths` rule for that folder. A git path that only a variable gives stays as it is.

The `.pi` folder that holds GuardMe's policy cannot be removed, moved or replaced by a tool call, and neither can the file that `GUARDME_SESSION_POLICY` names.
