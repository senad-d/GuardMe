---
"@senad-d/guardme": patch
---

`git restore` and `git checkout` of a whole `.pi` folder are refused, like a restore of `.pi/guardme.yaml`: `git restore --source=HEAD .pi`, `git checkout HEAD -- .pi`, `git restore '.pi/*'`, `cd .pi && git restore .`. `git checkout .pi/guardme.yaml` without `--` is refused too. Before, an agent could put a policy file into a commit without writing it in the project, and then bring it in with the folder.

A restore of the project or of another folder (`git restore .`, `git restore src`), of a file in `.pi` that neither Pi nor GuardMe loads, and `git restore --staged .pi` run as before.

`git mv` and `git rm` of a `.pi` folder, and `git mv own .pi`, are refused like `mv` and `rm` of it. They ran before, although `SECURITY.md` says that a delete or move of the folder is refused. `git rm -r --cached .pi` runs.
