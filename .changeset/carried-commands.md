---
"@senad-d/guardme": minor
---

A deny rule and a hard refusal hold for a command that a call hands to another program: `git rebase --exec`, `git bisect run`, `git submodule foreach`, `git -c alias.x='!…'`, `git config core.pager`, `GIT_EDITOR=…` and `PAGER=…`, `awk system()`, `tar --to-command`, `rsync -e`, `make SHELL=…`, `tmux new -d` and `tmux send-keys`. Before, `git rebase --exec 'sudo ls'` ran while `sudo ls` was refused. An allow rule is not needed for such a command.

Inline code (`node -e`, `python3 -c`, `ruby -e`, `perl -e`, `php -r`) gets the checks of a script file: the commands it starts, and its writes to absolute paths, GuardMe's own files, and the hooks and settings of git. A JavaScript call through `require("child_process").execSync(…)` is read now, also in script files.
