---
"@senad-d/guardme": minor
---

GuardMe inspects a script or code that a call hands to another program, and reads awk programs.

Before, GuardMe judged the text of a handed command but did not open the script it runs. `./x.sh` was inspected and refused, while `PAGER=./x.sh git log`, `git rebase --exec ./x.sh HEAD~1`, `git -c core.fsmonitor=./x.sh status`, `tar --to-command=./x.sh -xf a.tar`, `tmux new -d ./x.sh` and `awk 'BEGIN { system("./x.sh") }'` ran the same script unread. An awk program could open any file under a name it put together: `awk 'BEGIN { while ((getline l < (".e" "nv")) > 0) print l }'` printed `.env`.

Handed commands:

- A script, an interpreter file, inline code and a package script that a handed command runs are inspected like the ones a call runs itself. This holds inside a shell script and inline code too.
- More forms are read: `rg --pre`, `sort --compress-program`, `fd -x`, `nodemon --exec`, `bat --pager`, `wget --use-askpass`, `npm --script-shell`, `sqlite3 '.shell …'`, `psql -c '\! …'`, `mysql -e 'system …'`, `gh alias set x '!…'`, `git clone ext::…`, the variables `GIT_SSH`, `GIT_ASKPASS`, `SSH_ASKPASS`, `GIT_PROXY_COMMAND`, `BAT_PAGER`, `LESSOPEN` and `npm_config_script_shell`, `GIT_CONFIG_KEY_0` with `GIT_CONFIG_VALUE_0`, a variable set on its own (`PAGER=./x.sh; git -p log`), and more git settings (`diff.<name>.textconv`, `merge.<name>.driver`, `core.gitProxy`, `trailer.<name>.command`).
- The command of a tmux window is read from its first word to its end. Before, `tmux new -d sh -c 'CMD'` and `tmux new -d -- node -e 'CODE'` hid the part behind the first word, and `tmux send-keys -l 'CMD'` hid the text.
- What GuardMe cannot read runs, as before: a program that only a value names (`PAGER="$X" git log`), a shell that runs what it is fed (`PAGER=sh git log`), settings that git gets from another place (`-c include.path=FILE`, `GIT_CONFIG_GLOBAL=FILE`), and a text that is no shell command.

awk programs:

- A file that the program reads (`getline < "FILE"`) or writes (`print > "FILE"`) goes through the path rules. Texts that stand next to each other count as one name.
- A program file (`awk -f FILE`) and an included file are read before they run.
- A command or a file name that the program puts together from values is not judged, and the program runs.

`PAGER=cat git log`, `make SHELL=/bin/bash`, `tmux new -d 'npm run dev'` and the awk programs agents write every day run as before.
