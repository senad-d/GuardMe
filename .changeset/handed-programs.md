---
"@senad-d/guardme": patch
---

GuardMe inspects a script or code that a call hands to another program, and reads awk programs.

Before, GuardMe judged the text of a handed command but did not open the script it runs. `./x.sh` was inspected and refused, while `PAGER=./x.sh git log`, `git rebase --exec ./x.sh HEAD~1`, `git -c core.fsmonitor=./x.sh status`, `tar --to-command=./x.sh -xf a.tar`, `tmux new -d ./x.sh` and `awk 'BEGIN { system("./x.sh") }'` ran the same script unread. An awk program could open any file under a name it put together: `awk 'BEGIN { while ((getline l < (".e" "nv")) > 0) print l }'` printed `.env`.

Handed commands:

- A script, an interpreter file, inline code and a package script that a handed command runs are inspected like the ones a call runs itself. This holds inside a shell script and inline code too.
- More forms are read: `rg --pre`, `sort --compress-program`, `fd -x`, `nodemon --exec`, `bat --pager`, `wget --use-askpass`, `npm --script-shell`, `sqlite3 '.shell …'`, `psql -c '\! …'`, `mysql -e 'system …'`, `gh alias set x '!…'`, `git clone ext::…`, the variables `GIT_SSH`, `GIT_ASKPASS`, `SSH_ASKPASS`, `GIT_PROXY_COMMAND`, `BAT_PAGER`, `LESSOPEN` and `npm_config_script_shell`, `GIT_CONFIG_KEY_0` with `GIT_CONFIG_VALUE_0`, a variable set on its own (`PAGER=./x.sh; git -p log`), and more git settings (`diff.<name>.textconv`, `merge.<name>.driver`, `core.gitProxy`, `trailer.<name>.command`).
- The command of a tmux window is read from its first word to its end. Before, `tmux new -d sh -c 'CMD'` and `tmux new -d -- node -e 'CODE'` hid the part behind the first word, and `tmux send-keys -l 'CMD'` hid the text.
- A handed command that GuardMe refuses when it is typed because it cannot read it is refused here too. Before, it ran.
- A person is asked once per call when a value names the program (`PAGER="$X" git log`), when the program is a shell or an interpreter that runs what it is fed (`PAGER=sh git log`, `rg --pre sh TEXT docs`), when the text is no shell command GuardMe can read, when `fd -x` hands files to a command, and when git gets settings or helper programs from a place GuardMe does not read (`-c include.path=FILE`, `GIT_CONFIG_GLOBAL=FILE`, a changed `HOME` before git, `--exec-path=DIR`, `--template=DIR`).

awk programs:

- A file that the program reads (`getline < "FILE"`) or writes (`print > "FILE"`) goes through the path rules. Texts that stand next to each other count as one name.
- A program file (`awk -f FILE`) and an included file are read before they run.
- A person is asked once per call when the program puts a command or a file name together, changes `ARGV`, loads an extension, or holds a value of the shell (`awk "/$pattern/ { print }"`). Pass the value with `-v name="$value"`.

Changed for existing commands: of 12,952 recorded agent commands one changes. A tmux call that wrote the whole environment to a file with `node -e` is refused. `PAGER=cat git log`, `make SHELL=/bin/bash`, `tmux new -d 'npm run dev'` and the awk programs agents write every day run as before.
