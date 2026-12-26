---
"@senad-d/guardme": minor
---

GuardMe reads sed scripts. A sed script can write a file (`w FILE`, the `w` flag of `s`), read one (`r FILE`) and, in GNU sed, run a command (`e COMMAND`). Before, `sed *` was allowed with any script: `sed -n 'w .pi/guardme.yaml' x` replaced GuardMe's own policy, `sed -n 'w /etc/x' x` wrote outside the project, `sed 'r closed/one.txt' x` read a file under `denyPaths`, and `sed '1e sudo ls' x` ran a denied command.

- A file that a script writes or reads goes through the path rules with that action.
- A command behind `e` is judged like a command handed to another program.
- `e` without a command and the `e` flag of `s` run text of the input, which is not in the call. GuardMe cannot judge it, so the call runs as before. The same goes for a script GuardMe cannot read to its end, such as `sed -n "$script" x`.
- A script file (`sed -f FILE`) is read before it runs.
- `sed --in-place` counts as `sed -i`. Before, it was judged as a read, so it edited a file under `readOnlyPaths`.

The usual scripts run as before, also with values of the shell in them: `sed -n "${a},${b}p" x`, `sed "s/$a/$b/" x`.

The files of a command handed to another program go through the path rules too. Before, `tmux new -d 'echo x > ~/.bashrc'` and `git rebase --exec 'cp x .pi/guardme.yaml' HEAD~1` ran.

A refusal of a write outside the project now says "write" also when the command is one that reads, such as sed or `ln`.
