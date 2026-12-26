---
"@senad-d/guardme": minor
---

GuardMe refuses a command that types into the terminal of its own session.

Before, an agent whose Pi ran in tmux could open `/guardme` with `tmux send-keys` and switch GuardMe off by itself. Now `tmux send-keys` and `tmux paste-buffer` are refused for good when their pane is the one in which Pi runs, whatever they type. GuardMe asks tmux which pane a target names, so `-t "$TMUX_PANE"`, `-t %3`, `-t main:0.0` and a call without `-t` all count. Keys that type `/guardme` are refused in every pane, also when they come in pieces, in hexadecimal or as `/gu` with Tab. The same holds for a script or code that the call runs.

Work in other panes runs as before: `tmux send-keys -t worker:0.1 'npm run dev' Enter`, `tmux split-window -h \; send-keys 'npm test' Enter`, `tmux capture-pane` and `tmux new-session -d`.
