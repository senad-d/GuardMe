---
"@senad-d/guardme": minor
---

GuardMe refuses a signal that would stop its own session or another Pi session.

Before, `kill $PPID`, `kill -9 -1` and `pkill` with a wide pattern could stop Pi or the orchestrator that started it. Now `kill`, `pkill` and `killall` are refused when they reach the process of Pi, a process above it or another Pi session on the machine, also from a script that the call runs. GuardMe looks up an id that the call gives in another way, such as `P=$PPID; kill $P`, `kill $(cat pi.pid)` or `kill $(pgrep -f node)`, and reads signals in code, such as `node -e 'process.kill(process.ppid)'`. A `pkill` whose processes GuardMe cannot look up is refused too.

A server or a Pi that the agent started can still be stopped by its id, `$!`, a pid file or its name. A list of ids behind `xargs` works too: `pgrep -f vite | xargs kill` and `lsof -ti :3000 | xargs kill -9` run unless the list holds an id of Pi. Before, `xargs kill` was refused for good.
