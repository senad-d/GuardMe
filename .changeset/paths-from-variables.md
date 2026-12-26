---
"@senad-d/guardme": minor
---

A change of a protected file or of a file outside the project is refused when a variable or a substitution of the same call names the path: `D=.pi; echo x > $D/guardme.yaml`, `cp a.yaml $(echo .pi)/guardme.yaml`, `for D in .pi; do …`, `D=.pi; tar -xf a.tar -C $D`, `D=.pi; node -e "…'$D/guardme.yaml'…"`, `D=../other; rm $D/a`. The same holds inside a script. Before, GuardMe asked once about the unread path, and in `agent` mode a single retry let the call through.

When a variable can hold several values, each of them counts. An empty value does not count as the start of a path (`DIR="${1:-}"; mkdir -p "$DIR/config"`), and a word such as `token` in the name does not count either. A path that leads to nothing protected asks once as before, and so does a path whose value GuardMe does not know (`$UNKNOWN/a`, `$1` after `set --`, names that `xargs` gets).

A copy or move to a pattern is judged by the folder that the pattern matches: `cp a.yaml .p*` ran before when `.p*` matched `.pi`.
