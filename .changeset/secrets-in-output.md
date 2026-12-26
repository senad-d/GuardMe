---
"@senad-d/guardme": patch
---

GuardMe refuses more commands that print inherited secrets or stored tokens: a process listing with environments (`ps e`, `ps -E`), `gh auth status --show-token`, `gh auth git-credential`, the `pi auth` commands that print or change a credential, `docker compose config` without `--quiet` and `kubectl get secret -o yaml`.

A print of a set variable named like a secret is refused too: `echo $API_TOKEN`, `printf`, `printenv API_TOKEN`, `echo $API_TOKEN | base64` and `base64 <<< "$API_TOKEN"`. The reason says how to test the variable without printing it. A length, a use in another command, a write to a file and an unset variable stay allowed. `GUARDME_SECRET_VARIABLES` names more variables that hold a secret, for an orchestrator that hands an agent a variable with a plain name.

`chmod` with a world-writable mode is refused in every spelling. Before, only `chmod 777 <file>` was, and `chmod -R 777 .` ran.
