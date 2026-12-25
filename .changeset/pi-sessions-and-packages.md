---
"@senad-d/guardme": patch
---

A new Pi session (`pi -p …`, `pi --mode rpc`, `pi --no-extensions …`), a change of Pi's packages (`pi install`, `pi remove`, `pi update`, `pi config`, `pi mcp`) and `envsubst` need fresh consent of a person for each call. No allow rule, saved approval or agent retry replaces it, and agent mode refuses these calls. Before, `pi *` was allowed, so an agent could start a session without GuardMe or uninstall GuardMe. `pi --version`, `pi --help`, `pi list`, `pi --list-models` and `pi auth check` run as before, and so does a session without tools that prints and ends (`pi -p --no-tools …`).

This also asks for a package script that starts Pi with tools or in RPC mode, such as `npm run dev -- --mode rpc` in this repository.
