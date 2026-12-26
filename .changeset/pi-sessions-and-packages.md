---
"@senad-d/guardme": minor
---

`pi remove` and `pi uninstall` need a person when they take GuardMe itself out of Pi. No allow rule, saved approval or agent retry replaces the approval, and agent mode refuses the call. Before, `pi *` was allowed, so an agent could uninstall GuardMe.

New Pi sessions run without a question, as before: `pi -p …`, `pi --mode rpc`, `pi --no-extensions …`, with any agent folder, and through `npx`, `yarn` or a package script. So do `pi install`, `pi update`, `pi config`, `pi mcp` and the removal of another package.

GuardMe reads the extension that `pi -e FILE` runs, as it reads the script of `node FILE`, and refuses the call for what is refused for good in it. An extension that Pi downloads (`pi -e npm:…`) is not read. Code in a heredoc can no longer write GuardMe's policy file, the settings of Pi or the settings of Git.
