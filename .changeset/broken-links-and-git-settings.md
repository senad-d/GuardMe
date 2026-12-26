---
"@senad-d/guardme": minor
---

GuardMe lets an agent repair a broken link, shows the names of git settings, and checks calls with links faster.

- `rm node_modules` and `ln -sfn TARGET node_modules` run when `node_modules` is a link to a place that is gone. These commands work on the link itself. A command that reads through a broken link asks once, and one that writes through it is still refused.
- `GIT_CONFIG_KEY_<n>` holds the name of a git setting, such as `core.hooksPath`. It no longer counts as a secret, so the text stays visible in results. A setting name that holds a login (`url.https://user:token@host/.insteadOf`) stays hidden, and so does a variable listed in `GUARDME_SECRET_VARIABLES`.
- A call that makes links and names long search paths took more than three seconds to check. It now takes about a tenth of that. The decisions are the same.
