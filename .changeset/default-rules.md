---
"@senad-d/guardme": minor
---

The built-in rules protect more credential stores: `~/.pgpass`, `~/.my.cnf`, `~/.mylogin.cnf`, `~/.m2/settings-security.xml`, `~/.codex/auth.json`, `~/.boto`, `~/.s3cfg`, the settings of rclone, doctl, Wrangler and Fly, `/etc/shadow`, `/etc/gshadow`, `/etc/master.passwd` and `/etc/sudoers`. `~/.m2/settings.xml`, `~/.gradle/gradle.properties`, `~/.claude.json` and `~/.pi/agent/models.json` stay readable, with their secret values hidden. Commands that publish or delete on a remote need approval: `npm publish` and `cargo publish` without `--dry-run`, `npm unpublish`, `npm token create`, `git push --delete`, `git push --mirror`, `gh repo delete`, `gh secret set`, `gh release delete` and `gh api … DELETE`.

Two default rules are narrower. If you rely on the old form, add it to your policy file.

- `readOnlyPaths` with `**/.pi/**` is replaced by one rule for each file and folder that Pi or GuardMe loads from a `.pi` folder: `guardme*`, `settings.json`, `mcp.json`, `SYSTEM.md`, `APPEND_SYSTEM.md`, `agent/`, `agents/`, `extensions/`, `skills/`, `prompts/`, `themes/`, `npm/` and `git/`. An agent can write other files there, such as notes, logs and reports. Before, each such write was refused. For the old form, add `**/.pi/**` with `actions: [read, list]` under `readOnlyPaths`.
- `export PATH=…` moved from `denyCommands` to `dangerousCommands`, so it asks once. Before, it was refused for good. For the old form, add `export PATH=*` and `export "PATH=*` under `denyCommands`. An export of `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `NODE_OPTIONS` or `BASH_ENV` stays refused.

A new `noDeletePaths` rule `**/.pi` keeps the folder itself. `rm -rf .pi`, `mv .pi old` and the removal of a folder that holds a `.pi` folder are refused. Before, they ran.
