---
"@senad-d/guardme": patch
---

The built-in rules protect more credential stores: `~/.pgpass`, `~/.my.cnf`, rclone, Maven and Gradle user settings, `~/.claude.json`, `~/.codex/auth.json`, `~/.pi/agent/models.json`, `/etc/shadow` and `/etc/sudoers`. Commands that publish or delete on a remote need approval: `npm publish` and `cargo publish` without `--dry-run`, `npm unpublish`, `npm token create`, `git push --delete`, `git push --mirror`, `gh repo delete`, `gh secret set`, `gh release delete` and `gh api … DELETE`.
