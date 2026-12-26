---
"@senad-d/guardme": minor
---

A `dangerousCommands` or `denyCommands` rule holds when an option stands before the subcommand.

Before, a rule such as `terraform apply*` matched only when the subcommand came first. `terraform -chdir=infra apply`, `git -C sub push --force`, `gh -R owner/repo release delete v1`, `npm --prefix pkg publish`, `cargo +nightly publish`, `helm -n prod uninstall app`, `docker compose -f x.yml push` and `terragrunt run --all apply` ran without a question. Now they need approval like the short form. An `allowCommands` rule matches the command as typed, as before, and an exact one still releases the call.

A push that overwrites or deletes on the remote needs approval in each spelling: `git push origin +main`, `git push -d origin x`, `git push -uf origin x` and `git push --prune`. With `--dry-run` they run.
