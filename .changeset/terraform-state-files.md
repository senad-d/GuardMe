---
"@senad-d/guardme": minor
---

GuardMe hides the secret values of Terraform and OpenTofu in what a tool returns.

Before, `cat terraform.tfstate` showed each password in the file, and `terraform plan`, `terraform show` and `terraform state show` showed a value that the provider does not mark as sensitive. Now GuardMe reads `*.tfstate` and its backups in the project before each result and replaces these values with `[hidden by GuardMe: password in terraform.tfstate]`. This also covers the credentials of a backend in `.terraform/terraform.tfstate`. With a remote state there is no such file, so GuardMe also reads the output of these commands and puts `[hidden by GuardMe: password in terraform-plan]` in place of each value under a secret name.

No command is refused for this. Names of resources, ids, `arn:` addresses, numbers and `(known after apply)` stay visible, so a plan stays readable.
