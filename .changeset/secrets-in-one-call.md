---
"@senad-d/guardme": minor
---

GuardMe closes three more ways in which one call shows a secret.

A file that the same call writes and then runs:

- Before, GuardMe inspected a code file with the text it had before the call, so the new text ran unread. Now it reads the new text in the call: `echo 'sudo ls' > run.sh && sh run.sh` is refused. This goes for text from `echo`, `printf` and a quoted heredoc.
- A harmless new text runs without a question: `echo 'ls' > run.sh && sh run.sh`, `printf 'print(1)\n' > x.py && python3 x.py`. Before, a file that did not exist yet was refused with `could not be inspected: ENOENT`.
- When the call does not show the new text of a shell script or a program (`sed -i … run.sh && ./run.sh`, `cp a.sh b.sh && sh b.sh`, `echo '…' | tee run.sh && sh run.sh`), it needs an approval, as before. A code file, an awk or sed file and `package.json` run.
- `curl -o run.sh URL && sh run.sh` asks once for a new file. Before, it was refused for good. The reason says to run the file in the next call, where GuardMe reads it.

A secret variable that goes through another step is refused:

- A copy that the call prints: `x=$API_TOKEN; echo $x`, also through `export`, `local`, `printf -v`, `read … <<< "$API_TOKEN"`, a `for` list, `declare -n`, `${!name}` and a second copy.
- A use while tracing is on: `set -x`, `set -o xtrace`, `bash -x`, `sh -x -c '…'`, a script started with `bash -x script.sh`, and `./script.sh` with the first line `#!/bin/bash -x`.
- A transfer that prints its request: `curl -v`, `curl --verbose`, `curl --trace`, `wget -d`, `http -v`.
- Still ordinary: a copy that is only tested or handed on (`h="Authorization: Bearer $API_TOKEN"; curl -H "$h" …`), what a command returns (`x=$(curl -s https://api.example.com); echo "$x"`), a traced call without a secret variable, and `curl -v` without one.

Terraform, OpenTofu and Terragrunt:

- `output -raw NAME`, `output NAME`, `output -json | jq -r .NAME.value`, `state pull | jq …` and `console` print a value without its name. GuardMe takes the name from the call and hides the value when the name is a secret name, or when a `.tf` file marks it as sensitive: `[hidden by GuardMe: db_password in terraform-output]`. Before, the value reached the model.
- The calls run, and other outputs stay visible.

No question to a person is added.
