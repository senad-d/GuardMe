---
"@senad-d/guardme": patch
---

GuardMe refuses three more ways in which one call shows a secret.

A file that the same call writes and then runs:

- Before, GuardMe inspected a code file with the text it had before the call. `printf 'import os\nprint(os.environ)\n' > x.py && python3 x.py` printed the whole environment when `x.py` existed, `cp refused.js x.js && node x.js` ran a file that `node refused.js` refuses, and `curl -o x.py URL && python3 x.py` ran what it downloaded.
- Now the call is refused, and the reason says to write the file in one call and run it in the next. In the next call GuardMe inspects the new text.
- This holds for a shell script (`sh run.sh`, `./run.sh`, `source run.sh`), a code file (`python3 x.py`, `node x.js`, `./x.py`), an awk or sed file, a program of the project (`cp /usr/bin/env ./tool && ./tool`) and `package.json` before `npm run`. It holds for each way to write that GuardMe reads: a redirect, also of a group or a loop, `cp`, `mv`, `sed -i`, `tee`, `curl -o`, `git checkout -- FILE`. It holds behind `cd`, inside a script that writes and then starts the file, and for a command handed to another program.
- A mode change, a `touch` and a removal are no write: `chmod +x x.py && python3 x.py` and `python3 x.py && rm x.py` run.
- A file that does not exist yet was refused before with `could not be inspected: ENOENT`. It now gets the same reason and next step.
- A shell script that the call writes asked for approval before. In `agent` mode an unchanged retry in a later turn passed that approval without a person, and the pass held for another text too: after one refused call, `echo 'sudo ls' > run.sh && sh run.sh` ran. Now no approval and no retry lifts the refusal. A person is asked less often.
- A call that only changes the mode of a shell script (`chmod +x run.sh && ./run.sh`) asks for approval as before.

A secret variable that goes through another step:

- A copy that the call prints: `x=$API_TOKEN; echo $x`, also through `export`, `local`, `printf -v`, `read … <<< "$API_TOKEN"`, a `for` list, `declare -n`, `${!name}` and a second copy.
- A use while tracing is on: `set -x`, `set -o xtrace`, `bash -x`, `sh -x -c '…'`, a script started with `bash -x script.sh`, and a script with the first line `#!/bin/bash -x`.
- A transfer that prints its request: `curl -v`, `curl --verbose`, `curl --trace`, `wget -d`, `http -v`.
- Still ordinary: a copy that is only tested or handed on (`h="Authorization: Bearer $API_TOKEN"; curl -H "$h" …`), what a command returns (`x=$(curl -H "Authorization: Bearer $API_TOKEN" …); echo "$x"`), a traced call without a secret variable, and `curl -v` without one.

Terraform, OpenTofu and Terragrunt:

- `output -json`, `output -raw NAME`, `output NAME`, `show -json` and `state pull` print sensitive values and are refused, also behind `-chdir=DIR`. The reason names the form that hides them: `terraform output` alone, `terraform show`, `terraform state list`.
- A console is refused when its expressions come from a place GuardMe does not see (`terraform console < file`) or hold `nonsensitive`. `echo 'EXPRESSION' | terraform console` runs.
- `fmt`, `validate`, `init`, `plan`, `providers`, `test` and `version` run as before.

No question to a person is added. Each of these is a refusal with a step the agent can take alone.

Changed for existing commands: of 12,952 recorded agent commands two change. Both are `terraform output -json`, which is refused now. None of the recorded commands turns on tracing, runs `curl -v`, or copies a secret variable, also with every secret-named variable they use set. Two recorded commands write a code file and run it in one call, and both were refused before. Nine start a shell script that the call touches, and none of them gets another outcome. The 158 shell scripts, 578 package scripts and 1,499 code files of the local repositories keep their outcome.
