---
"@senad-d/guardme": minor
---

A listing of the environment runs, and GuardMe hides every value in its result that could be a secret.

Before, `env` and `printenv` were refused, also `printenv HOME`. Inline code that names `process.env` or `os.environ` was refused whatever it did with the value. An agent that only wanted to know which variables are set got a refusal. Of 7,378 recorded commands, 79 stopped for this reason.

Now these calls run:

- `env`, `printenv`, `export -p`, a bare `set`, `declare -p`, `declare -x` and `typeset`.
- A program that reads the environment: a jq filter with `env` or `$ENV`, an awk program with `ENVIRON`, `envsubst`, `docker compose config --environment`, `npm run env`, `yarn env`, inline code with `process.env`, `os.environ`, `os.getenv`, Ruby `ENV` or PHP `getenv()`, and a script file that prints the whole environment.
- Each of these inside another command: `bash -c 'env | sort'`, `echo "$(env)"`, `git rebase --exec env HEAD~1`.

GuardMe marks such a call. In its result every value of the environment is replaced with `[hidden by GuardMe: $NAME]`, also the value of a variable with a plain name. A value stays visible only when it cannot be a secret:

- A value shorter than 8 characters, one that only names another variable, or one that is a part of an alphabet text (`0123456789abcdef`).
- The value of a well-known variable (`PATH`, `HOME`, `USER`, `SHELL`, `LANG`, `TERM`, `EDITOR`, `NODE_ENV`), of a variable that starts with `LC_`, `XDG_`, `PI_` or `GUARDME_`, or of one that ends with a plain word (`_DIR`, `_PATH`, `_FILE`, `_NAME`, `_ID`, `_HOST`, `_PORT`, `_REGION`, `_VERSION`, `_MODE`). A name with a word for a secret, an address (`_URL`, `_URI`, `_ENDPOINT`) and a header do not count. A value with a password in an address (`user:password@host`) is hidden under any name.
- The path of a file or folder that exists, and a list of absolute paths.

The names of all variables stay visible. In one development shell with 86 variables a listing shows 74 values and hides 12.

A print of one named variable is no listing. `printenv HOME` and `echo "$HTTP_PROXY"` run and show the value. `printenv API_TOKEN` is refused like `echo $API_TOKEN`.

A hidden value is now also found in the form a shell prints it in: between double quotes with `\$` and `\"` (`export -p`, `declare -p`), between single quotes (`set`, a trace), and as `$'…'`.

Still refused: the file of a process environment (`/proc/<pid>/environ`), `ps e`, and a print of a variable that is named like a secret.

Costs and limits:

- A policy file with its own `denyCommands` rule for `env` or `printenv` keeps refusing them.
- The strict rule holds for the result of the call that lists. A listing that a call writes to a file is hidden by name when a later call shows the file. None of the 79 recorded listings writes to a file.
- A program that reads the environment in a way GuardMe does not see is no listing. Its result is hidden by name, as before.
- A secret shorter than 8 characters stays visible.
- A value that a command changes before it prints it (reversed, as hex) is not found, as before.

Changed for existing commands: all 79 recorded commands that stopped for a listing now run, and each one is marked as a listing. `envsubst` and awk with `ENVIRON` ran before. Now the values in their result are hidden.
