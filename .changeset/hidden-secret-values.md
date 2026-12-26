---
"@senad-d/guardme": minor
---

GuardMe hides the value of each secret variable in what a tool returns.

Before, GuardMe protected a secret in the environment by refusing commands that print it: `env`, `printenv`, `echo $API_TOKEN` and others. That list could not be complete, because every program gets the environment. `basename "$API_TOKEN"`, `date +"$API_TOKEN"`, `git log --format="$API_TOKEN"`, `make -p`, `cmake -E environment`, a copy of `env` under another name and any script that prints the variable ran, and the model got the value.

Now GuardMe checks the result of every tool before it is stored and sent to the model, and replaces the value with `[hidden by GuardMe: $NAME]`.

- It holds for every tool: `bash`, `read`, `grep` and the tools of other extensions, in the text, the structured content and the details of a result.
- The variables are the ones that are set for the agent and named like a secret, or listed in `GUARDME_SECRET_VARIABLES`.
- A value is found as it is, in JSON, in an address and as base64, also inside a longer encoded text (`env | base64`, an `Authorization: Basic` header). The password of an address and each line of a value with several lines are found on their own.
- A value shorter than 8 characters, a word of letters shorter than 16 characters (`postgres`), a part of an alphabet text (`12345678`, `0123456789abcdef`) and the path of a file that exists (`GOOGLE_APPLICATION_CREDENTIALS`) are left as they are.
- No command is refused and no person is asked.

Not covered: a value that a command changes in another way (reversed, hex, encrypted), the output that Pi shows while a command still runs (an RPC client gets it as `tool_execution_update`), the output of a `!` command that a person types, and a secret that is not in the environment.

Changed for existing commands: none. Of 54,216 recorded tool results (287 MB) none holds a value of a secret variable of the shell they were checked in, and none matches one of 30 random values by accident. The check takes 0.1 ms per result with 30 values.
