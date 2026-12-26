---
"@senad-d/guardme": patch
---

In `agent` mode the next step of a refusal names a way that passes when the path is protected. Before, the refusal of the `read` tool for `.env` recommended "a guarded built-in tool (read, edit, write)", which is refused for that file too.

- For an env file: the programs of the project load it themselves, a template such as `.env.example` can be read, and the agent names a missing setting in its answer.
- For another secret or a path under `denyPaths` or `zeroAccessPaths`: another tool is refused too, so the agent works without the path and names the step that needs it.
- For a path that is only closed for changes (`readOnlyPaths`, or a `denyPaths` rule for writes): it can be read, and the agent names the change it needs.
- For a path under `noDeletePaths`: the agent leaves it where it is.

No next step tells the agent to ask the user, because an unattended agent has nobody to ask. The reason of each refusal and the text of every other next step stay the same.
