---
"@senad-d/guardme": patch
---

GuardMe refuses and asks less for work that reaches no protected file. It now reads values that it refused as unknown before, and judges each file like a typed name. A protected file still refuses the call, and the reason names it.

- Loop variables. In `for f in docs/*.md; do head -5 "$f"; done`, GuardMe reads the list of the loop and checks each file. Before, the call was refused as a read outside the project. The list may hold names, patterns, brace lists, `{1..3}`, `~/` paths and `$HOME`.
- `find` that feeds a reading command. `find src -name '*.ts' | xargs wc -l` and `find docs -type f -exec grep -n TODO {} +` run without a question, also inside a longer call, when `find` names folders of the project and the rest of the call only reads or prints. GuardMe lists the files itself and checks each one. Before, such a call asked a person, and inside a longer call it was refused. `rm` behind `find`, `git ls-files | xargs` and a call that needs another approval ask as before.
- Text commands inside `$(…)`. `$(basename "$f")`, `$(dirname "$f")`, `$(command -v "$tool")`, `$(echo "$x")` and `$(printf '%s' "$x")` run. Before, a variable inside a command substitution refused the call.
- Patterns behind a wrapper. `time wc -l src/*.ts`, `timeout 5 wc -l src/*.ts` and `npx prettier --check docs/*.md` are checked by the files the pattern matches. Before, they were refused.
- `**` is read as one folder level, as bash reads it without `globstar`. Before, a pattern with `**` was refused.
- A pattern is read in the folder the call is in: `wc -l src/*.ts && cd docs` and `cd docs && wc -l *.md` run. Before, any `cd` in the call refused every pattern.
- A heredoc after a `;` is judged like one after a line end: `ls | wc -l; python3 - <<'PY'` runs when the code passes. Before, a pipe or a substitution anywhere on the line refused the heredoc.

Changed for existing commands:

- A loop over files that GuardMe protects is refused where the variable hid the name before: `for f in ~/.npmrc ~/.git-credentials; do [ -e "$f" ] && echo found; done`. The same call without a loop was refused already.
- A `find` call is refused with the name of the protected file in its list, where the reason was a general one before.
