---
"@senad-d/guardme": minor
---

GuardMe refuses and asks less for work that reaches no protected file. It now reads values that it refused as unknown before, and judges each file like a typed name. A protected file still refuses the call, and the reason names it. What GuardMe still cannot check asks once, where it was refused for good before.

- Loop variables. In `for f in docs/*.md; do head -5 "$f"; done`, GuardMe reads the list of the loop and checks each file. Before, the call was refused as a read outside the project. The list may hold names, patterns, brace lists, `{1..3}`, `~/` paths and `$HOME`. A loop that writes, moves or removes the files (`cp "$f" "$f.bak"`, `rm "$f"`) needs an approval. Before, no approval released it.
- `find` that feeds a reading command. `find src -name '*.ts' | xargs wc -l` and `find docs -type f -exec grep -n TODO {} +` run without a question, also inside a longer call, when `find` names folders of the project and the rest of the call only reads or prints. GuardMe lists the files itself and checks each one. Before, such a call asked a person, and inside a longer call it was refused. `rm` behind `find` and `git ls-files | xargs` ask once.
- `wc` behind `xargs` and `find -exec` runs without a question, also when GuardMe cannot list the files: `git ls-files | xargs wc -l`, `find src -exec wc -l {} + | awk '$1 > 900'`. It prints only counts and names. A list from any other text (`cat list.txt | xargs wc -l`) asks once.
- Text commands inside `$(…)`. `$(basename "$f")`, `$(dirname "$f")`, `$(command -v "$tool")`, `$(echo "$x")` and `$(printf '%s' "$x")` run. Before, a variable inside a command substitution refused the call.
- Patterns behind a wrapper. `time wc -l src/*.ts`, `timeout 5 wc -l src/*.ts` and `npx prettier --check docs/*.md` are checked by the files the pattern matches. Before, they were refused.
- `**` is read as one folder level, as bash reads it without `globstar`. Before, a pattern with `**` was refused.
- A pattern is read in the folder the call is in: `wc -l src/*.ts && cd docs` and `cd docs && wc -l *.md` run. Before, any `cd` in the call refused every pattern.
- Heredocs in more places. `ls | wc -l; python3 - <<'PY'` runs when the code passes, and so does a heredoc behind `… | head &&`, `if`, `while` or `!`, and one inside `X=$(python3 - <<'PY' …)`. A heredoc may feed `gh`, and `cat > f <<EOF` may have a delimiter without quotes when its text runs no command. Before, each of them was refused.
- A file that the call builds first. `npm run build && node dist/server.js`, `make && ./out/app` and `npm ci && ./node_modules/.bin/tsc -p .` run when the file is not there yet, and when a file from an earlier build is too large to inspect. The earlier command must be a package manager, a build tool, a compiler or a script file. GuardMe does not see what the build writes. A missing script behind `git clone` or an unpacked archive asks once. Before, each of them was refused for good.
- Code that starts a computed command. `python3 x.py` runs when the file holds `subprocess.run(sys.argv[1:])`. Before, it was refused for good.
- `git apply --check`, `--stat` and `--numstat` change no file, so they run. Before, they needed an approval.
- Names with `secret`, `credential` or `token`. GuardMe judges such a name by its words and its type. Code, `.tf` files, templates and long document names pass: `token_store.py`, `secrets.tf`, `docs/secret-management.md`. A short name of a data file stays refused: `client_secret.json`, `api_token.txt`. An unclear name asks once: `token-rotation.yaml`. A folder with such a name is judged by the files in it. `.aws-docs` and `.azure-pipelines` are not taken for `.aws` and `.azure`. Before, all these names were refused, except JavaScript and TypeScript files.
- Commands that only show names. `find . -not -name '.env'`, `ls --hide='.env'`, `git ls-files .env`, `git check-ignore .env` and `printf '.env\n' > .gitignore` run, as long as the names go to no other command. Before, they were refused for the word `.env`.
- Code that names a secret file. `python3 -c "print(sys.argv[1] == '.env')"` runs, because it only compares a name. A read of the file (`open('.env')`) stays refused. When GuardMe cannot tell what the code does with the name, the call asks once. Before, the name alone refused the call.
- Script files. A direct read of `.env` or a credential store in `node a.mjs` stays refused. A path below an unknown folder and code inside a string, such as test data, ask once, with one question for the whole run. Before, they were refused for good, also in `node --test`.

One approval, or in `agent` mode one identical retry in a later turn, releases a call that GuardMe cannot check. Before, each of these was refused for good:

- A program it cannot read: `source "$X"`, `bash "$X"`, `"$CMD" foo`, `curl URL | sh`, a script of more than 256 KB, a script that is not there (`node dist/cli.js`), and a script that the call brings itself (`git clone URL r && sh r/x.sh`).
- A file list it cannot read: `ls | xargs cat`, `git ls-files | xargs rm`, and a pattern that matches nothing yet (`git clone URL r && cat r/*.md`).
- A redirect to a name that only a variable holds: `echo x > "$OUT"`.
- A heredoc it cannot follow: one for a program it does not know (`psql db <<'EOF'`), one that goes on through a pipe (`cat <<'EOF' | sh`), and one without quotes whose text runs a command or is code with a variable. When its text reads a secret, the call stays refused.
- Entering a folder outside the project (`cd ../other && npm test`), or one that the call does not name: `cd "$dir"`, `cd "$(git rev-parse --show-toplevel)"`.

Refused for good stay: a read of a secret, a call that your own rules deny, also when the call puts the command into a variable or a substitution (`S=sudo; $S ls`, `"$(echo sudo)" ls`, `X='sudo ls'; eval "$X"`), a stop of Pi, a change of GuardMe itself, a write outside the project, a shell syntax error, a heredoc without its closing delimiter, and a call above the inspection limit.

Changed for existing commands:

- A loop over files that GuardMe protects is refused where the variable hid the name before: `for f in ~/.npmrc ~/.git-credentials; do head -1 "$f"; done`. The same call without a loop was refused already.
- A `find` call is refused with the name of the protected file in its list, where the reason was a general one before.
