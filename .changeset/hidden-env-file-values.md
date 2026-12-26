---
"@senad-d/guardme": patch
---

GuardMe hides the secret values of the project's env files in what a tool returns.

Before, a `.env` file was protected by the path rules alone. They refuse a command that names the file: `cat .env`, `sort .env`, `python3 -c "print(open('.env').read())"`. Code that puts the name together was not seen. `python3 -c "print(open('.e'+'nv').read())"`, `node -e "…readFileSync(['.e','nv'].join(''))…"` and a script file with the same lines ran and gave the file to the model. So did a program that loads the file for its own use and prints a value, such as a server that logs its database address.

Now GuardMe checks the result of every tool for these values, as it does for secret variables, and replaces each with `[hidden by GuardMe: NAME in FILE]`.

- The env files are `.env` and `.env.*` in the folder of the session, below it, and above it up to the top of its git repository. GuardMe reads them itself before each result, so a changed or a new file counts at once. The values stay in memory.
- A key counts like a variable with the same name: named like a secret (`TOKEN`, `KEY`, `SECRET`, `PASSWORD`, `DATABASE_URL`), or listed in `GUARDME_SECRET_VARIABLES`. `PORT=3000` and `API_URL=…` stay visible.
- The value is found as it is, in JSON, in an address and as base64. For an address with a password, the password is found on its own.
- A value that a template file of the project holds too (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`) stays visible, because the template is public.
- No command is refused for this, and no person is asked.

Not covered: an env file above the top of the repository, an env file of more than 256 KB, key files and the other credential stores of the home folder, and a value that a command changes before it prints it. A hidden value is hidden wherever it appears, also in a source file that holds the same text.

Measured on 54,216 recorded tool results: no result holds one of 100 random values, and the check takes 0.4 ms per result with 100 values. The search for env files takes 0.5 ms for a typical project and up to 34 ms for the largest of 50 local repositories.
