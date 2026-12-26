---
"@senad-d/guardme": minor
---

GuardMe closes gaps in the hiding of secret values.

- A name counts as a secret when the word is joined to another or spelled differently: `PGPASSWORD`, `SSHPASS`, `GITHUBTOKEN`, `dbPassword`, `clientSecret`, `db.password`. `echo $PGPASSWORD` is refused like `echo $PG_PASSWORD`.
- A listing of the environment that is cut short hides the part that is left. Before, `env | cut -c1-24` showed the start of each secret.
- The `.envrc` of direnv is read like an env file. Its values are hidden, and the file itself stays readable.
- The password of an address with several hosts (`mongodb://user:PASSWORD@one,two/db`) is found on its own.
- A store in the home folder, and a file that a policy file names, is read up to 4 MB. Before, a `~/.claude.json` of more than 256 KB was passed over.
- When GuardMe cannot check a result, it removes the details of the result too. Before, it replaced only the text.
- A result is checked against all values in one pass. Before, an env file of 256 KB made each tool call up to half a second slower.
