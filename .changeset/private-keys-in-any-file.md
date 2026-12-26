---
"@senad-d/guardme": minor
---

GuardMe hides a private key in every tool result, whatever file or program it comes from.

Before, GuardMe knew the keys in `~/.ssh` only. `cat server.key`, `cat deploy.pem` and `cat service-account.json` in a project gave the key to the model, and the policy reference said that path rules protect these files. No default rule names them.

Now a private key is found by its content: the `-----BEGIN … PRIVATE KEY-----` and `-----END … PRIVATE KEY-----` lines with a key between them. The model gets `[hidden by GuardMe: private-key]`. This holds for each kind of key (PKCS#1, PKCS#8, EC, OpenSSH, PGP, encrypted), and for each way a tool prints it: with line numbers or file names (`cat -n`, `grep -n`), in JSON, on one line with `\n`, as base64, and cut after the first or before the last lines (`head`, `tail`).

GuardMe also reads the key and login files of the project itself before each result: `*.pem`, `*.key`, `*.p8`, `*.pk8`, `id_rsa` and its relatives, `service-account.json`, `*-adminsdk-*.json`, `credentials.json`, `client_secret.json`, and `secrets.json`, `.yaml`, `.yml` and `.toml`. So a line from the middle of a key (`sed -n 3p server.key`) and the token in `config/master.key` are hidden too: `[hidden by GuardMe: private-key in server.key]`.

No command is refused or asked for this. The two lines without a key between them, a public key and a certificate stay visible. In 115,485 recorded tool results the new rule hides nothing.

Not covered: a line from the middle of a key outside the project and outside `~/.ssh`, and a key in a binary format.
