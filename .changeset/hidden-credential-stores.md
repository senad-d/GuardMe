---
"@senad-d/guardme": patch
---

GuardMe hides the private keys and tokens of the home folder in what a tool returns.

Before, a key file or a credential store was protected by the path rules alone. They refuse a command that names the file: `cat ~/.ssh/id_ed25519`, `python3 -c "print(open(os.path.expanduser('~/.ssh/id_rsa')).read())"`. Code that puts the name together was not seen. Of 10 one-line programs that build the name of a key file in code, 7 ran and gave the key to the model, such as `node -e "console.log(fs.readFileSync(os.homedir() + '/.s' + 'sh/id_rsa', 'utf8'))"`.

Now GuardMe reads these files itself before each tool result and replaces their values, as it does for secret variables and env files.

The files:

- Pi: `auth.json`, `mcp-auth.json`, `mcp.json`, `models.json` and `litellm.json` in `~/.pi/agent`, the same files in a folder that `PI_CODING_AGENT_DIR` names, and `.pi/mcp.json` of the project.
- SSH: each file directly in `~/.ssh` that holds a private key.
- Cloud: `~/.aws/credentials`, the `.json` files in `~/.aws/sso/cache` and `~/.aws/cli/cache`, the default credentials of Google Cloud, the token cache of Azure, and the settings of doctl, Fly, boto, s3cmd and rclone.
- git and registries: `~/.config/gh/hosts.yml`, `~/.git-credentials`, `~/.config/git/credentials`, `~/.docker/config.json`, the registry logins of Helm and Cargo, and `~/.gradle/gradle.properties`.
- Clusters and infrastructure: `~/.kube/config`, the Terraform and Pulumi credentials, `~/.vault-token` and `~/.my.cnf`.
- Other assistants: `~/.codex/auth.json` and `~/.claude.json`.
- A file that a policy file names in full under `zeroAccessPaths` or `protectedCredentialPaths`. An orchestrator that keeps the secrets of its agents in one protected file gets them hidden this way.

What counts as a secret in such a file:

- A private key between its `-----BEGIN … PRIVATE KEY-----` lines, as a whole and line by line. The model gets `[hidden by GuardMe: private-key in ~/.ssh/id_ed25519]`.
- In JSON, a text under a key that is named like a secret: `key`, `apiKey`, `access_token`, `refresh`, `clientSecret`, `password`, `auth`, `Authorization`. The model gets `[hidden by GuardMe: key in ~/.pi/agent/auth.json]`.
- In a file of `key = value` or `key: value` lines, the value of such a key.
- An address with a password, a file that holds one token and nothing else, and the token behind `Bearer`.

What stays visible: a key that names no secret (`accountId`, `aws_access_key_id`, `expires`), a value written like the name of a variable (`OPENROUTER_API_KEY`), a `key` of Pi that is a command (`!security find-generic-password …`), and a value under a bare `key`, `auth`, `pass`, `access` or `refresh` that is not one word of 16 or more characters with a digit.

Two more changes come with it:

- `~/.pi/agent/mcp-auth.json` is a protected credential path. Before, `cat ~/.pi/agent/mcp-auth.json` ran and showed Pi's sign-ins to MCP servers.
- A marker shows a name and a file path in letters, digits and `._~/@:+-` only, and every other character as `?`. Before, the path of an env file or a key of an `.npmrc` in a project could put its own text into a result, in a place that looks like GuardMe's words.

Costs and limits:

- GuardMe reads the private keys and tokens of the user who runs Pi into the memory of the Pi process. It writes them nowhere and sends them to no one.
- Not read: a key file outside `~/.ssh` or in a folder inside it, a store that is no text (a keychain, a browser profile, `~/.gnupg`), a store in another format (`~/.pgpass`, `~/.m2/settings.xml`), a shell history, a file of more than 256 KB and more than 32 files of one folder.
- A value that a program decodes or changes before it prints it is not found, such as the password inside the `auth` text of `~/.docker/config.json`.
- A value that a program sends over the network without printing it is not stopped.

Measured with synthetic stores: 11 real programs in node, python, ruby, perl, awk and sh print a store under a built name, and none of 15 secret values shows in the result. Reading the stores adds 0.7 ms per tool result. No recorded command is stopped by the new path rule.

Measured with the real stores of one development machine, counts only: 87 values from 52 files against 54,234 recorded tool results. One key gave 241 false hits: `maxTokensField` in Pi's `models.json` names a field and is no secret. A key that ends in `field` no longer counts as a secret, for a store and for a variable (`MAX_TOKENS_FIELD`, `passwordField`). After that 2 results held a false hit: a placeholder value in alphabet order matched the base64 alphabet in a result. A value that is a part of an alphabet text no longer counts as a secret, for a store, an env file and a variable (`12345678`, `0123456789abcdef`). Of 54,276 recorded tool results, 255 show the digits `12345678` and 33 the hex digits `0123456789abcdef`. No real value of a store shows in a recorded result. Hiding takes 1.4 ms per result with these values.
