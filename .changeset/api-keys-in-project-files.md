---
"@senad-d/guardme": minor
---

GuardMe hides API keys and passwords in the config files of the project, and an API key with a known form in every tool result.

Before, `cat config.json`, `cat docker-compose.yml` and `cat prod.tfvars` gave the `apiKey` and the `password` in them to the model. GuardMe knew the values of the env, token, key and login files only.

Now GuardMe also reads the config files of the project before each result: JSON, YAML, TOML, INI, properties, `*.tfvars`, XML, and code files such as `src/config.ts`, `settings.py` and `wp-config.php`. A value under a secret name such as `apiKey`, `token`, `clientSecret` or `password` is hidden wherever it appears: `[hidden by GuardMe: apiKey in config.json]`. So are the password of an address and the token behind `Bearer` or `Basic`.

An API key with a known form is hidden in every result, whatever file or program it comes from: the keys of GitHub, GitLab, npm, PyPI, Docker, Slack, Stripe, Google, Anthropic, OpenAI, Hugging Face, SendGrid, DigitalOcean, Shopify and Vault. The model gets `[hidden by GuardMe: github-token]`.

No command is refused or asked for this, and the files stay readable. Placeholders, `${NAME}`, translations, paths, hosts and the values of an example file such as `config.example.json` stay visible. In a folder for tests, examples or docs only a value that looks random is hidden. In 54,618 recorded tool results of 44 projects the rule changes about 1 in 1,000. Most of them showed a secret from a `*.tfvars` file or a GitHub token.

Not covered: a password without a known form in another source file or in a document, a password with spaces or of words only, and a config file of more than 256 KB.
