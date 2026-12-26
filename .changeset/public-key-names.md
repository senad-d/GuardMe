---
"@senad-d/guardme": minor
---

A name for a public key no longer counts as a secret, and GuardMe hides the tokens of more files.

Names. GuardMe takes a variable or a key of an env file for a secret by its name: `TOKEN`, `KEY`, `SECRET`, `PASSWORD` and similar. `KEY` is also the word for a public identifier. A replay of 54,234 recorded tool results with real env files showed 1,237 results with a hidden value, and 1,229 of them held a project key such as `SONAR_PROJECT_KEY`. These names do not count any more:

- `PROJECT_KEY`, `PUBLIC_KEY`, `PUBLISHABLE_KEY`, `SITE_KEY` and `ANON_KEY` at the place of the key, such as `SONAR_PROJECT_KEY`, `RSA_PUBLIC_KEY`, `STRIPE_PUBLISHABLE_KEY`, `RECAPTCHA_SITE_KEY` and `SUPABASE_ANON_KEY`.
- A name with a prefix that a web framework puts into browser code: `NEXT_PUBLIC_`, `NUXT_PUBLIC_`, `EXPO_PUBLIC_`, `VITE_`, `REACT_APP_`, `PUBLIC_`, `GATSBY_`.

`echo $SONAR_PROJECT_KEY` runs, and the value is not hidden in tool results. `STRIPE_SECRET_KEY`, `RSA_PRIVATE_KEY`, `PROJECT_API_KEY` and `PROJECT_KEY_SECRET` count as before. A name listed in `GUARDME_SECRET_VARIABLES` always counts. With this rule the same replay hides a value in 8 results.

Files. Hiding now also reads:

- `.env` and `.env.*` in the folders above the folder of the session, up to the top of its git repository. A session in `packages/api` hides the values of the `.env` at the top of the repository.
- The token files of npm, netrc and PyPI, in those folders and in the home folder: `_authToken`, `_auth` and `_password` in `.npmrc`, the word behind `password` or `account` in `.netrc`, and `password` in `.pypirc`. The marker names the file, such as `[hidden by GuardMe: _authToken in ~/.npmrc]`.

A value that only names another variable, such as `${NPM_TOKEN}`, is no secret and stays visible.
