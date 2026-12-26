---
"@senad-d/guardme": minor
---

A path rule holds behind a folder change. GuardMe judged every file name from the folder of the call, so with `denyPaths: closed/**` the call `cd closed && cat one.txt` ran while `cat closed/one.txt` was refused. The same went for `protectedCredentialPaths`, `readOnlyPaths`, `noDeletePaths` and the built-in rules: `cd .pi && echo x > guardme.yaml` replaced GuardMe's own policy file, and `cd .git/hooks && echo x > pre-commit` installed a hook. GuardMe now judges a name from every folder that the call can run its command in, and a write behind `cd` to a folder outside the project needs an allow rule there.

Entering a folder outside the project asks once: `cd ../other && npm test`. Before, it was refused for good. `d=sub; cd "$d" && ls` and `d=$(mktemp -d); cd "$d"` run, because the call sets the folder once. `cd "$dir"` asks once when nothing in the call says which folder that is.

A script started behind `cd` is inspected where it is. Before, `cd src && bash x.sh` ran `src/x.sh` while GuardMe read `x.sh` in the folder of the call, so a harmless script of the same name there let any command through, also past `zeroAccessPaths`. The same held for `python3 x.py` and `npm run`. `cd src && ./build.sh` no longer needs a script of that name in the folder of the call, and `cd src && cat 'app/[id]/page.tsx'` runs. A call with very many folder changes and names is refused with the reason, where the check took up to a minute before. See "Path rules behind a folder change" in `docs/POLICY.md`.
