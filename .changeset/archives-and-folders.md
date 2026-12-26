---
"@senad-d/guardme": minor
---

GuardMe judges the files that an archive unpacks and the files of a folder that a call takes whole.

Before, GuardMe did not know what an archive holds. `tar -xf a.tar`, `unzip a.zip` and `curl … | tar xz` in the project folder replaced GuardMe's own policy (`.pi/guardme.yaml`), `.env`, a git hook or a file under `readOnlyPaths`, and `tar -xPf` wrote to any path. A rule for some files of a folder did not hold for the folder above: with `denyPaths: src/private/**`, `cp -r src out` copied the files, `tar -cf a.tar src` packed them, and with `noDeletePaths: src/keep/**`, `rm -r src` removed them. `cp -r stage/.pi .` replaced the policy with a plain copy.

Archives:

- For `tar -x`, `unzip`, `jar x`, `python3 -m zipfile -e` and `python3 -m tarfile -e`, GuardMe reads the list of files in a tar, gzip, zstd or zip archive and judges each file as a write at the place it lands. It follows `-C`, `-d`, `--strip-components`, `--one-top-level`, member names, `unzip -j`, names with `..` or `/`, links inside the archive and hard links.
- `tar -xO` and `unzip -p` are judged as reads of the files they print.
- An archive GuardMe cannot read is unpacked without a question: an archive from a pipe, `.tar.xz`, `.tar.bz2`, `.7z`, an archive the same call writes first, and more than 20,000 files. The folder and the members that the call names keep their rules: `tar -xf a.tar.xz -C docs` is refused under `readOnlyPaths: docs/**`.
- A packed file is judged under the name it unpacks to: `gunzip settings.json.gz` writes `settings.json`.

Folders:

- `cp -r`, `rsync -a`, `tar -c` and `zip -r` read every file of the folders they name. `cp`, `rsync` and `mv` write every file at the place it lands, a single file included: `cp other/settings.json .` is a write of `settings.json`.
- `mv` and `rm -r` are judged for every file of the folder, also behind a pattern (`rm -r sr*`).
- `rsync --exclude NAME` and `tar --exclude=NAME` leave a name out of the check. A link is followed when the tool follows it (`cp -L`, `rsync -L`, `tar -h`, `zip` without `-y`).
- Up to 20,000 entries are checked per call. Above that, a copy or an archive of a folder in the project runs, and a move or a removal is refused when a rule names a place inside the folder.

A copy or an archive may bring files of any name into a folder that is new or empty, and into a new subfolder it makes. Rules that name a place (`docs/**`, `.pi/guardme.yaml`, `~/.ssh/**`) hold there too. A file reached this way is judged by the path rules and by the exact names of secret files, not by the words `secret`, `token` or `credential` in its name.

Changed for existing commands:

- A copy or an archive is refused for a file that a rule protects by its place (`denyPaths: src/private/**`), because the file lands outside that rule. A rule for a name anywhere (`**/.env`) does not stop it, because the file keeps its name: `cp -r . out`, `cp -r pkg out/pkg`, `tar -czf a.tgz .` and `zip -r a.zip .` run as before.
- `tar` and `zip` read the files they pack and the archive they unpack, where they counted as writes before. `tar -cf a.tar docs` and `tar -xf docs/a.tar -C out` run under `readOnlyPaths: docs/**`.
- An `--exclude` value of `rsync` is no file pattern. Before, `rsync -a --exclude '*.log' src/ out/` was refused.
- `rm -rf *` is refused, where it asked before, when a folder it matches holds a protected file.
- `rm -rf node_modules` and the removal of a folder below it run when a file in it has a name such as `secret.json`. Before, one such name refused the call.
