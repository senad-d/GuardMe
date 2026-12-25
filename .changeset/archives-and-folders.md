---
"@senad-d/guardme": patch
---

GuardMe judges the files that an archive unpacks and the files of a folder that a call takes whole.

Before, GuardMe did not know what an archive holds. `tar -xf a.tar`, `unzip a.zip` and `curl … | tar xz` in the project folder replaced GuardMe's own policy (`.pi/guardme.yaml`), `.env`, a git hook or a file under `readOnlyPaths`, and `tar -xPf` wrote to any path. A rule for some files of a folder did not hold for the folder above: with `denyPaths: src/private/**`, `cp -r src out` copied the files, `tar -cf a.tar src` packed them, and with `noDeletePaths: src/keep/**`, `rm -r src` removed them. `cp -r stage/.pi .` replaced the policy with a plain copy.

Archives:

- For `tar -x`, `unzip`, `jar x`, `python3 -m zipfile -e` and `python3 -m tarfile -e`, GuardMe reads the list of files in a tar, gzip, zstd or zip archive and judges each file as a write at the place it lands. It follows `-C`, `-d`, `--strip-components`, `--one-top-level`, member names, `unzip -j`, names with `..` or `/`, links inside the archive and hard links.
- `tar -xO` and `unzip -p` are judged as reads of the files they print.
- An archive GuardMe cannot read needs a person when it is unpacked into a folder of the project that holds files: an archive from a pipe, `.tar.xz`, `.tar.bz2`, `.7z`, an archive the same call writes first, more than 20,000 files, and the tools `7z`, `cpio`, `pax`, `ditto`, `unrar`, `unar`. Into a new or empty folder, or outside the project, it runs.
- A packed file is judged under the name it unpacks to: `gunzip settings.json.gz` writes `settings.json`.

Folders:

- `cp -r`, `rsync -a`, `tar -c` and `zip -r` read every file of the folders they name. `cp`, `rsync` and `mv` write every file at the place it lands, a single file included: `cp other/settings.json .` is a write of `settings.json`.
- `mv` and `rm -r` are judged for every file of the folder, also behind a pattern (`rm -r sr*`).
- `rsync --exclude NAME` and `tar --exclude=NAME` leave a name out of the check. A link is followed when the tool follows it (`cp -L`, `rsync -L`, `tar -h`, `zip` without `-y`).
- Up to 20,000 entries are checked per call. Above that, a copy or an archive needs a person.

A copy or an archive may bring files of any name into a folder that is new or empty, and into a new subfolder it makes. Rules that name a place (`docs/**`, `.pi/guardme.yaml`, `~/.ssh/**`) hold there too. A file reached this way is judged by the path rules and by the exact names of secret files, not by the words `secret`, `token` or `credential` in its name.

Changed for existing commands:

- `tar -czf a.tgz .` and `zip -r a.zip .` are refused when the project holds a file that the rules do not let a command read, such as `.env`. Leave it out: `tar -czf a.tgz --exclude=.env .`. A plain copy keeps each file under its own name, where the rule for that name still protects it, so `cp -r . out`, `rsync -a ./ out/` and `cp -r pkg out/pkg` run as before. A copy is refused for a file that a rule protects by its place (`denyPaths: src/private/**`), because the copy lands outside that rule.
- `tar` and `zip` read the files they pack and the archive they unpack, where they counted as writes before. `tar -cf a.tar docs` and `tar -xf docs/a.tar -C out` run under `readOnlyPaths: docs/**`.
- An `--exclude` value of `rsync` is no file pattern. Before, `rsync -a --exclude '*.log' src/ out/` was refused.
- `rm -rf *` is refused, where it asked before, when a folder it matches holds a protected file.

On 12,952 recorded commands, 7 change their outcome and none becomes stricter.
