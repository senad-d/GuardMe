---
"@senad-d/guardme": minor
---

GuardMe checks the host files that a Docker call names.

Before, `docker *` was allowed whatever it named. `docker run -v ~/.ssh:/s …` gave a container the private keys that the agent may not read itself, and `docker cp c:/x /etc/x` wrote outside the project. Now these calls are refused:

- A mount of a protected file (`-v ./.env:/x`, `-v ~/.kube/config:/c`) or of a folder that holds only credentials (`-v ~/.ssh:/s`, `-v ~/.aws:/a`). This goes for `-v`, `--volume`, `--mount` and the `device` of a volume.
- A container command that names a protected file below a mount: `docker run -v ~/.kube:/k alpine cat /k/config`.
- `docker cp` of a protected file or of a folder that holds one, and `docker cp` to a host path that the agent may not write.
- `--env-file .env`.

All other Docker calls run as before: a mount of any other folder, also of `/`, `/etc` or the project with an `.env` file in it, named volumes, the Docker socket, `--privileged` and `docker compose up`. A container command that reads a whole mounted folder is not seen (`grep -r x /k`). The values of the known credential stores are hidden in its result.
