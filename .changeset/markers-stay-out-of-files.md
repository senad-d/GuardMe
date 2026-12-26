---
"@senad-d/guardme": minor
---

GuardMe refuses a call that would write a marker over a real value.

An agent that reads a file with a secret sees `[hidden by GuardMe: DB_PASSWORD in .env]` in the place of the value. When it wrote the whole file back, the marker replaced the real password. Now a `write`, an `edit` or a shell command that holds such a marker is refused when the marker stands for a real value in the file it writes to. The reason says to change the other lines with `edit`. No person is asked. A new file, and a file that only mentions a marker, can be written.
