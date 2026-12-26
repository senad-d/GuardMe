---
"@senad-d/guardme": minor
---

Code that changes a file outside the project by a relative name is refused like code that names the full path: `node -e "fs.writeFileSync('../other/a','x')"`, `python3 -c "open('../other/a','w')"`, and `node x.mjs` when the script holds such a line. The reason names the script, the line and the path. Before, only the full path was refused.

The name counts from the folder in which the code starts, so `cd packages/a && node build.mjs` can write `../../dist/x` inside the project. When the code can start in several folders, GuardMe refuses the call only if the name leads outside from each of them. A folder that an `allowPaths` rule opens and the temp folders stay writable. Behind `cd ../other &&`, code that writes `x` is refused like `touch x` there.

GuardMe does not judge a relative name when the code changes its folder or passes one on (`process.chdir`, `os.chdir`, `cwd:`), when the call enters a folder that GuardMe cannot read (`cd "$DIR"`), or when the name is joined to another value (`join(import.meta.dirname, '../a')`).
