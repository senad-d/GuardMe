---
"@senad-d/guardme": minor
---

GuardMe reads comments, quotes and brackets as bash does. Before, some of them hid the commands behind them from every rule, for example an apostrophe in a comment (`# it's a test`) before `echo "$(sudo ls)"`, or `echo "${x//'"'/}"; sudo ls; echo "${x//'"'/}"`. Text that bash versions read differently is now refused with the reason: single quotes in arithmetic, a `case` in a quoted `"$(…)"` with a command between single quotes, some substitutions between single quotes inside `"${…}"`, and `<(` or an unpaired bracket in a command inside arithmetic.
