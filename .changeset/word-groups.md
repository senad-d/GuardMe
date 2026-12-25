---
"@senad-d/guardme": patch
---

GuardMe reads the brackets of the regex behind `=~` and of a group pattern such as `@(a|b)` as a part of their word, as bash does. Before, a `#` in them hid the rest of the line from every rule: `[[ a =~ (b # c) ]] || sudo ls` ran `sudo ls` unseen, and so did `[[ a == @(b # c) ]] || sudo ls` in bash 4.1 and later, and `echo @(a # b); sudo ls` after `shopt -s extglob`. `[[ "$x" =~ ^(foo|bar)$ ]] && echo ok` runs now, where GuardMe took `bar)$` for a command. `!(…)` without a space is a negated group or, after `shopt -s extglob`, a pattern: with a `#` or a here-document in it GuardMe refuses it with the reason.
