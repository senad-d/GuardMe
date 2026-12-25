---
"@senad-d/guardme": patch
---

GuardMe asks only when an approval can release the call. It first judges the call as if every question were approved, and refuses it at the first attempt when it would still be refused. Before, it asked and then refused, for example for `find … | xargs grep … | head`, `cd src && find . -exec …`, or a script with one line to approve and one refused line. The refusal of a call whose file names are known only at run time says what to do instead. This change allows no call that was refused before.
