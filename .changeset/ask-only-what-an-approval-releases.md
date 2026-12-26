---
"@senad-d/guardme": minor
---

GuardMe asks only when an approval can release the call. It first judges the call as if every question were approved, and refuses it at the first attempt when it would still be refused. Before, it asked and then refused, for example for `find … | xargs grep … | head`, `cd src && find . -exec …`, or a script with one line to approve and one refused line. A call whose file names are known only at run time (`ls | xargs cat`) asks once, and the approval releases it.
