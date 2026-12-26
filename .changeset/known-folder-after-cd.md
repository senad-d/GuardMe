---
"@senad-d/guardme": patch
---

A `cd` back into the project runs without a question when the call itself says where it starts: `cd src && ls && cd .. && ls`, `cd a/b && npm test && cd ../..`, `cd src && cd ../lib && ls`, `cd src && ls && cd -`. Before, GuardMe counted the `..` from the folder of the call and asked, as if the call left the project.

A file that a redirect names behind such a `cd` counts from the folder the call is in. `cd src && cd .. && echo x > new.txt` runs, where it was refused as a write outside the project.

The same holds for a name that starts with `../`, and behind a pipe: `cd src && echo x > ../new.txt`, `cd src && cp a.ts ../b.ts` and `cd src && npm test | tee ../test.log` run. Before, they were refused as a write outside the project. In 1,507 random calls with `cd` that GuardMe lets run, neither bash nor zsh wrote a file outside the project.

GuardMe still asks when the call can start the `cd` in the folder of the call or somewhere it does not know: `cd ..`, `cd src; cd ..`, `cd src && cd ../..`, `cd "$X" && cd ..`, a link, `CDPATH` or `OLDPWD` in the call. Protected files behind such a `cd` stay refused.
