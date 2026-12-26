---
"@senad-d/guardme": minor
---

GuardMe checks the files behind a pattern instead of refusing the pattern. `wc -l src/*.ts`, `cat docs/{a,b}.md` and `sed -i s/a/b/ src/*.ts` run without a question when every file behind the pattern is allowed. One protected file refuses the call, and the reason names it. 0.7.4 refused every such call. A pattern that matches nothing yet asks once when the call can make the files (`git clone URL r && cat r/*.md`). A pattern that may name a hidden secret (`cat .e*`) stays refused, see `docs/POLICY.md`.
