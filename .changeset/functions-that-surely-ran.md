---
"@senad-d/guardme": patch
---

A shell function stands for a command only when its definition surely ran before the call. Before, a function with the name of a command hid the real command from every rule, wherever it was defined: `cat .env; cat() { :; }`, `rm -rf src; rm() { :; }` and `if false; then git() { :; }; fi; git push --force` ran without a question.
