---
"@senad-d/guardme": minor
---

GuardMe judges the body of a loop or condition that follows its header without a `;`. Before, `for f do sudo ls; done`, `for ((;;)) { sudo ls; }` and `if [[ a ]] then sudo ls; fi` ran without a question.
