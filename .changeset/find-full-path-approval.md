---
"@senad-d/guardme": minor
---

An approved `find <folder> -exec …` or `find <folder> | xargs …` also runs when the folder is a full path inside the project. Before, GuardMe asked and then refused the call. A folder outside the project asks once too, where it was refused before.
