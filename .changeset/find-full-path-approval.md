---
"@senad-d/guardme": patch
---

An approved `find <folder> -exec …` or `find <folder> | xargs …` also runs when the folder is a full path inside the project. Before, GuardMe asked and then refused the call. Folders outside the project stay refused.
