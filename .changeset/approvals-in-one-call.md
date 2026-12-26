---
"@senad-d/guardme": minor
---

A call with two things to approve asks twice instead of three times: after the first approval GuardMe asks for the second one right away. In `agent` mode a call that no retry can release says so at the first attempt. Before, 9 of 3,231 recorded commands were told to retry, and the retry was always refused.

In `agent` mode one block now covers the whole call. Its message lists every part that needs approval, and one identical retry in a later turn releases all of them. Before, each script in a call cost its own block and retry, so two parts took up to four attempts and three parts up to eight. The retry has to be the same call, with the same tool, input and folder. Only the `timeout` may differ. Before, a block or a session allowance for one command also released a longer or changed call that held it.
