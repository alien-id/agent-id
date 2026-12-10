---
"@alien-id/agent-id-vault": minor
---

A card can be stored for its security code alone. `add --type card --form --code-only NNNN`
raises a form with one box and stores the code with the card's last four digits, for a
website that keeps the card and asks only for its code. `list` marks such a record
`codeOnly`, and `card-fields` reports the security code as the one field it can fill.
`add --type card --form --complete NNNN` raises the whole card form for that record with
the code box optional: the saved code stays in the vault and is kept when the number typed
ends in the same four digits, and a number ending otherwise needs its own code.
