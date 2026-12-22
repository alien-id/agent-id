# @alien-id/agent-id-vault

## 7.16.0

### Minor Changes

- [#188](https://github.com/alien-id/agent-id/pull/188) [`561c2fc`](https://github.com/alien-id/agent-id/commit/561c2fcdfac71b4bf7904468b7b26d3aeed7da7e) Thanks [@sbelan-eti](https://github.com/sbelan-eti)! - A card can be stored for its security code alone. `add --type card --form --code-only NNNN`
  raises a form with one box and stores the code with the card's last four digits, for a
  website that keeps the card and asks only for its code. `list` marks such a record
  `codeOnly`, and `card-fields` reports the security code as the one field it can fill.
  `add --type card --form --complete NNNN` raises the whole card form for that record with
  the code box optional: the saved code stays in the vault and is kept when the number typed
  ends in the same four digits, and a number ending otherwise needs its own code.

- [#190](https://github.com/alien-id/agent-id/pull/190) [`2bfdbef`](https://github.com/alien-id/agent-id/commit/2bfdbef360dff1e7c33dccecdf4fa33ded156b91) Thanks [@stelchankad](https://github.com/stelchankad)! - `add --type login --form --username <id>`: the card's username box starts with that identifier, and the human keeps it or types another. The loopback form shows a non-secret text field's `default` as its starting value, and the terminal prompt shows it in brackets and takes it on an empty answer.

- [#191](https://github.com/alien-id/agent-id/pull/191) [`49b0810`](https://github.com/alien-id/agent-id/commit/49b0810ffa5c42e8f34edd35e3d28abcefc049e6) Thanks [@truehazker-eti](https://github.com/truehazker-eti)! - Every write to `vault.enc` holds a lock: the CLI's writing commands, `import`, `rekey` and the
  proxy. The file is re-read under it, so two writers no longer undo each other. The lock file
  `vault.enc.lock` names its holder by pid and start time and is taken over when that process is
  gone; a writer waits up to 10 s for a live one and then answers `VAULT_BUSY`, with nothing changed.
  A handle takes it with `beginWrite()` and gives it back with `endWrite()` or `lock()`. A `save()`
  without it takes the lock for the save alone and fails with `VAULT_CHANGED` when the file was
  written since the handle read it.

  New command `rename --name X --to Y`: the record keeps everything but its name and its `updatedAt`.
  It refuses a name that is taken and a credential that is not there.

### Patch Changes

- Updated dependencies [[`2bfdbef`](https://github.com/alien-id/agent-id/commit/2bfdbef360dff1e7c33dccecdf4fa33ded156b91)]:
  - @alien-id/agent-id-core@7.8.1

## 7.15.0

### Minor Changes

- [#181](https://github.com/alien-id/agent-id/pull/181) [`a890d06`](https://github.com/alien-id/agent-id/commit/a890d06443d02363491b62c8d03a869ce01227c0) Thanks [@atemerev](https://github.com/atemerev)! - An in-vault EVM wallet signs EIP-712 typed data, for the domains its record lists and no other. `evm.mjs` gains `hashTypedData` / `signTypedData` (strict: an undeclared field, a missing value or a number out of range is refused, not encoded) and the rule matcher. A struct's name may be namespaced, identifiers joined by colons, as Hyperliquid signs its user actions (`HyperliquidTransaction:ApproveAgent`); a field's name stays a plain identifier. A wallet record takes a `typedDataAllowlist` of `{primaryType, domain}` rules that match the whole domain; it is default-deny, so a key signs no typed data unless told to, and never a token permit by accident. `vault generate --type evm-keypair --typed-data-allowlist '<JSON>'` sets the rules at birth, `vault set-typed-data --name N --rules '<JSON>' | --clear` replaces them (adding a rule asks the owner on the secure prompt, removing one does not), and `vault list` shows every signing rule a wallet carries. `vault wallet-sign --name N --transaction | --typed-data` answers one signature for a process that holds the vault and broadcasts on its own, under the same rules; the key is never printed. The proxy answers `eth_signTypedData_v4` and `eth_accounts` itself, and refuses `personal_sign`, `eth_sign` and the older typed-data versions instead of forwarding them.

- [#181](https://github.com/alien-id/agent-id/pull/181) [`a890d06`](https://github.com/alien-id/agent-id/commit/a890d06443d02363491b62c8d03a869ce01227c0) Thanks [@atemerev](https://github.com/atemerev)! - An in-vault EVM wallet carries two settings that only its owner writes: `withdrawalAllowlist`, the accounts its funds may leave to, and `dailySpendLimitUsd`, the most it may trade in 24 hours. `vault set-withdrawal --name N` and `vault set-daily-limit --name N` raise the secure prompt, where the owner types the address (with a name for it) or the figure; no flag carries either in, so an agent can ask for the card and can take an entry away (`--remove <address|label>`, `--clear`) and cannot add one. An address in mixed case must pass its EIP-55 checksum and is kept in that form; the wallet's own address and the zero address are refused. A third setting, `refundAddresses`, holds one address per foreign chain for funds the owner sends in through a swap that then fails: `vault set-refund --name N --chain CODE` has the owner type it, `--remove CODE` and `--clear` take it away. `vault list` shows all three settings. The vault keeps them and does not enforce them: the process that carries out trades reads them and holds itself to them.

- [#182](https://github.com/alien-id/agent-id/pull/182) [`797501f`](https://github.com/alien-id/agent-id/commit/797501f475b402a42f40a6c556c20c98939ffbbc) Thanks [@stelchankad](https://github.com/stelchankad)! - `vault add` takes `--if-absent` and `--expect-kind <kind>`. An add is an upsert by name, so a caller
  that stores what the owner just typed could swap an unrelated record for it. `--if-absent` refuses a
  name that is taken. `--expect-kind` refuses a name taken by anything but a personal record of that
  kind, which is how a caller says it replaces that very record; it takes one of the personal kinds,
  and the record being added must be `--type personal --kind` that kind. Either refusal stores
  nothing, and where the vault unlocks without asking the owner, it comes before the form is raised.

### Patch Changes

- Updated dependencies [[`a890d06`](https://github.com/alien-id/agent-id/commit/a890d06443d02363491b62c8d03a869ce01227c0)]:
  - @alien-id/agent-id-core@7.8.0

## 7.14.0

### Minor Changes

- [#176](https://github.com/alien-id/agent-id/pull/176) [`a1e66d7`](https://github.com/alien-id/agent-id/commit/a1e66d7b2891ffef8a2d343c3026b8940e44ce52) Thanks [@stelchankad](https://github.com/stelchankad)! - A login keeps the owner's replies to a website's secret questions. `vault set-answer --name N --key K [--question Q] --form` raises a secure card showing the question, stores the reply under `answers.K`, and the browser types it as `N.answers.K`. `vault list` shows a login's `answerKeys`, never the replies, and `answers` is a secret field: it is scrubbed on lock and sealed on an access-restricted record.

- [#177](https://github.com/alien-id/agent-id/pull/177) [`d2c327d`](https://github.com/alien-id/agent-id/commit/d2c327d05a7cdf91946311443d202327f5570f1e) Thanks [@stelchankad](https://github.com/stelchankad)! - A caller can raise the credential card itself and hand the answer back. `vault form-spec` takes the flags `add` takes and prints the card `add --form` would raise (`title`, `description`, `fields`, `label`, `security`) without raising it or opening the vault, after the same shape checks `add` makes. `add --form --values-stdin` reads that card's values as a JSON object on stdin instead of raising the card, and stores them exactly as an answered card would, Save to vault included. A host that keeps its own secure-prompt channel can then show the card the moment the owner asks for it, rather than starting `add --form` first.

- [#175](https://github.com/alien-id/agent-id/pull/175) [`085420b`](https://github.com/alien-id/agent-id/commit/085420ba15e2a94d8cc31d728122ad7c66adc426) Thanks [@stelchankad](https://github.com/stelchankad)! - A card the owner did not keep carries its billing address itself, so the address leaves the vault with the card instead of outliving it as a credential of its own, and the address screen for such a card no longer offers to keep the address. The note for an unkept card now says it is removed once typed into the checkout.

- [#180](https://github.com/alien-id/agent-id/pull/180) [`f6466ce`](https://github.com/alien-id/agent-id/commit/f6466cea7f60b4a8bd51a786470f30f404477860) Thanks [@alekseiEti](https://github.com/alekseiEti)! - The vault keeps the owner's own details. `vault add --type personal --kind <phone|date_of_birth|passport|visa|national_id|driving_licence|residence_permit|tax_id|bank_account|health_insurance> --form` raises a secure card with fixed labels and stores the values sealed under `fields`, read back with `vault read-personal --name N`. `--type address --form` stores an address that belongs to no card, read with `vault read-address --name N`. Both are form-only, read-only and take no `--domains`. A new `confirm` field on a record says whether the owner is asked before it is typed into a website: on by default, turned off only by the owner on the card, and shown by `vault list` with a personal record's `kind` and field names, never its values.

### Patch Changes

- [#174](https://github.com/alien-id/agent-id/pull/174) [`0a5bf07`](https://github.com/alien-id/agent-id/commit/0a5bf07a71a3a6a7e102a9d35492471b13cae284) Thanks [@stelchankad](https://github.com/stelchankad)! - Put the vault on the disk before renaming it into place, so a machine that loses power does not come back to a file of NUL bytes that no unlock can open.

## 7.13.0

### Minor Changes

- [#172](https://github.com/alien-id/agent-id/pull/172) [`6ac3fa8`](https://github.com/alien-id/agent-id/commit/6ac3fa8ff80d2ccc1f7110032a4018013c2b21ce) Thanks [@stelchankad](https://github.com/stelchankad)! - The billing address is asked for when a checkout needs it, not when the card is
  stored.

  `add --type card --form` raised the address screen right behind the card's,
  with seven boxes the owner could not get past — and no way to tell, from a
  checkout in Dubai that never asks, that none of it would be needed. The only
  way out was the phone's Back, which declined the screen; the card was then
  stored without an address and the caller was told nothing, so the agent could
  neither know nor ask.

  The card screen is now the whole of `add`. The address has a command of its
  own, `set-address --card N --form`, for the agent to run once a form in front
  of it asks for boxes the card cannot answer: an address the vault already holds
  is linked to the card without a word (`source: "existing"`), a card that has one
  is left alone (`"already"`), and only a vault with none puts the screen in front
  of the owner (`"typed"`). `--replace` asks again regardless, for an address that
  lacks a box a shop insists on. Every answer carries `fields` — the names a
  checkout can now be filled with, never the values — and an owner who closes the
  screen, or asks for the browser, ends the command the way `set-totp` is ended,
  with the card untouched.

  The state and the postal code are optional on that screen, alongside the second
  street line: most countries have no states and some sixty issue no postal code,
  so a required box there was a box the owner had to invent something for. A
  checkout that insists on one refuses the fill for that box before anything is
  spent, which is where the question belongs.

## 7.12.0

### Minor Changes

- [#170](https://github.com/alien-id/agent-id/pull/170) [`c0381e2`](https://github.com/alien-id/agent-id/commit/c0381e21056e9b0efefd340ccece3d6d078a42c0) Thanks [@stelchankad](https://github.com/stelchankad)! - A card asks whether to keep it, and its address is readable on its own.

  The secure form for a card never carried the "Save to vault" box every other
  credential offers, so a card was stored for good and the owner was told
  nothing. It carries it now, with a window of its own: a sign-in is consumed at
  a known moment and a purchase is not, so an unkept card lives a day rather than
  the half hour an unkept sign-in gets.

  Two readers join `read-card`, and neither hands a card over. `card-fields`
  answers with the names of the fields this card can fill, so a caller can refuse
  a box the card has no value for before it spends anything; `read-address`
  answers with the address the card is billed to and nothing else, because a
  delivery step asks for an address long before anything is paid.

## 7.11.0

### Minor Changes

- [#169](https://github.com/alien-id/agent-id/pull/169) [`058bcf5`](https://github.com/alien-id/agent-id/commit/058bcf52120c8f93cc5d34aad657a793816b38d6) Thanks [@stelchankad](https://github.com/stelchankad)! - The billing address a card is billed to.

  A card-not-present payment is checked against the address the card is billed
  to, so a stored card that has none cannot complete most checkouts. `address`
  joins the credential types — eight fields, of which only the second street
  line is optional — and it is asked for on a screen of its own, after the card,
  so neither form is a wall of twelve boxes. Closing that second screen stores
  the card without an address rather than losing it.

  The address is a record in its own right, and the card holds a reference to
  it, so a second card reuses the address the owner already typed. Its name
  discloses nothing about where they live: `billing-1`, `billing-2`, matched by
  value so the same address is never stored twice. Every field is in
  `SECRET_FIELDS` — an address is personal data, and `show` seals it the way it
  seals a card.

  `read-card` resolves the reference, so whatever types a checkout form reads
  one shape whether the address lives in its own record or inside the card. A
  card stored before this reads back with no billing block, and a checkout that
  asks for no address is filled exactly as before.

- [#160](https://github.com/alien-id/agent-id/pull/160) [`093ad66`](https://github.com/alien-id/agent-id/commit/093ad66622dea34a5eb98ac2f9dbedca83d7c109) Thanks [@stelchankad](https://github.com/stelchankad)! - A payment card the owner can store, typed only into the secure form.

  `card` joins the credential types: four fields (`cardNumber`, `cardExpiry`,
  `cardSecurityCode`, `cardholderName`), validated where they are stored — 12-19
  digits and Luhn on the number, `MMYY` still ahead on the expiry, three or four
  digits on the security code. A number mistyped by one digit is otherwise only
  reported by the merchant, after the owner has approved a payment.

  Every one of the four is in `SECRET_FIELDS`, so a lock wipes all of it and
  `show` redacts all of it. The record is `access: "ro"` rather than
  `exportable: false` — the latter means "generated in-vault, never typed into a
  page", which is the one thing a card exists to do.

  `ro` is a rule and not a default. The access level is what decides whether
  `show` seals the record, and the caller of `vault_add` is the agent, so
  `--access rw` would have left the number, the expiry and the code readable
  through the agent's own channel. A card now refuses any level but `ro`, the
  way it refuses `--domains`.

  The four names are a wire contract, not labels: the secure-input envelope
  carries no field type, so the name a value is sealed under is what picks the
  keyboard and the paired expiry/code row on the phone.

  `add --type card` is form-only. A PAN passed as a flag is a PAN in the process
  table, in `ps` output and in the shell history. It also takes no `--domains`:
  a card carries no allowlist at all, and what says where it may be typed is the
  merchant host on the payment intent the owner approved, which the agent runtime
  enforces.
  The empty list matches no host, so default-deny holds literally here too.

  The form's own sentence says the card asks for approval on every payment. It
  drops the `ro` line that a login card carries — "the agent can read this" is
  the opposite of the promise being made to somebody typing a card number.

  `read-card --name N` is the one path that hands the four values over, for the
  process that types them into a checkout — `show` keeps sealing a card, so the
  values are not what an agent gets back when it asks what it has stored. The
  command is not a privilege boundary (the vault opens with the agent key, and
  anything that can run it can import the library); it is a named, greppable path
  in place of a flag on `show`. What guards a card is the owner's per-payment
  approval, enforced by the caller that spends it.

  Only the security code is masked as it is typed. `secret` on a form field
  decides masking and nothing else — `SECRET_FIELDS` is what makes a value a
  secret in storage, and it covers all four — so masking the number bought
  nothing and cost the owner the ability to check it against the card in their
  hand. The expiry is labelled `MM/YY`, the way a card face writes it, and the
  separators that invites are stripped on the way in: the stored form is bare
  digits, which is what the validators and the fill expect.

## 7.10.0

### Minor Changes

- [#163](https://github.com/alien-id/agent-id/pull/163) [`2bd9cc4`](https://github.com/alien-id/agent-id/commit/2bd9cc44ca52dc5025344b04905adf0ba2d70d98) Thanks [@stelchankad](https://github.com/stelchankad)! - Add `set-login-url`, so moving a login's sign-in address does not ask the owner
  for the secret again.

  `loginUrl` is load-bearing for a `login` — auto-login has nowhere to start
  without it — and whether it is right is only discovered by driving it. A site
  moves its sign-in page, or the stored address was a guess at a path that never
  existed. Either way the secret is still correct, and until now the only way to
  change that one field was re-adding the credential, which raises the card and
  asks the owner to retype a value they never got wrong.

  It follows the other five correctors: `--name` and the one field, refusing a
  type that has no sign-in address, and re-validating through the record's own
  rules so a corrector cannot store an address `add` would have refused.

### Patch Changes

- [#165](https://github.com/alien-id/agent-id/pull/165) [`5225e57`](https://github.com/alien-id/agent-id/commit/5225e573fbcfc68cc554f43a944cf32f08f48cd5) Thanks [@TemMax](https://github.com/TemMax)! - Write `vault.enc` atomically (temp file + rename) so a concurrent reader never sees a torn file.

## 7.9.0

### Minor Changes

- [#153](https://github.com/alien-id/agent-id/pull/153) [`0f5ea1f`](https://github.com/alien-id/agent-id/commit/0f5ea1f7821eacd765c0d4b6a6f70aea968b9a0c) Thanks [@stelchankad](https://github.com/stelchankad)! - The credential card carries a "Save to vault" box, on by default, behind `AGENT_ID_SAVE_TO_VAULT_BOX=1` until the phone app that draws it has shipped. Turned off, `vault add --form` keeps the record for this sign-in only — marked `transient`, listed as such, dropped from every open once its 30-minute window passes and from disk on the next save — and the result says `transient: true` so the caller knows not to plan a later sign-in around it. Turning it off on a re-add of a credential the owner already keeps leaves that credential kept.

### Patch Changes

- [#154](https://github.com/alien-id/agent-id/pull/154) [`827dc5e`](https://github.com/alien-id/agent-id/commit/827dc5eed8ce6189e437313af32f71679d1c8ff8) Thanks [@stelchankad](https://github.com/stelchankad)! - `assertHostAllowed` throws with `code: "HOST_NOT_ALLOWED"` (and the offending
  `host`), so a caller can tell a domain-allowlist refusal from a page fault
  without reading the sentence.
- Updated dependencies [[`0f5ea1f`](https://github.com/alien-id/agent-id/commit/0f5ea1f7821eacd765c0d4b6a6f70aea968b9a0c)]:
  - @alien-id/agent-id-core@7.7.0

## 7.8.0

### Minor Changes

- [#148](https://github.com/alien-id/agent-id/pull/148) [`cd0f741`](https://github.com/alien-id/agent-id/commit/cd0f74180768077d3be79c129776e2320514c517) Thanks [@stelchankad](https://github.com/stelchankad)! - Tell a card the owner ended from a card that broke, and say which ending it was.

### Patch Changes

- [#148](https://github.com/alien-id/agent-id/pull/148) [`9aa1a4f`](https://github.com/alien-id/agent-id/commit/9aa1a4f2a8d7ea4143cda33324d20b068e74aaa9) Thanks [@stelchankad](https://github.com/stelchankad)! - Name all three endings a code card can have, not one of them, and say plainly when a browser cannot finish the job it was handed.

- Updated dependencies [[`6e893dc`](https://github.com/alien-id/agent-id/commit/6e893dc44c2b0054c129319144673fa5f268868c)]:
  - @alien-id/agent-id-core@7.6.0

## 7.7.1

### Patch Changes

- Updated dependencies [[`64f8c6c`](https://github.com/alien-id/agent-id/commit/64f8c6c5e4e2c0d2761921db16cad2e62e9a6865)]:
  - @alien-id/agent-id-core@7.5.0

## 7.7.0

### Minor Changes

- [#142](https://github.com/alien-id/agent-id/pull/142) [`601be60`](https://github.com/alien-id/agent-id/commit/601be60541dbe3edb4e9cba437a0800b7f273b11) Thanks [@stelchankad](https://github.com/stelchankad)! - Raise the code card from either path, and let a wrong record be corrected.

  A live sign-in on a phone found three ways this fell over, and they share a
  shape: a decision made before anyone had seen the sign-in page, and no way back
  once it turned out wrong.

  **A credential that says the site has no codes now gets corrected instead of
  ending the run.** `otp: "none"` is a claim about the site; the site asking for a
  code is the evidence against it. Auto-login used to return `otp-unexpected` and
  stop — password typed, code mailed, no card to type it into. Both paths that
  reach a code (auto-login and a sign-in driven by hand through `fill-otp`) now
  raise the card, and write the corrected mode back once the owner has supplied a
  code. Not before: `otp-required` is also what a signed-in page inviting the owner
  to switch on two-factor authentication classifies as, and correcting a record
  from that would overwrite an explicit `--otp none` off a page that asked for
  nothing.

  **`fill-otp` passes the same hints auto-login does.** It called `resolveOtp` with
  nothing at all, so a card raised that way carried neither the cell count nor
  where the code went — which is why the code screen kept drawing a plain field.
  The DOM read behind both is now one exported function.

  **A row of code boxes is counted even when it says nothing.** Booking.com renders
  six inputs and constrains them in script, with no `maxlength` anywhere; only
  boxes that declared it were counted, so the site this was built for got no count
  at all. A box now qualifies by taking a code — `one-time-code`, a numeric keypad,
  or a declared single character — and the row it belongs to has to look like one:
  siblings under a container of their own, nothing else in it, uniform shape, and
  either a declared single character or the page's own word that a code was sent.
  Four numeric inputs is a payment form, and a card drawn with four cells for it
  submits on the fourth character with no button to recover.

  **A code spread across a row is typed per box and checked per box.** Counting
  characters could not tell six boxes holding one each from one box holding all
  six, and the whole row is cleared first so a refused code leaves nothing behind
  to splice into the next one.

  **`set-otp` exists.** `set-totp`, `set-recipe`, `set-domains` and `set-access`
  could all fix a stored credential; how it answers a code could not. Re-adding was
  no answer: `vault add` on an existing name is a silent upsert that rebuilds the
  record from that one invocation, so it would have taken the TOTP seed, the recipe
  and the login URL with it — and asked the owner to retype the secret on the way.
  A targeted edit is the whole point.

  **A silent `otp` now means `interactive`, not `none`.** Sites add second factors
  far more often than they drop them, and the two mistakes do not cost the same: a
  card can be dismissed, an abandoned sign-in leaves a password typed and a code
  already sent. This holds wherever the field is read, not only where it is
  written — `add`, validation and `vault list` each used to resolve silence for
  themselves, so a credential the sign-in would raise a card for was reported to
  the agent as having no codes. One consequence worth stating: a stored
  `passwordless` login that never carried an `otp` field now validates, where it
  was previously refused for having neither a password nor a code step.

  **A dismissed card is told from a broken one, on both paths.** Closing the card
  answers 409, which arrived as a bare `HTTP 409` — a fault, and the sensible reply
  to a fault is a retry, so the owner who had just dismissed it got it straight
  back. The dismissal now carries its own code and becomes the `otp-declined`
  outcome. That code is set in `agent-id-core`, which is why it is released here:
  without the bump the browser plugin would resolve a published core that never
  sets it, and the retry loop would be exactly as open as before. The hosted
  provider's timeout gained its code for the same reason — `otp-timeout` was
  unreachable whenever the card came from it.

  **And the read-back guard covers the whole row.** A code spread across six boxes
  was tagged on one of them, leaving five characters readable through
  `get --what value` one at a time. Every box the code is written into is tagged
  now, and tagged before the code goes in.

### Patch Changes

- Updated dependencies [[`601be60`](https://github.com/alien-id/agent-id/commit/601be60541dbe3edb4e9cba437a0800b7f273b11), [`ce1e00c`](https://github.com/alien-id/agent-id/commit/ce1e00ca9f85b4cb6e44a1914cf7798350d4e67b)]:
  - @alien-id/agent-id-core@7.4.0

## 7.6.0

### Minor Changes

- [#136](https://github.com/alien-id/agent-id/pull/136) [`9402bf9`](https://github.com/alien-id/agent-id/commit/9402bf9b0bda3ac402df7fe4c8a5b93b991c7207) Thanks [@stelchankad](https://github.com/stelchankad)! - Say what a sign-in page asks for, and write the card for the person reading it.

  Both halves are corrections to the previous release, which shipped and did not
  work.

  **`form-inspect`'s output shape changed**, which is why the browser package takes a
  major: a control the page has staged now arrives under `staged` instead of among
  `controls`, and a sign-in page answers with `signIn`. The desktop host reads this contract in
  its `vault_add` description, so the two move together.

  **The staged password came back as a flag, and the flag was read straight past.**
  `form-inspect` was reporting a control the page had taken out of the
  accessibility tree with `hidden: true` rather than leaving it out. An agent
  inspecting Booking.com's e-mail screen saw a password control, said as much —
  "I saw a technical password field in the markup" — and stored a credential the
  site has no use for. It moves to `staged` — not left among the fields on offer, and not dropped either.
  Dropping was tried and was worse: "the page is asking for something else" is
  satisfied by ANY live input anywhere, so a cookie banner carrying a checkbox took a
  whole sign-in form out of reach with no ref left to recover it.

  And the conclusion is stated rather than implied. On a page with an identifier
  field and a submit beside it, `form-inspect` now answers with
  `signIn: { identifier, passwordAsked }`. The submit is what keeps a newsletter box
  in a footer from being reported as a site with no password.
  A caller acts on a statement; a flag on one control among ten is something it
  has to interpret, and interpretation is what failed.

  **The card was written for the system, not the owner.** It read "Sign in to
  account.booking.com / Identifier only — the sign-in code is asked for at
  sign-in · login · _.booking.com / Sealed with AES-256-GCM (key via
  HKDF-SHA256)". The type and the domain allowlist are how an agent addresses a
  credential — `_.booking.com` reads to a person as a typo — and the cipher names
  told them nothing they could act on while reading as a warning label on a screen
  meant to reassure.

  The title now says what is being asked and the line below says what it is for:

  ```
  Enter it securely
  Booking.com sign-in. You type it on a sealed screen. The code comes at sign-in.
  I never see it and it isn't saved anywhere
  ```

  The site is named as the owner would name it: a sign-in subdomain is dropped
  from the front (`account.booking.com` → `Booking.com`), and only from the front,
  because working out the registrable domain needs a public-suffix list and
  guessing turns `example.co.uk` into `co.uk`. The access level survives the cut —
  `ro` is a grant being made in the moment of typing.

## 7.5.0

### Minor Changes

- [#133](https://github.com/alien-id/agent-id/pull/133) [`989a4ad`](https://github.com/alien-id/agent-id/commit/989a4ad054ce0045638bb0736daa7376d7369005) Thanks [@stelchankad](https://github.com/stelchankad)! - Name the site on the secure card, and say where the code went.

  Three things a live Airbnb sign-in showed the owner, none of them true or useful.

  - **The card was titled with the credential's name.** The agent had named its
    record `airbnb-passwordless-again`, and that reached the screen verbatim —
    the owner was asked to "Add credential: airbnb-passwordless-again" while
    looking at Airbnb's sign-in page. The name is the vault's key and the agent's
    to choose; the title now names the site instead, taken from `loginUrl` or the
    narrowest literal entry in `domains` (a wildcard names a family of hosts, not
    a site). With nothing to derive a host from, the name is still better than
    nothing. The same swap applies to the code card, which had the same fault.
  - **The identifier field promised a mailbox.** It was labelled
    "Username / email" for every login, while Airbnb's own first screen says
    "Phone number or email". The owner entered an address and waited for a letter
    the site had sent as an SMS. A passwordless login now says "Email or phone
    number"; a password login keeps the old label, where the field really can be a
    username.
  - **The code card never said where the code went.** It read "airbnb.com sent
    you a code", so the channel was left to be guessed. The page has already said
    it — "We sent a code to +1 ••• ••• 4817" — and `codeDestination` reads that
    back. It reads it back only when the captured text is recognisably an address,
    a number, or a named place: naming the wrong channel is worse than naming
    none, because it sends the owner somewhere the code is not and then convinces
    them it never came. Unrecognised, the copy claims no channel and names both
    places to look.
  - **The card never said a second one was coming.** The chat row renders the
    description under the title, and for a passwordless login that line was
    metadata (`login · www.airbnb.com`). Submitting the first card looks like
    nothing happened — the site is off sending a code — so it now leads with "A
    sign-in code follows on the next card". The access level stays on that line:
    `ro` is a grant the owner is making while they type.

## 7.4.0

### Minor Changes

- [#129](https://github.com/alien-id/agent-id/pull/129) [`f0417b8`](https://github.com/alien-id/agent-id/commit/f0417b83226c4556f18b18a89f47b66749f73d50) Thanks [@stelchankad](https://github.com/stelchankad)! - Support sites that have no password, and gate auto-login recipes on the credential's domain allowlist.

  A `login` credential required both a username and a password, so a site that
  signs you in with an identifier plus a code sent by mail or SMS could not be
  expressed. Because the secure-input card is derived from the credential type,
  every such sign-in reached the owner as a two-field login/password form that
  could not be filled truthfully.

  - `login` gains `passwordless`, a separate axis from `otp` so that "a password
    AND an e-mailed code" stays expressible. A passwordless login must carry
    `otp=interactive` or `otp=totp`, and its `--form` card renders a single
    identifier field; the code is collected at sign-in time instead.
  - `recipe` became writable (`vault add --recipe`, and a new `vault set-recipe`).
    It was validated in the store and read by auto-login while nothing could set
    it. The step vocabulary is now checked on write rather than throwing mid-login.
  - **Security:** `runRecipe` navigated anywhere and substituted `{password}` /
    `{otp}` into any selector with no host check. Now every navigation target is
    checked against the credential's `domains`, and so is the live origin of every
    step that resolves a secret — twice, before and after the value is resolved,
    because resolving `{otp}` awaits the owner for minutes and the page is free to
    navigate in that window. `runRecipe`'s `domains` option is required, so the
    check cannot be omitted by a caller. A step whose value is a literal is not
    gated; nothing secret is at stake in one.
  - `vault set-domains` edits that allowlist on a stored credential. It has to
    exist now that the list is load-bearing: a sign-in only reveals which hosts it
    redirects through once it has been driven, and the alternative was remove +
    re-add, which asks the owner for the secret again.
  - One run answers a code challenge twice at most, then reports `otp-rejected`.
    A code is mistyped or outrun often enough that one shot is the wrong budget;
    the retry card says the previous code was refused, so the owner reads the
    current one instead of retyping. For a stored seed the retry waits out the time
    window first — within one period the seed produces the same digits, so an
    immediate retry resubmits exactly what was just refused. Re-asking a human for
    a code the site has already refused is both useless and unaffordable: the first
    card waits ten minutes and the host kills the process at sixteen.
  - The retry card is sized by where the code comes from. A generated one is read
    off a device the owner is already holding, so its retry is a glance (2 min); a
    mailed one sends them back to the mailbox, and two minutes expired on a live
    sign-in with the owner still fetching it (4 min). Neither can be a second
    full-length card — the host's sixteen-minute ceiling covers the whole run, page
    work included.
  - An unanswered code card is reported as an `otp-timeout` outcome instead of
    throwing. The error used to travel straight out of auto-login, so the caller
    learned nothing about where the browser stopped — and it had stopped somewhere
    useful, on the code screen, where a fresh code still finishes the job. The
    escalation says as much: the credential is fine, and no password is missing.
  - The code field is not masked. Every other value this vault collects is, and for
    a password or a token that is right — it is long-lived, reusable, and the owner
    already knows what they typed. A code is none of those: single-use, dead in
    minutes, and copied by hand out of a mail client, which is exactly the
    transcription whose slips the dots would hide.
  - `login` no longer falls back to `domains: ["*"]`. `"*"` is a not-applicable
    placeholder that matches no host, so that default minted credentials which
    could never be typed anywhere.
  - The e-mail-first screen of a passwordless flow no longer classifies as
    `logged-in`, which had been sealing unauthenticated profiles while reporting
    success.
  - `vault list` reports a login's non-secret shape (`otp`, `passwordless`,
    `loginUrl`, `hasRecipe`).
  - The secure form quotes the caller's real `timeoutMs` to the human instead of a
    hardcoded "5 min" — the sign-in card's window is 10 minutes, and that line is
    what a person reads to decide whether they can go fetch a mailed code.
  - The classifier generalises past one site's markup: a phone-first opening screen
    (Airbnb, Uber, Telegram) is recognised as an identifier step, the code-copy
    vocabulary covers spelled-out digit counts and login / confirmation / access
    code wording, and a mailed sign-in LINK gets its own `magic-link` outcome that
    escalates to the owner instead of being reported as success.
  - A QR sign-in (Telegram Web, WhatsApp Web, Discord) gets its own `qr-sign-in`
    outcome. A screen whose only affordance is a code to scan has no form left, so
    it read as a finished login; and since the code is drawn inside a browser the
    owner cannot see, it escalates to the browser view rather than a card.
  - A typed code is now actually submitted. Enter alone only works where the form
    has a submit button or a single field — a code screen built from six
    one-character boxes has neither, so the code sat there, typed and unsent, until
    auto-login ran out of rounds. A submit control is found by its visible text,
    excluding the ones that discard the code ("resend", "use another method").
  - "logged-in" is never believed on the first look: a heavy SPA a second into
    loading has no form, no code and no error, which is indistinguishable from
    success.

### Patch Changes

- Updated dependencies [[`f0417b8`](https://github.com/alien-id/agent-id/commit/f0417b83226c4556f18b18a89f47b66749f73d50)]:
  - @alien-id/agent-id-core@7.3.1

## 7.3.1

### Patch Changes

- Updated dependencies [[`e66be24`](https://github.com/alien-id/agent-id/commit/e66be24fbf4540763f7e846182c3bcdb8ccd3923)]:
  - @alien-id/agent-id-core@7.3.0

## 7.3.0

### Minor Changes

- [#45](https://github.com/alien-id/agent-id/pull/45) [`f58b6fb`](https://github.com/alien-id/agent-id/commit/f58b6fb59c71d65fa2f80ed1277d8d572c5cd5a8) Thanks [@atemerev](https://github.com/atemerev)! - Per-credential access levels: records can carry `access: "ro" | "rw"` (default
  `rw`) plus ordered `accessRules` (`{effect, methods, hosts, path}`), evaluated
  by the new `lib/access.mjs` policy engine. Read-only credentials permit
  GET/HEAD/OPTIONS and POST-tunneled reads (GraphQL query, JMAP get/query,
  JSON-RPC non-submitting calls); `show` redacts and `exec` refuses their secret
  fields. New `set-access` CLI command changes the level — tightening applies
  immediately, widening requires the owner's out-of-band confirmation via the
  secure prompt, and `add`/`generate` refuse to widen an existing record.
  Enforcement happens in agent-id-proxy (structured `403 access_denied`) and
  agent-id-browser (network-layer route gate for sealed sessions).

  Hardening: body classification runs only for POST (a read-shaped body can't
  promote a DELETE/PUT/PATCH); JSON-RPC is default-deny (unrecognized methods are
  not treated as reads); rule reordering counts as a relaxation (owner ceremony);
  rule-restricted `rw` credentials are sealed and their browser sessions block
  service workers and WebSockets (at the network layer via `routeWebSocket`, so a
  Worker-opened socket can't evade it) too; multi-operation GraphQL documents are
  writes if they contain any mutation/subscription. The relaxation check is
  precedence-aware — only an allow rule moving ahead of an overlapping deny needs
  the owner ceremony, so ordinary tightenings still apply immediately. The proxy
  closes the connection on early denials so an unconsumed request body can't
  corrupt the response status.

## 7.2.0

### Minor Changes

- [#43](https://github.com/alien-id/agent-id/pull/43) [`471030f`](https://github.com/alien-id/agent-id/commit/471030fb81df7103ff1b0c847b3ffcfccbd86b4b) Thanks [@atemerev](https://github.com/atemerev)! - Add a direct `login` credential type and a `set-totp` command, so a user can hand
  the vault a service login + password once and have an agent log in later (driven
  by `agent-id-browser auto-login`).

  - **vault**: new `login` type (username, password, `otp: none|totp|interactive`,
    optional `totpSecret`, `loginUrl`, `profile`, `selectors`/`recipe`), kept
    distinct from HTTP `basic`. `domains` is advisory for this type (browser-driven,
    not proxy-injected) and defaults to the `loginUrl` host. `add --type login
--form` captures username/password (and the 2FA seed when `--otp totp`) through
    the secure prompt, so they never enter the agent's transcript.
  - **vault**: new `set-totp --name N [--form]` attaches or updates a 2FA seed on an
    existing `login` (or `totp`) credential — for the common case where 2FA is
    enabled _after_ the login was first stored. It accepts a raw base32 secret or a
    full `otpauth://` URI, entered out-of-band via the secure prompt.
  - **vault**: `add --form` now routes through the secure-prompt resolver, so it
    works where no GUI browser is present (falls back to `/dev/tty` or a hosted
    harness form).
  - **core**: `totp.mjs` gains `validateBase32Secret`, `parseOtpauthUri`, and
    `normalizeTotpInput` (raw secret or `otpauth://` → normalized seed). The
    secure-prompt resolver gains an `AGENT_ID_SECURE_PROMPT=browser|tty|hosted`
    operator override to pin a backend.

- [#43](https://github.com/alien-id/agent-id/pull/43) [`471030f`](https://github.com/alien-id/agent-id/commit/471030fb81df7103ff1b0c847b3ffcfccbd86b4b) Thanks [@atemerev](https://github.com/atemerev)! - Add a pluggable secure-entry abstraction so the surface where a human types a
  secret is no longer hardwired to a loopback browser.

  `@alien-id/agent-id-core/lib/secure-prompt.mjs` introduces a provider interface
  (`isAvailable`/`capabilities`/`collect`) and a `resolveSecurePrompt` /
  `collectSecret` resolver that picks a backend per environment with a
  deterministic fallback chain: `hosted → …extraProviders (e.g. mobile) → browser
→ tty`. Shipped backends: **browser** (wraps the existing one-shot loopback form,
  the guaranteed last resort — it degrades to printing a URL), **tty** (`/dev/tty`
  echo-off prompt), and **hosted** (experimental seam — a unix-domain socket the
  hosting harness owns; TCP/URL endpoints are refused so the agent can't redirect
  the channel). WebAuthn stays browser-only and out of `collect()`.

  Two shared primitives moved into core so non-proxy plugins can reuse them:
  `trusted-input.mjs` (now also exports `notifyTty`) and the RFC 6238
  `totp.mjs`. `@alien-id/agent-id-vault/lib/trusted-input.mjs` is now a
  back-compat re-export of the core module (preserving the
  `TrustedInputUnavailable` class identity); the proxy keeps a matching
  `totp.mjs` re-export. No call sites change behavior.

### Patch Changes

- Updated dependencies [[`471030f`](https://github.com/alien-id/agent-id/commit/471030fb81df7103ff1b0c847b3ffcfccbd86b4b), [`471030f`](https://github.com/alien-id/agent-id/commit/471030fb81df7103ff1b0c847b3ffcfccbd86b4b)]:
  - @alien-id/agent-id-core@7.2.0

## 7.1.1

### Patch Changes

- [#40](https://github.com/alien-id/agent-id/pull/40) [`b0f95cd`](https://github.com/alien-id/agent-id/commit/b0f95cd8ec40fd0c2043be9a1608cc2baa0a27a7) Thanks [@truehazker-eti](https://github.com/truehazker-eti)! - Fix stale cross-plugin dependency pins in the marketplace manifests. Each
  `plugin.json` `dependencies[].version` was a bare exact pin (`7.0.0`), which
  Claude Code treats as an exact semver constraint — so an installed `7.1.0`
  failed it (`Requires "agent-id-core" 7.0.0, installed 7.1.0`). `sync-plugin-versions`
  now also propagates the internal dependency range from each `package.json`
  (e.g. `^7.1.0`, maintained by changesets) into `plugin.json`, keeping the
  ranges in lockstep with the versions changesets bumps. The CI drift check
  guards them going forward.
- Updated dependencies [[`b0f95cd`](https://github.com/alien-id/agent-id/commit/b0f95cd8ec40fd0c2043be9a1608cc2baa0a27a7)]:
  - @alien-id/agent-id-core@7.1.1

## 7.1.0

### Minor Changes

- 61c3859: Unified 7.1.0 release. The vault gains a runtime dependency-install hook and minor library refinements, and both packages now ship as `@alien-id` npm modules. The companion marketplace plugins (auth, git, proxy, browser) bump to 7.1.0 in step — headlined by the browser plugin now defaulting to **one shared session**, so a "Sign in with Google" done once carries across sites (`login` is additive; `--name` opts into an isolated session).

### Patch Changes

- Updated dependencies [61c3859]
  - @alien-id/agent-id-core@7.1.0
