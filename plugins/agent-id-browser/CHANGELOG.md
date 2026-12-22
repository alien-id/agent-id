# @alien-id/agent-id-browser

## 9.1.8

### Patch Changes

- [#191](https://github.com/alien-id/agent-id/pull/191) [`49b0810`](https://github.com/alien-id/agent-id/commit/49b0810ffa5c42e8f34edd35e3d28abcefc049e6) Thanks [@truehazker-eti](https://github.com/truehazker-eti)! - `auto-login` writes the vault under its lock, on the records as they are then, so a sign-in no
  longer undoes what another process wrote while it ran.
- Updated dependencies [[`561c2fc`](https://github.com/alien-id/agent-id/commit/561c2fcdfac71b4bf7904468b7b26d3aeed7da7e), [`2bfdbef`](https://github.com/alien-id/agent-id/commit/2bfdbef360dff1e7c33dccecdf4fa33ded156b91), [`49b0810`](https://github.com/alien-id/agent-id/commit/49b0810ffa5c42e8f34edd35e3d28abcefc049e6)]:
  - @alien-id/agent-id-vault@7.16.0
  - @alien-id/agent-id-core@7.8.1

## 9.1.7

### Patch Changes

- Updated dependencies [[`a890d06`](https://github.com/alien-id/agent-id/commit/a890d06443d02363491b62c8d03a869ce01227c0), [`a890d06`](https://github.com/alien-id/agent-id/commit/a890d06443d02363491b62c8d03a869ce01227c0), [`797501f`](https://github.com/alien-id/agent-id/commit/797501f475b402a42f40a6c556c20c98939ffbbc)]:
  - @alien-id/agent-id-core@7.8.0
  - @alien-id/agent-id-vault@7.15.0

## 9.1.6

### Patch Changes

- Updated dependencies [[`a1e66d7`](https://github.com/alien-id/agent-id/commit/a1e66d7b2891ffef8a2d343c3026b8940e44ce52), [`d2c327d`](https://github.com/alien-id/agent-id/commit/d2c327d05a7cdf91946311443d202327f5570f1e), [`0a5bf07`](https://github.com/alien-id/agent-id/commit/0a5bf07a71a3a6a7e102a9d35492471b13cae284), [`085420b`](https://github.com/alien-id/agent-id/commit/085420ba15e2a94d8cc31d728122ad7c66adc426), [`f6466ce`](https://github.com/alien-id/agent-id/commit/f6466cea7f60b4a8bd51a786470f30f404477860)]:
  - @alien-id/agent-id-vault@7.14.0

## 9.1.5

### Patch Changes

- Updated dependencies [[`6ac3fa8`](https://github.com/alien-id/agent-id/commit/6ac3fa8ff80d2ccc1f7110032a4018013c2b21ce)]:
  - @alien-id/agent-id-vault@7.13.0

## 9.1.4

### Patch Changes

- Updated dependencies [[`c0381e2`](https://github.com/alien-id/agent-id/commit/c0381e21056e9b0efefd340ccece3d6d078a42c0)]:
  - @alien-id/agent-id-vault@7.12.0

## 9.1.3

### Patch Changes

- Updated dependencies [[`058bcf5`](https://github.com/alien-id/agent-id/commit/058bcf52120c8f93cc5d34aad657a793816b38d6), [`093ad66`](https://github.com/alien-id/agent-id/commit/093ad66622dea34a5eb98ac2f9dbedca83d7c109)]:
  - @alien-id/agent-id-vault@7.11.0

## 9.1.2

### Patch Changes

- [#162](https://github.com/alien-id/agent-id/pull/162) [`60b4ed8`](https://github.com/alien-id/agent-id/commit/60b4ed8224ba7b98d3dc82144ae4c9aeaddcdd58) Thanks [@stelchankad](https://github.com/stelchankad)! - Read the status the login page answered with, instead of reading the error
  document it returned.

  A navigation resolves on a 404 as happily as on a 200, and auto-login discarded
  what `goto` handed back — so a stored address that no longer reaches a sign-in
  page was treated as a sign-in that would not go through. The run walked into
  form detection on an error document, spent every round on it, re-navigated to
  the same dead address, and ended by reporting whatever that document's copy
  sounded like. On a page carrying "try again" that was a rejected credential.

  The login page's status is now read from the navigation itself — `navStatus`
  handles both page shapes — and a 4xx or 5xx ends the run immediately as
  `login-url-dead`, before anything on the page is classified. An unknown status
  condemns nothing.

  The warm-up navigation is deliberately still not judged. It exists for sites
  that wall a cold deep link and let it through once the origin has set a
  clearance cookie, so the origin is allowed to answer badly; acting on its status
  would break the case the warm-up was added for.

  `login-url-dead` escalates as `fix_credential` / `login_url_unreachable` with
  the credential `intact` — a wrong record with a right secret, which the three
  actions previously had no reading for. The message says the values were never
  offered to the site, tells the caller to find the real sign-in address by
  looking rather than guessing a path, and points at `vault set-login-url`, which
  corrects the one field without asking the owner for the secret again.

- [#161](https://github.com/alien-id/agent-id/pull/161) [`52f7c42`](https://github.com/alien-id/agent-id/commit/52f7c42ef5b5b83d1c10951d9bcc9b1ff8a61c9d) Thanks [@stelchankad](https://github.com/stelchankad)! - Say the site rejected a credential only when the site was given one to reject.

  `AUTO_LOGIN_FAILED` reported `credential: "rejected"` from the outcome alone, and
  the outcome reached `"failed"` whenever the page carried rejection copy. Error
  documents carry it too — "invalid", "try again" — and a page that is not a
  sign-in offers no form to weigh those phrases against. A sign-in URL that
  answered an error document therefore came back as "the site rejected the stored
  credentials", and the owner was told to retype an e-mail address that had been
  correct all along, on a page nothing had ever been typed into.

  The run now reports whether a stored value actually went into a visible field.
  `heuristicLogin` already computed that and dropped it; it is returned, recorded
  on every path including the one that filled nothing, and carried out with the
  outcome as `valuesSubmitted`. A completed recipe counts as submitted — driving
  the credential into the page is what its steps are for — and so does a recipe
  that failed after a code card was answered, since the steps before it had run.

  A `"failed"` outcome with nothing submitted is now `owner_must_drive` /
  `no_values_submitted`, the credential stays `intact`, and the message forbids
  the accusation rather than merely omitting it: the model relayed the old wording
  to the owner verbatim. It also points at `finalUrl`, because a login URL that no
  longer reaches a sign-in page is the likeliest way to arrive here. A caller that
  reports nothing about the fill still gets the old reading, so a refused
  credential is unaffected.

- Updated dependencies [[`2bd9cc4`](https://github.com/alien-id/agent-id/commit/2bd9cc44ca52dc5025344b04905adf0ba2d70d98), [`5225e57`](https://github.com/alien-id/agent-id/commit/5225e573fbcfc68cc554f43a944cf32f08f48cd5)]:
  - @alien-id/agent-id-vault@7.10.0

## 9.1.1

### Patch Changes

- [#156](https://github.com/alien-id/agent-id/pull/156) [`035e05a`](https://github.com/alien-id/agent-id/commit/035e05a05c629317dbce70f9511021f7ccce354a) Thanks [@stelchankad](https://github.com/stelchankad)! - The code card no longer states how long the code is. `otpCardSpec` sends the
  `otp` field with no `placeholder`, and the derivation behind it is gone:
  `otpCardLength`, `declaredCodeFieldLength` and `codeLengthFromText`. The length
  travelled as the placeholder's character count, which the phone read as a cell
  count — and the screen now draws one box, so nothing reads it.

  `otpCardHints` returns `{ destination }` only. The row detection stays: it is
  what spreads a code across a row of one-character boxes when the code comes
  back, and that runs on the page as it is by then rather than as it was when the
  card went out.

- [#157](https://github.com/alien-id/agent-id/pull/157) [`f8f9e38`](https://github.com/alien-id/agent-id/commit/f8f9e3869ae95ce2d6087cedc542b6c996b2a7f5) Thanks [@stelchankad](https://github.com/stelchankad)! - Find the code row on a page that wraps each box more than once, and say what
  happened when it is still not found.

  `otpRowInPage` grouped boxes by their parent and grandparent only. A page that
  wraps each box twice therefore produced twelve groups of one, none reaching the
  minimum of four, and the row was invisible — so `typeCodeInto` fell through to
  `typeSecret` and put the whole six-character code into the first box. The page
  never advanced, and the site looked like it had refused a correct code. The walk
  now climbs up to `OTP_ROW_MAX_HOPS` ancestors; the "nothing else in it" check is
  what keeps that honest, since an ancestor high enough to hold the rest of the
  form fails it.

  `otpBoxes` had one error path, `.catch(() => null)`, so a page exception, an
  unreachable browser and "this page has no code row" all arrived as the same
  silence. It now reports which of those happened, and when no row is found says
  how many candidates it saw, the group sizes, and which check turned them away.

  `AUTO_LOGIN_FAILED` no longer tells the caller an owner-entered code "was
  mistyped" when the code never reached the page. A rejected code where no row was
  ever driven is `owner_must_drive` / `code_field_not_driveable`, and the message
  forbids the accusation outright — the model relayed the old wording to an owner
  who had typed three correct codes.

  The retry card no longer asks for "the current one" when the code came by mail;
  there is no current one to read.

## 9.1.0

### Minor Changes

- [#154](https://github.com/alien-id/agent-id/pull/154) [`eff4186`](https://github.com/alien-id/agent-id/commit/eff41861ca1732de91ecfa712d34d65d4e9116ee) Thanks [@stelchankad](https://github.com/stelchankad)! - A recipe is a hint, and a failed sign-in never costs the owner their credential.

  `auto-login` used to die on the first recipe step that missed its element: the
  error left `runRecipe` with the cause dropped, `autoLogin` rethrew it, and the
  CLI printed a bare `{"ok":false,"error":…}` — no `outcome`, no `action`, no
  `trace`. Read cold, that looked like a verdict on the stored values, and an agent
  deleted the credential the owner had typed a minute earlier.

  - A step that fails against the page (`RECIPE_STEP_FAILED`, naming the step and
    the redacted cause) sends the page back to the login URL and hands the run to
    the same form heuristics that sign a recipe-less credential in. The result
    carries `recipeFailed: { step, cause }` and the success message says to clear
    the recipe. Card outcomes inside the recipe are unchanged. Once the owner has
    answered a code card, a failing step no longer restarts the sign-in — the
    round loop reads the page as it stands, so one sign-in raises one card.
  - A sign-in that reaches a host outside the credential's `domains` ends as
    `domain-not-allowed` (`fix_credential`, `host_not_in_domains`) instead of a
    crash: the fix is the allowlist, not a human at the page.
  - Error causes strike out the username as well as the password and the code.
  - A run that throws is reported as `AUTO_LOGIN_FAILED` with `outcome: "error"`,
    `action: owner_must_drive`, `pageError` and the `trace`, like every other
    ending.
  - Every escalation carries `credential: "intact" | "rejected"`, and the messages
    for `failed` and the default no longer read as "re-add it": they say to
    re-store in place with `overwrite` only if the owner confirms, and never to
    remove.
  - The `otp` write-back the 9.0.0 rewrite dropped is back: a stored `otp: none`
    corrected mid-run reaches the vault again.

- [#153](https://github.com/alien-id/agent-id/pull/153) [`0f5ea1f`](https://github.com/alien-id/agent-id/commit/0f5ea1f7821eacd765c0d4b6a6f70aea968b9a0c) Thanks [@stelchankad](https://github.com/stelchankad)! - `auto-login` removes a credential the owner chose not to keep (`transient`) once the sign-in has completed, and reports `credentialRemoved: true`.

### Patch Changes

- Updated dependencies [[`827dc5e`](https://github.com/alien-id/agent-id/commit/827dc5eed8ce6189e437313af32f71679d1c8ff8), [`0f5ea1f`](https://github.com/alien-id/agent-id/commit/0f5ea1f7821eacd765c0d4b6a6f70aea968b9a0c), [`0f5ea1f`](https://github.com/alien-id/agent-id/commit/0f5ea1f7821eacd765c0d4b6a6f70aea968b9a0c)]:
  - @alien-id/agent-id-vault@7.9.0
  - @alien-id/agent-id-core@7.7.0

## 9.0.0

### Major Changes

- [#151](https://github.com/alien-id/agent-id/pull/151) [`098fa1a`](https://github.com/alien-id/agent-id/commit/098fa1a1150836fb95e4775508bc190140921053) Thanks [@avpetkun](https://github.com/avpetkun)! - The browser is now a separate process, reached over its RPC port, and this
  plugin does one thing: sign it in.

  `auto-login --cred CRED --rpc HOST:PORT` drives the sign-in form in a browser it
  does not own, with the password going from the vault straight into the page as
  real keystrokes — the reason this step cannot live in whoever drives the pages.
  Recipes, the domain confinement on every navigation and every secret-bearing
  step, the TOTP/interactive 2FA policy and the `owner_must_drive` /
  `owner_must_confirm` / `fix_credential` contract are unchanged.

  Everything else is gone, because the browser it was built on is: the in-process
  engine and its launcher, the session daemon and its verbs (`open`, `close`,
  `read`, `fetch`, `snapshot`, `click`, `type`, the form tools, screenshots,
  tabs, downloads, `eval`), the vault-sealed profile store, the access guard, and
  the viewport stream server with its codecs. A host that used those drives the
  browser's own RPC port directly instead. With them go the `patchright` and
  `werift` optional dependencies: this package now installs nothing but the two
  shared libraries.

  Two consequences worth naming:

  - **Profiles are the browser's.** Nothing is sealed into the vault any more, so
    there is no `--name` profile to mint and no re-seal on close. The browser
    keeps its own profile; `auto-login` leaves it signed in.
  - **A read-only `login` credential is refused.** `access: ro` used to be
    enforced at the wire by the process that owned the browser. This command does
    not own it, so signing in under one would hand out exactly the access the
    credential was restricted from.

### Minor Changes

- [#151](https://github.com/alien-id/agent-id/pull/151) [`098fa1a`](https://github.com/alien-id/agent-id/commit/098fa1a1150836fb95e4775508bc190140921053) Thanks [@avpetkun](https://github.com/avpetkun)! - `auto-login` requires an open session instead of starting an unnamed one.

  One browser is one user at a time, and which user is a `Session.start` name — a
  profile directory under the browser's `--data`. This command is handed a port
  and a credential, never a profile, so it can neither name the profile it wants
  nor move a browser that is currently being somebody else. It used to start a
  session anyway, unnamed, from back when a session had no profile to name;
  against a browser that has them that call is simply an error, and the sign-in
  failed reporting the browser "not reachable" — which sent callers looking for a
  network fault instead of the session they had not opened.

  Now `Session.state` deciding there is no session raises `NO_SESSION`, saying
  that the caller chooses the profile a sign-in lands in and must open the session
  before handing the port over. An already-active session is used exactly as
  before.

## 8.4.0

### Minor Changes

- [#148](https://github.com/alien-id/agent-id/pull/148) [`cd0f741`](https://github.com/alien-id/agent-id/commit/cd0f74180768077d3be79c129776e2320514c517) Thanks [@stelchankad](https://github.com/stelchankad)! - Tell a card the owner ended from a card that broke, and say which ending it was.

- [#148](https://github.com/alien-id/agent-id/pull/148) [`6e893dc`](https://github.com/alien-id/agent-id/commit/6e893dc44c2b0054c129319144673fa5f268868c) Thanks [@stelchankad](https://github.com/stelchankad)! - Send a one-time code where the caller's selector points rather than into whichever row the predicate found first, tag every field auto-login types a secret into against read-back (passwords included), and say which backend a card is going through on every path, the operator override included.

### Patch Changes

- [#148](https://github.com/alien-id/agent-id/pull/148) [`9aa1a4f`](https://github.com/alien-id/agent-id/commit/9aa1a4f2a8d7ea4143cda33324d20b068e74aaa9) Thanks [@stelchankad](https://github.com/stelchankad)! - Name all three endings a code card can have, not one of them, and say plainly when a browser cannot finish the job it was handed.

- Updated dependencies [[`9aa1a4f`](https://github.com/alien-id/agent-id/commit/9aa1a4f2a8d7ea4143cda33324d20b068e74aaa9), [`cd0f741`](https://github.com/alien-id/agent-id/commit/cd0f74180768077d3be79c129776e2320514c517), [`6e893dc`](https://github.com/alien-id/agent-id/commit/6e893dc44c2b0054c129319144673fa5f268868c)]:
  - @alien-id/agent-id-vault@7.8.0
  - @alien-id/agent-id-core@7.6.0

## 8.3.0

### Minor Changes

- [#146](https://github.com/alien-id/agent-id/pull/146) [`64f8c6c`](https://github.com/alien-id/agent-id/commit/64f8c6c5e4e2c0d2761921db16cad2e62e9a6865) Thanks [@stelchankad](https://github.com/stelchankad)! - Reach the owner from the daemon, and spread a code across every box that asks for one.

### Patch Changes

- Updated dependencies [[`64f8c6c`](https://github.com/alien-id/agent-id/commit/64f8c6c5e4e2c0d2761921db16cad2e62e9a6865)]:
  - @alien-id/agent-id-core@7.5.0
  - @alien-id/agent-id-vault@7.7.1

## 8.2.0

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

- [#144](https://github.com/alien-id/agent-id/pull/144) [`ce1e00c`](https://github.com/alien-id/agent-id/commit/ce1e00ca9f85b4cb6e44a1914cf7798350d4e67b) Thanks [@stelchankad](https://github.com/stelchankad)! - Tell a card closed for the browser from a card simply closed.

  A card knows how to be answered and how to be dismissed, and the owner saying
  "not here — I will sign in myself, where I can see it" has nowhere to live
  between them. It arrives as a plain dismissal, so the agent reads a refusal,
  leaves the sign-in alone, and reports it as not done — when what was asked for
  was the browser.

  The host now says how a card was closed, and a dismissal carrying `use_browser`
  becomes its own outcome: `owner-will-drive`, escalating to the viewport the owner
  just asked for, with a message that says in as many words they did not refuse.

  Everything without a reason behaves exactly as before, which is what every client
  that has not been taught the button keeps sending.

### Patch Changes

- Updated dependencies [[`601be60`](https://github.com/alien-id/agent-id/commit/601be60541dbe3edb4e9cba437a0800b7f273b11), [`ce1e00c`](https://github.com/alien-id/agent-id/commit/ce1e00ca9f85b4cb6e44a1914cf7798350d4e67b)]:
  - @alien-id/agent-id-vault@7.7.0
  - @alien-id/agent-id-core@7.4.0

## 8.1.0

### Minor Changes

- [#139](https://github.com/alien-id/agent-id/pull/139) [`1c5394f`](https://github.com/alien-id/agent-id/commit/1c5394f3e8a2e2aa4ed92c3bcffa1cb928dddedc) Thanks [@stelchankad](https://github.com/stelchankad)! - Ask for the code instead of failing, and say where it went.

  A `login` credential marked `otp: "totp"` whose seed was never stored threw
  `otp=totp but no totpSecret stored` and failed the whole sign-in — while the owner
  sat there with the code already on their phone. There is no reason that has to be
  a dead end: the card is the same channel a mailed code uses. It now raises one,
  worded for an authenticator rather than a mailbox (nothing was sent anywhere, so
  "check your email or messages" would be a wrong instruction, not a vague one), and
  sized for a glance rather than a trip to the inbox. A credential that HAS its seed
  still generates the code and asks nobody.

  And the card stops sending people to the wrong place. `codeDestination` only read
  `sent … to X`, which misses how many sites word it — "We texted your phone ending
  in 4817" names the destination with no `to` at all — and it lost an address the
  page stated outright whenever a dash followed it. Both are read now. When the page
  says nothing, the card names the identifier the sign-in was started with, masked
  (`d•••@eti.co`, `••• 4817`), worded as the guess it is: "should reach", not "sent
  to". A username that is neither an address nor a number still names no channel and
  gets the old neutral copy.

  The report this came from: a code went to a number attached to the account years
  earlier, on a phone in another room, and the card said "check your email or
  messages".

  And the card now says how long the code is, when the page has said so: a row of
  one-character boxes is counted, a single field's `maxlength` is read, and failing
  both the copy is searched for "six-digit". It travels as the field's placeholder,
  which the screen already reads as its cell count. Only 4-8 is passed on — an
  unconstrained input states nothing about a code, and the screen submits itself
  when its cells fill, so too many cells leave a correct code unsubmittable.

## 8.0.1

### Patch Changes

- [#138](https://github.com/alien-id/agent-id/pull/138) [`666aebc`](https://github.com/alien-id/agent-id/commit/666aebc3b325c83b5fbce3f1e35108f71a6f70e6) Thanks [@stelchankad](https://github.com/stelchankad)! - Describe behaviour in terms of this package.

  Some implementation comments explained a decision by pointing at something
  outside this repo. They now say what holds here — an auto-login run is bounded
  by "the caller's own 16-minute ceiling", and the sandbox opt-in describes
  containerized per-user deployments.

  Comments only; no behaviour change.

## 8.0.0

### Major Changes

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

### Patch Changes

- Updated dependencies [[`9402bf9`](https://github.com/alien-id/agent-id/commit/9402bf9b0bda3ac402df7fe4c8a5b93b991c7207)]:
  - @alien-id/agent-id-vault@7.6.0

## 7.15.0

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

### Patch Changes

- [#134](https://github.com/alien-id/agent-id/pull/134) [`f60a272`](https://github.com/alien-id/agent-id/commit/f60a272082c8bc7b123f0deb88e61a6e8f09920c) Thanks [@stelchankad](https://github.com/stelchankad)! - Stop reading a staged password field as one the site is asking for.

  An agent opened Booking.com's sign-in page, ran `alien_browser_inspect_form`,
  saw a password control, and stored an ordinary login for a site that has no
  password — the report this comes from. It was not careless: the control is
  really there. On the e-mail step Booking builds the password step in full and
  lays it out — 162x26, `visibility: visible`, `opacity: 1`, inside the viewport,
  `offsetParent` set — and takes it out of the accessibility tree with
  `aria-hidden` until it is the owner's turn to see it. Every ordinary visibility
  test answers "visible".

  Being asked for is narrower than being visible, so both places that judge a
  control now exclude `aria-hidden` (and `inert`) subtrees:

  - `form-inspect` flags such a control `hidden` instead of presenting it as one
    of the fields on offer. It is flagged rather than dropped on purpose: a page
    that hides a control it does in fact want is an authoring mistake we should
    still be able to fill, and dropping it would leave the agent no ref to fill it
    with.
  - `detectPageState` stops counting a staged password, so an identifier-first
    screen classifies as one.

  Only the password reads it this way. The identifier keeps the looser test on
  purpose: losing a password makes the page read as identifier-first, which is the
  cautious reading, while losing the identifier as well would leave a page with no
  form at all — and "no form" is the shape a finished login has.

  The rule fires only when the page is asking for something else at the same time.
  `aria-hidden` on an ancestor has a second, commoner meaning — a dialog masking
  the whole page behind it — and there the control IS wanted, merely covered. A
  staged step sits beside a live field; a masked page has none. Without that
  clause a password step behind a cookie banner reported no password and no
  identifier, which reads as a finished login, and would have sealed an
  unauthenticated profile while reporting success.

- Updated dependencies [[`989a4ad`](https://github.com/alien-id/agent-id/commit/989a4ad054ce0045638bb0736daa7376d7369005)]:
  - @alien-id/agent-id-vault@7.5.0

## 7.14.0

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
  - @alien-id/agent-id-vault@7.4.0

## 7.13.1

### Patch Changes

- [#128](https://github.com/alien-id/agent-id/pull/128) [`4ccbda5`](https://github.com/alien-id/agent-id/commit/4ccbda509c869037471e6739c70a8ed617e8b48c) Thanks [@trifid-eti](https://github.com/trifid-eti)! - Sealing a login no longer loses it to a live session daemon

  `auto-login` (and headed `login`) sealed the new session into the vault while a
  daemon opened earlier on the same profile kept running. That daemon holds the
  copy it unsealed at `open` time, so the next `open` reused it and showed the
  login form, and its eventual close re-sealed that stale, logged-out copy over
  the fresh login. Seen end to end: auto-login reported `logged-in`, `open main`
  was still logged out, and the login was gone after the close.

  Both commands now close a live session on the target profile first and wait for
  its re-seal to finish (`closeLiveSession`). The success payload carries
  `closedLiveSession` so the caller knows to open the profile again.

  Also:

  - `classifyLogin` recognizes Russian rejection copy («Пользователь не найден или
    неверный пароль», «Неверный логин или пароль», «Ошибка авторизации»). A
    rejection it could not read degraded to `unknown` every round, and the login
    ended as `timeout` / `owner_must_drive` — the owner was sent to the browser
    for a wrong password.
  - `AUTO_LOGIN_FAILED` carries `trace` (what the engine saw each round: password
    field present or gone, challenge widget, URL) and `pageError` (the page's
    visible error copy), so a failure is diagnosable from the payload alone.

## 7.13.0

### Minor Changes

- [#125](https://github.com/alien-id/agent-id/pull/125) [`405e1d8`](https://github.com/alien-id/agent-id/commit/405e1d87f7f81cc9749ecdd1ade29b9a8c065569) Thanks [@TemMax](https://github.com/TemMax)! - The viewport stream now carries viewer navigation. Server → client: a `nav`
  status object (`url`, `canGoBack`, `canGoForward`). The `url` is read on the
  same 250 ms cadence as `input_focus`, cheap and in-process; `canGoBack`/
  `canGoForward` are only re-measured over CDP when the polled `url` changes
  since the last value actually broadcast, when a cast session first becomes
  available, or when the last measurement is older than
  `AGENT_ID_STREAM_NAV_FLAGS_MAX_AGE_MS` (10 s by default, overridable) — the
  last of which covers a single-page app moving the history cursor without
  changing the `url` (`pushState` to the same url, a back into a duplicate
  entry). Keying reuse on the broadcast value rather than a measurement-time
  memo also means a measurement dropped by a suspend blackout can no longer
  pin the flags to a `url` the session already moved past. A page nobody
  navigates therefore costs no recurring CDP traffic beyond one measurement
  per max-age window. The result is deduped the same way as `input_focus` and
  handed to a joining viewer in its join status. Client → server:
  `{"type":"nav","action":"back"|"forward"|"reload"}`, suspend-gated and
  queued behind pending input like every other viewer command.

  Navigation executes over CDP (`Page.getNavigationHistory` +
  `Page.navigateToHistoryEntry`, or `Page.reload`) on a fresh, short-lived CDP
  session opened and detached per command — never `page.goBack`/`goForward`/
  `reload`, which wait for a load event a single-page app may never fire and
  would stall the shared input queue, and never the long-lived cast session,
  which carries the scaled-capture device-metrics override and must not be
  disturbed by navigation. There is no free-URL entry — only the three
  history-relative actions.

## 7.12.5

### Patch Changes

- [#122](https://github.com/alien-id/agent-id/pull/122) [`da78646`](https://github.com/alien-id/agent-id/commit/da78646fa902aab3ceae8aca6bb58310a269046a) Thanks [@TemMax](https://github.com/TemMax)! - Align scaled-session pointer input with the captured frame. On some hosts an
  active device-metrics override (a `scale ≥ 2` viewer) leaves CDP-dispatched
  pointer coordinates in a different space than the picture: the frame is
  correct, wheel and keyboard work, but a click lands at roughly 1/scale of the
  intended point — on nothing, or on the wrong element. The displacement is
  host-specific (headless mac and Linux Chromium dispatch cleanly through the
  same override), so the stream server now measures it on the live page instead
  of deriving it from platform assumptions: one probe mousemove per cast epoch
  reports where the page actually saw the pointer, and every subsequent pointer
  coordinate is pre-scaled by the inverse. On aligned hosts the probe measures
  identity and the correction disables itself.

## 7.12.4

### Patch Changes

- [#119](https://github.com/alien-id/agent-id/pull/119) [`b740421`](https://github.com/alien-id/agent-id/commit/b740421c7d6475cb0531dc1783337ceb33fb514e) Thanks [@sbelan-eti](https://github.com/sbelan-eti)! - Emit per-second frame counters for the viewport stream — one row for the
  capture stage, one for the encode stage — so a frozen picture is localized to
  the stage that lost the frame instead of guessed at. Two silent losses now
  carry a number: a frame displaced in a stalled viewer's single pending slot,
  and the RUN of frames a saturated encoder refuses until its input drains. The
  capture row also reports how many idle refinement passes actually fired, which
  is what flushes the last frame of a burst and is not answerable from the
  configuration. The access-unit framer now reports what each unit carried
  (keyframe, parameter sets) from the scan it was already making. Set
  `AGENT_ID_STREAM_COUNTERS=0` to turn the rows off.

## 7.12.3

### Patch Changes

- [#117](https://github.com/alien-id/agent-id/pull/117) [`5afa291`](https://github.com/alien-id/agent-id/commit/5afa29168f3dcc9cbc019f2ee427aa38e4381d63) Thanks [@I-Dart-Vader-I](https://github.com/I-Dart-Vader-I)! - Encode every frame instead of resampling to a fixed rate — the demuxer's
  nominal 25 fps became a constant output rate and ffmpeg dropped every
  screencast frame that missed the grid (78 frames in, 2 encoded).

## 7.12.2

### Patch Changes

- [#112](https://github.com/alien-id/agent-id/pull/112) [`4006a26`](https://github.com/alien-id/agent-id/commit/4006a2624b31c462428ca62540341dc4b4040c50) Thanks [@sbelan-eti](https://github.com/sbelan-eti)! - Viewport stream: number `seq` per codec. The stream server drew every message
  from a single counter, so a JPEG frame delivery (which happens for each
  screencast frame whether or not a JPEG viewer is attached, and again for the
  idle refinement pass) consumed sequence numbers out of the H.264 stream. An
  H.264 viewer therefore saw its sequence advance in steps of two or three,
  read that as dropped frames, waited for a keyframe that was never missing,
  and redialed — a relay that reconnected every few seconds on an otherwise
  healthy stream. Each codec now has its own counter, so a viewer's sequence is
  contiguous and a real gap once again means real loss. No wire-format or
  client change: `seq` is still a monotonically increasing per-message ordinal.

## 7.12.1

### Patch Changes

- [#114](https://github.com/alien-id/agent-id/pull/114) [`3624267`](https://github.com/alien-id/agent-id/commit/36242673c91cee8e4e5970cf1c173536262879d5) Thanks [@sbelan-eti](https://github.com/sbelan-eti)! - Stop a closed H.264 encoder from writing into the next one's stream

  Closing an encoder destroyed its stdin and killed the process, but left the
  listener on its stdout attached — and neither of those stops delivery: what the
  kernel pipe already holds is still read out and handed to the caller after
  close returned (measured: ~17 KB in 9 chunks). Because an encoder is replaced by
  closing the old one and spawning a new one onto the same viewer sink, that tail
  was written to live viewers interleaved into the replacement's output, carrying
  slices that reference the previous encoder's parameter sets — which a decoder
  can only fail on. A replacement happens on every viewer join, retarget, resume
  and watchdog restart, so a viewport could go black right after reconnecting.

  Closing now detaches the output listener before killing the process, so a closed
  encoder delivers nothing, and repeated closes are a no-op.

- [#113](https://github.com/alien-id/agent-id/pull/113) [`2717f94`](https://github.com/alien-id/agent-id/commit/2717f94956b206282abd335ae148dede68e322d0) Thanks [@sbelan-eti](https://github.com/sbelan-eti)! - Stream H.264 one access unit per WebSocket message

  The viewport stream forwarded each encoder stdout chunk verbatim. A pipe read
  is capped at 64 KiB, so any access unit above that was split across messages
  and every message after the first carried no start code at all — a viewer that
  parses one access unit per message could only discard it. Because the keyframe
  is the largest access unit in the stream, it was the one most likely to be
  split, so a viewer waiting for a keyframe never got a usable one: on content
  that produces large frames the viewport froze or went black, while a static
  page looked fine.

  The stream is now framed on access unit delimiters and each unit is sent whole,
  however large. A unit is known-complete when the next one's delimiter arrives;
  when the encoder goes quiet, a 50 ms idle timer releases the last one, so an
  idle page still updates promptly.

## 7.12.0

### Minor Changes

- [#97](https://github.com/alien-id/agent-id/pull/97) [`22b7e61`](https://github.com/alien-id/agent-id/commit/22b7e616ff6887c00aef5cc1cba161dff953e987) Thanks [@TemMax](https://github.com/TemMax)! - `AGENT_ID_FFMPEG` now counts as codec provisioning: `loadCodecConfig` falls back to probing the env override when no `browser-codecs.json` record exists, so an immutable container image (which cannot pre-write per-tenant state) provisions H.264 by baking ffmpeg and setting the env var. `codec=auto` resolves to h264 and `strict=1` handshakes succeed on such hosts; a broken override degrades to unprovisioned exactly like a stale record, and nothing is probed on a host that set neither.

- [#110](https://github.com/alien-id/agent-id/pull/110) [`0ce7c5d`](https://github.com/alien-id/agent-id/commit/0ce7c5db1f5cd0e5a35d4f2e660321261432b25f) Thanks [@sbelan-eti](https://github.com/sbelan-eti)! - The viewport stream's `resize` message takes an optional `scale` (1–3, default
  1), so a viewer on a high-density screen can ask for a HiDPI capture instead of
  a 1× stream upscaled on the device. A scaled session applies
  `Emulation.setDeviceMetricsOverride` with that `deviceScaleFactor` (`mobile:
false` — no touch capability, no mobile UA), and the capture path switches from
  screencast to coalesced `captureScreenshot` calls: the screencast's `maxWidth`/
  `maxHeight` are caps, not upsampling requests, so it can never deliver more than
  1×, while a screenshot under the override already does. Motion and refinement
  frames therefore come from the same call and are dimension-identical by
  construction, which the encoder requires — a dimension flip between them
  respawns it. Frame metadata stays CSS pixels at every scale, so viewer input
  mapping is unchanged.

  The override rides the long-lived capture session (overrides die with the
  session that set them) and is re-applied per target on retarget, so a new tab
  inherits the scale and the old one reverts. Scale is clamped, rounded to an
  integer at every CDP boundary, and budgeted against per-axis and total-pixel
  limits — an over-budget request is served at the largest scale that fits, and
  the achieved geometry is broadcast in the `resized` status. Omitting `scale`, or
  sending it to a build without support, behaves exactly as before.

- [#101](https://github.com/alien-id/agent-id/pull/101) [`50462d6`](https://github.com/alien-id/agent-id/commit/50462d61bc9f0543191a857a1a5333febbc11f27) Thanks [@TemMax](https://github.com/TemMax)! - Driven sessions now report WebAuthn as unsupported ([#99](https://github.com/alien-id/agent-id/issues/99)). The driven browser
  has no authenticator, so a passkey ceremony could only hang — and while one is
  pending, the page's own fallback links ("Try another way") are inert, so a
  sign-in against a passkey-enrolled account dead-ended. An init script now
  removes the WebAuthn interface globals (`PublicKeyCredential` and its response
  types) before any page script runs (sites feature-detect them and offer their
  password/OTP path up front, exactly as for a legacy browser) and rejects any
  `publicKey` get/create issued anyway with an immediate `NotAllowedError` — the
  cancellation outcome every WebAuthn call site already handles. The override is
  a Proxy over the native function, so `credentials.get.toString()` still reports
  `[native code]` and the JS surface stays byte-for-byte native. Non-publicKey
  credential calls pass through untouched.
  Headed `login` keeps WebAuthn native (the owner's real Chrome may hold a
  platform authenticator), and `AGENT_ID_BROWSER_KEEP_WEBAUTHN=1` restores
  native WebAuthn in driven sessions for the rare passkey-only site.

### Patch Changes

- [#102](https://github.com/alien-id/agent-id/pull/102) [`12464fa`](https://github.com/alien-id/agent-id/commit/12464faf3a1e4e830b60c7315ca361add6aee22f) Thanks [@TemMax](https://github.com/TemMax)! - The viewport stream now reports the page's input-focus state: while a viewer
  is attached, a poller (250 ms, isolated-world evaluate — no Runtime domain,
  no page-visible side effects, CSP-immune) walks the page's frames for a
  focused editable element and broadcasts `input_focus {editable, type?,
inputmode?}` status messages, deduped, suppressed during credential-fill
  blackouts, and snapshotted into the join status so a late viewer learns an
  already-focused field immediately. Viewers can auto-open their keyboard (and
  pick a layout from type/inputmode) instead of relying on a manual toggle.
  Covered by wire-contract tests and a local-only real-browser e2e
  (tests/integration/browser-focus-e2e.mjs) including an iframe fixture.

- [#98](https://github.com/alien-id/agent-id/pull/98) [`1899e61`](https://github.com/alien-id/agent-id/commit/1899e61863e626a70a2920bfb78e17e04ad41cc7) Thanks [@TemMax](https://github.com/TemMax)! - Session liveness is now authenticated: `pruneDeadSessions` follows the pid
  check with a one-line token handshake against the session's control port
  (new `probeSession` helper). On hosts where the state dir outlives the
  container, a leftover session file's pid and port are routinely recycled to
  unrelated processes — the pid answer alone then calls a dead session alive,
  while a listener that rejects the token proves the daemon is gone. No reply
  within the budget keeps the file (a busy daemon answers late); files without
  control coordinates keep the pid-only behavior.

- [#100](https://github.com/alien-id/agent-id/pull/100) [`ca94f15`](https://github.com/alien-id/agent-id/commit/ca94f1534fcf495b274e5fef4f186bff0849dfac) Thanks [@TemMax](https://github.com/TemMax)! - Viewport stream quality: screencast motion frames go out at JPEG quality 80
  (was 55 — visible ringing around text that the H.264 stage then spent bits
  reproducing), and the libx264 path encodes at veryfast/CRF 20 with a 4M/8M
  rate cap instead of ultrafast with defaults (~2x quality per bit, latency
  unchanged). The openh264 fallback's bitrate rises to 4000k/6000k for parity.
  Profile stays constrained-baseline — the WebCodecs viewer and the WebRTC path
  pin avc1.42E01F. Traffic is roughly unchanged: the pipeline is change-driven,
  and CRF only spends bits while the picture moves.

## 7.11.0

### Minor Changes

- [#94](https://github.com/alien-id/agent-id/pull/94) [`89e316d`](https://github.com/alien-id/agent-id/commit/89e316d288346df33a01b8c066090ae35ca83058) Thanks [@atemerev](https://github.com/atemerev)! - Strict codec negotiation, text-only `char`, and a screencast watchdog

  **`codec=h264&strict=1` refuses instead of falling back.** An explicit h264
  request that landed on an unprovisioned host was quietly served JPEG, so broken
  provisioning stayed invisible while costing roughly 10× the traffic. With
  `strict=1` the handshake is refused immediately with close code **4002** — before
  a single frame — and an encoder that fails later closes the same way rather than
  downgrading a client that never agreed to it. `codec=auto` deliberately ignores
  `strict`: it asks for the best available, and JPEG is a valid answer.

  **`char` no longer needs a `key`.** The payload of a text-insertion event is
  `text`; `key` is only a fallback for it. Requiring `key` dropped well-formed
  `{eventType:"char", text:"…"}` on the floor without a word, silently losing the
  character. `keyDown`/`keyUp` still require a key — there is no pressing
  "nothing" — and input the server cannot act on now comes back to the sender as
  `{"type":"status","error":"…","for":"input_keyboard"}` instead of disappearing
  into a swallowed rejection.

  **A watchdog restarts a stalled screencast.** With viewers attached and no frame
  for `AGENT_ID_STREAM_WATCHDOG_MS` (default 15s, 0 disables), the screencast is
  restarted. The idle refinement pass is not a substitute: it is _armed_ by a
  screencast frame, so a cast that dies before or between frames never triggers
  it, and the retarget poll only fires when the current page CHANGES — which a
  silently-detached CDP session does not do. A healthy session never trips this
  (Chrome keeps emitting frames even on a blank page); when it does trip, the
  restart delivers a fresh keyframe, which is also how it proves the pipe is back.

## 7.10.0

### Minor Changes

- [#84](https://github.com/alien-id/agent-id/pull/84) [`f37fb58`](https://github.com/alien-id/agent-id/commit/f37fb586bc8ce58fa8bad075f553d944390d8738) Thanks [@atemerev](https://github.com/atemerev)! - Viewport stream v2 — binary frames, backpressure, H.264, provisioning

  The stream gains a negotiated wire protocol. Everything is opt-in per client via
  upgrade-URL query params, and a client that sends none of them gets the v1
  format unchanged, so existing viewers keep working byte for byte.

  - `binary=1` delivers frames as WS binary messages (`[u32 LE header length]
[JSON header][payload]`) instead of base64 — measured 25% less stream traffic
    at identical latency.
  - `codec=h264` encodes through an ffmpeg subprocess; `codec=auto` picks H.264
    only on a host provisioned with `agent-id-browser install-codecs`, and falls
    back to JPEG with a status notice anywhere else.
  - `pacing=ack` holds at most one frame in flight, released by the client's
    `{"type":"ack","seq":N}`; `maxFps` caps per-client delivery.
  - Delivery is latest-frame-wins for JPEG (one pending slot per client, newer
    frames overwrite it) so a slow viewer resumes at live rather than replaying a
    queue. H.264 can't drop mid-GOP, so a client whose socket buffer exceeds a
    bound is disconnected and reconnects at a fresh keyframe.
  - A settled page gets one high-quality refinement frame, so text is sharp at
    rest while motion runs at aggressive JPEG quality.
  - Experimental WebRTC transport and a bundled reference viewer page.

  `werift` is an optional dependency: WebRTC is unavailable without it and every
  other mode is unaffected.

  The seal is unchanged — no CDP debug port, frames come from the existing
  patchright pipe, and a credential fill still suspends the feed, drops pending
  frames, gates the encoder, and re-checks after every await.

## 7.9.0

### Minor Changes

- [#92](https://github.com/alien-id/agent-id/pull/92) [`193a0f8`](https://github.com/alien-id/agent-id/commit/193a0f8761c533f11f663f8873e45448c6032e61) Thanks [@atemerev](https://github.com/atemerev)! - Unused sessions close themselves

  A session holds a Chrome and a node process for as long as it lives, and nothing
  ended one: an agent that opened a browser and moved on — or failed a login and
  gave up — left it running until the container stopped. Sessions accumulated,
  holding memory and making "which browser is this?" genuinely ambiguous, since
  every host-side pick that falls back to "whichever started last" was choosing
  between browsers nobody was using.

  A session now closes itself after 20 minutes with no agent action, no viewer
  input, and nobody watching. Closing is the safe direction: the existing shutdown
  path reseals the profile into the vault first, so a signed-in session that times
  out keeps its cookies and simply reopens next time.

  A session with a viewer attached is never idle, however quiet it is — the owner
  may be reading a page or part-way through a sign-in they were handed. Set
  `AGENT_ID_BROWSER_IDLE_MS` to change the window, or `0` to disable it.

- [#86](https://github.com/alien-id/agent-id/pull/86) [`2847f48`](https://github.com/alien-id/agent-id/commit/2847f48971da2dac415aee37f03badcca3b0ed5e) Thanks [@atemerev](https://github.com/atemerev)! - Viewer `resize` in the stream protocol + profile name in the session file.

  - The viewport stream now accepts `{"type":"resize","width":W,"height":H}`
    from viewers: the session reshapes the page viewport to the viewer's own
    dimensions (window-chrome-compensated, lands the exact size), so a phone
    watching the stream gets the page's mobile layout instead of a shrunken
    desktop one. The achieved viewport is broadcast to every watcher as a
    `status` message; requests are clamped to 200–4096 per axis and ignored
    while a credential fill has the stream suspended.
  - Session files now name their `profile` in the body, so viewers scanning the
    sessions directory can attach to the right profile's stream instead of
    guessing by newest `startedAt`.

## 7.8.1

### Patch Changes

- [#89](https://github.com/alien-id/agent-id/pull/89) [`a0c5273`](https://github.com/alien-id/agent-id/commit/a0c527388cb12fd880993f7668b0ef30324a7ac8) Thanks [@atemerev](https://github.com/atemerev)! - The viewport blackout is always lifted, and a joining viewer always gets a frame

  Three faults that together made the live browser view look dead. An owner asked
  to finish a sign-in opened the view and watched a blank canvas — the relay said
  it was streaming, and not one frame ever arrived.

  **A failed credential fill blacked out the feed forever.** `fill-secret`
  suspends the stream, then unlocks the vault — but the unlock ran _outside_ the
  `try` whose `finally` resumes. Any failure there (locked vault, no agent-key
  slot, timeout) left the suspend depth stuck above zero for the rest of the
  session: frames were acked and dropped, so every later viewer saw
  `screencasting` and nothing else. That is exactly what a failed auto-login leaves
  behind, minutes before the owner is asked to take over. `fill-otp` already had
  the right shape; `fill-secret` now matches it.

  **A viewer joining an already-running screencast got no frame.** Frames are
  change-driven, and Chrome emits its first one when the cast starts — so a client
  that arrives afterwards has nothing to draw until the page happens to move. On a
  sign-in form that is never. A joining client now restarts the cast to force a
  fresh keyframe, the same trick `resume` uses.

  **A blacked-out feed was indistinguishable from a broken one.** The status sent
  on connect claimed `screencasting: true` and said nothing about the blackout, so
  a suspended feed and a dead one looked identical from the outside. The connect
  status now reports `suspended`.

## 7.8.0

### Minor Changes

- [#87](https://github.com/alien-id/agent-id/pull/87) [`5ba6ef2`](https://github.com/alien-id/agent-id/commit/5ba6ef274c83fcf9267788153929a5d63150e8eb) Thanks [@atemerev](https://github.com/atemerev)! - An owner can be handed a browser to sign into, and dead sessions stop haunting the viewer

  **A named profile can be created for the owner to sign into.** When a sign-in
  cannot be automated — a bot challenge, an IdP that refuses agents, no display for
  a headed `login` — the answer is to hand the browser to the owner. That was
  impossible for any site not already set up: `login` needs a GUI, `auto-login` had
  just failed, and `open` refuses to auto-create a named profile, so there was
  nowhere to sign in. `open --bootstrap-profile` mints an empty jar for a named
  profile; the owner signs in, and `close` seals it like any other. Without the
  flag a named profile still never auto-creates — the account boundary is
  unchanged, the opt-in is explicit.

  **Orphaned sessions are pruned.** A clean `close` reseals and removes its own
  session file, but an abrupt death (a recreated container, a killed daemon) leaves
  it behind, and the state dir usually outlives the process. Those orphans still
  advertise a `streamPort`, so a viewer picking "the newest session with a stream"
  can dial a dead port and show nothing, and `status` lists sessions that do not
  exist. `open` and `status` now drop session files whose pid is gone.

  **Stale plaintext profile copies are removed too.** `<name>.work` is the
  UNSEALED profile — cookies on disk, outside the vault. A clean close wipes it;
  an abrupt death left it there indefinitely (weeks-old copies were found for
  sessions long gone). Orphaned work dirs are now removed once they are old enough
  that they cannot belong to a launch still in flight.

## 7.7.0

### Minor Changes

- [#82](https://github.com/alien-id/agent-id/pull/82) [`289f2da`](https://github.com/alien-id/agent-id/commit/289f2da98e742f826a32d91c1bfedca5d815af77) Thanks [@atemerev](https://github.com/atemerev)! - Enterprise application forms are drivable: one ref space, real comboboxes, and no silently-dropped refs

  Three defects that together made an SAP/Taleo-shaped careers form unfillable. All
  three were observed on live applications, twice burning an agent's whole tool
  budget with no progress.

  **Refs meant different things in different tools.** `snapshot` and `form-inspect`
  each cleared every `data-aibref` and renumbered from `e1` — but over different
  element sets: snapshot over links/buttons/inputs, form-inspect over form controls
  only. So `e7` was the First Name input after a form-inspect and a toolbar button
  after a snapshot, and nothing detected the difference: a form-fill built from
  form-inspect refs silently drove the wrong elements, and the stale-ref error
  advised re-running two tools that disagreed. Both modes now number over the UNION
  of their selectors in document order, independently of what each reports, so a ref
  denotes the same element either way.

  **Refs are versioned by the observation that minted them.** They now read `3:e7`,
  so a ref held across a re-observation is refused by name instead of resolving
  against whatever currently holds that number. Clearing the attributes per scan is
  not sufficient alone: the next scan re-tags a possibly different element with the
  same `e7`. The check is skipped for unversioned refs and for callers driving
  `fillForm` against a hand-built state, so direct API use keeps working.

  **Comboboxes were driven with `selectOption`.** That only works on a native
  `<select>`; against an `<input role=combobox>` it fails every time with "Element
  is not a `<select>` element", and Oracle/Taleo/Workday/SAP render country and
  nationality pickers exactly that way. `form-fill` and the bare `select` action now
  dispatch on what the element actually is: `selectOption` for a real select, and
  for a combobox a click/type/pick that emits real key events via
  `pressSequentially`, because autocompletes ignore a value set in one shot and
  submit blank. The pick is verified against the control's own value, so a rejected
  choice surfaces as a failure instead of a cheerful `ok:true`.

  **`type-text`/`fill-text` silently discarded a `--ref`.** They type into whatever
  is focused and have no ref parameter, but the CLI dropped the flag before the
  session server saw it, so `type-text --ref e27 --text Switzerland` aimed at a
  country combobox typed into whatever held focus and reported success — the filter
  never saw the text and the widget answered "There were no results". A ref is now
  refused by name, pointing at the ref-taking tool (`type`/`fill`) instead.

## 7.6.1

### Patch Changes

- [#80](https://github.com/alien-id/agent-id/pull/80) [`05abd08`](https://github.com/alien-id/agent-id/commit/05abd0847a818f97525770bfaf861848f1f56647) Thanks [@atemerev](https://github.com/atemerev)! - A session daemon no longer dies when its parent stops listening to its std pipes

  The `open` daemon writes diagnostics to stderr for its whole lifetime — the
  read-only access-guard logs every blocked request there, and a busy site
  (LinkedIn fires dozens of telemetry POSTs seconds after load) produces a burst
  of them. A host that closes the pipe after reading the ready line turned that
  first burst into an unhandled `write EPIPE` that killed the live session: open
  reported ready, the first navigate succeeded, and every call after it got
  `session unreachable: ECONNREFUSED`.

  The CLI now swallows `error` events on `process.stdout`/`process.stderr`.
  Losing diagnostics must never cost the session.

## 7.6.0

### Minor Changes

- [#74](https://github.com/alien-id/agent-id/pull/74) [`e66be24`](https://github.com/alien-id/agent-id/commit/e66be24fbf4540763f7e846182c3bcdb8ccd3923) Thanks [@atemerev](https://github.com/atemerev)! - auto-login waits for device-approval prompts instead of failing

  A "tap Yes on your phone" challenge shares body copy with a 2FA step but has no
  input — the sign-in completes when the owner approves on their own device. It was
  classified `otp-required`, so auto-login went looking for a code that never
  appears and stalled until the round budget ran out.

  `classifyLogin` now returns `confirm-on-device` for a push prompt or number-match
  challenge, checked before `otp-required` and only when the page has no code input
  (an SMS step shows both). On that outcome auto-login raises a card through the
  host and polls until the page advances, with its own budget rather than the
  ordinary settle rounds.

  Notices are a new one-way message on the existing secure-prompt socket
  (`agent-id-core/lib/notice.mjs`): the host raises the named event and replies at
  once. Event names are namespaced under `browser.` and the host enforces it, so a
  child cannot forge identity or secure-input lifecycle events. Delivery is best
  effort — with no host configured, `notifyHost` resolves `false` and the login is
  unaffected.

  Device approval is the cheapest challenge to satisfy: unlike a password or a TOTP
  seed it needs no secret stored anywhere.

  ## a failed login says what to DO, not "try headed login"

  Every auto-login failure ended with the same advice: sign in yourself with headed
  `login`. On a host with no display that is a dead end — headed login refuses
  without a GUI session and points back at auto-login. The two pointed at each
  other, so the agent bounced between them, or asked the owner for a password that
  an account created through "Sign in with Google" does not have.

  Failures now carry a machine-readable `action` (`lib/escalation.mjs`), and there
  are only three: `owner_must_drive` (a human has to work the page — bot challenge,
  or an IdP that refuses automation), `owner_must_confirm` (the credential is fine;
  an approval on another device never arrived), and `fix_credential` (the stored
  values are wrong or incomplete). A device-approval timeout in particular no longer
  tells the agent to re-check credentials that were never the problem.

  ## read/fetch no longer answer from a stale profile

  `read` and `fetch` unsealed a _copy_ of the sealed profile even when a session
  was open. A live session's cookies only reach the vault on `close`, so the copy
  was stale: reading a site the session was signed into returned `loggedOut` and a
  redirect to the login page for a session that was working fine. Since that result
  feeds `sessionExpired`, it could raise a "sign in again" prompt for a healthy
  login — the worst kind of false alarm, because it teaches the owner to ignore the
  real one.

  Both now run as session actions when a session is open, falling back to the
  one-shot only when there is none. A session started by an older build reports
  `SESSION_TOO_OLD` naming the `close`/`open` cycle rather than falling back, since
  falling back would reintroduce exactly the stale read.

### Patch Changes

- Updated dependencies [[`e66be24`](https://github.com/alien-id/agent-id/commit/e66be24fbf4540763f7e846182c3bcdb8ccd3923)]:
  - @alien-id/agent-id-core@7.3.0
  - @alien-id/agent-id-vault@7.3.1

## 7.5.1

### Patch Changes

- [#69](https://github.com/alien-id/agent-id/pull/69) Stream viewer input applies through a promise chain in arrival order — a same-tick move/press/release burst could previously reorder (unawaited page.mouse calls) and drop the click. Suspend/page checks re-run at apply time, so a credential fill starting mid-queue still gates the queued tail.
- [#69](https://github.com/alien-id/agent-id/pull/69) `open --url <START>` navigates before the ready line ("ready" now means "up and on the page"); the outcome rides in the ready JSON as `navigation:{url,status}`, and a bad or slow URL is non-fatal.

## 7.5.0

### Minor Changes

- [#69](https://github.com/alien-id/agent-id/pull/69) Typed form tools: `form-inspect` (compact controls with labels/types/requirements/options; never returns text/password values) and `form-fill --spec` (atomic multi-control fill — fields/checks/selects/uploads, max 50 — with per-control verification and native validation reporting).
- [#69](https://github.com/alien-id/agent-id/pull/69) The shared `main` profile auto-creates as an anonymous L0 browser-profile, so public browsing needs no login or prior setup. Explicitly named profiles remain opt-in account boundaries and never auto-create.

## 7.4.0

### Minor Changes

- [#69](https://github.com/alien-id/agent-id/pull/69) Live viewport stream for open sessions (watch / pair-browse): a per-session localhost WS server streams CDP screencast JPEG frames and accepts mouse/keyboard input via page.mouse/keyboard — no CDP debug port, the profile seal stays intact. The feed and input suspend (depth-counted) during `fill-secret`/`fill-otp`; the session file gains `streamPort`/`streamToken`.

## 7.3.2

### Patch Changes

- [#67](https://github.com/alien-id/agent-id/pull/67) [`b05a646`](https://github.com/alien-id/agent-id/commit/b05a646c144926c99bcbd81f7d3896655005058e) Thanks [@atemerev](https://github.com/atemerev)! - Correct the JPEG screenshot rationale in the browser skill and code comments.
  The shipped guidance claimed JPEG cut the dominant per-step cost of vision
  actions; images are billed by pixel dimensions, not bytes, so encoding does not
  change token cost. Point at the lever that does (shrinking the image), and drop
  the stale "read the PNG" wording now that the default output is JPEG.
