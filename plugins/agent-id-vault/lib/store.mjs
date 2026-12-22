// Alien Agent ID — Credential store: schema + in-memory record table.
//
// The vault payload is a single JSON document holding all credential
// records. This module owns:
//   - the schema (allowed types, required fields per type)
//   - in-memory CRUD on the record array
//   - domain allowlist matching used by the proxy at injection time
//
// Records:
//   {
//     name: "github-pat",
//     type: one of CREDENTIAL_TYPES below (bearer | basic | header | query |
//           cookie | totp | cookie-jar | oauth2 | solana-keypair | evm-keypair |
//           browser-profile | secret | login | card | address | personal),
//     domains: ["*.github.com"],
//     description: "...",
//     createdAt, updatedAt, lastUsedAt,
//     ...type-specific fields
//   }

import { nowMs } from "@alien-id/agent-id-core/lib/crypto.mjs";
import { TYPED_STRUCT_RE, toChecksumAddress } from "@alien-id/agent-id-core/lib/evm.mjs";
import { isLoopbackHost } from "@alien-id/agent-id-core/lib/http.mjs";
import { assertHostAllowed, credentialHost, hostMatchesAllowlist, siteName, validateAccessFields } from "./access.mjs";

// Domain matching lives in access.mjs (access rules share the syntax); kept
// exported here for the proxy/browser consumers that import it from store.
export { assertHostAllowed, credentialHost, hostMatchesAllowlist, siteName };

export const CREDENTIAL_TYPES = Object.freeze([
  "bearer",
  "basic",
  "header",
  "query",
  "cookie",
  "totp",
  "cookie-jar",
  "oauth2",
  "solana-keypair",
  "evm-keypair",
  "browser-profile",
  "secret",
  "login",
  "card",
  "address",
  "personal",
]);

// Allowed `otp` policies on a `login` credential.
export const LOGIN_OTP_MODES = Object.freeze(["none", "totp", "interactive"]);

// What a login credential answers a one-time code with, for a record that may not
// carry the field at all — anything stored before `otp` existed. Every reader goes
// through here, because the alternative is what this replaced: `add` writing
// `interactive` when the flag is absent while validation and `vault list` each read
// a missing field as `none`, so one field meant three things depending on who asked
// and a record the sign-in would raise a card for was reported to the agent as
// having no codes.
//
// Silence resolves the way `add` resolves it. Sites add a second factor far more
// often than they drop one, and the two mistakes do not cost the same: `interactive`
// costs a card the owner can dismiss, `none` abandons the sign-in with the password
// typed and the code already sent. The mode is only ever consulted at a code step,
// so a site that asks for nothing is unaffected either way.
export const DEFAULT_LOGIN_OTP_MODE = "interactive";

// One document's three boxes. `expiryRequired` because a passport and a visa always
// carry the date and a form asks for it, while plenty of national IDs and licences
// have none, and a required box nobody can answer leaves the owner stuck on the card.
function documentKind(title, { expiryRequired = false } = {}) {
  return Object.freeze({
    title,
    fields: Object.freeze([
      Object.freeze({ name: "number", label: "Number", secret: false }),
      Object.freeze({
        name: "expiry",
        label: "Expiry date (YYYY-MM-DD)",
        secret: false,
        required: expiryRequired,
      }),
      Object.freeze({
        name: "issuingCountry",
        label: "Issuing country",
        secret: false,
        required: expiryRequired,
      }),
    ]),
  });
}

// What a `personal` record can be, and the boxes the owner fills for each. A closed
// list and not a set of labels the caller passes, because this is the text on a
// sealed screen: what it asks for is said here and never in the agent's words.
//
// `anyOf`: at least one of these has a value. A bank account is an IBAN in one
// country and a number with a routing code in another.
export const PERSONAL_KINDS = Object.freeze({
  phone: Object.freeze({
    title: "Phone number",
    fields: Object.freeze([
      Object.freeze({ name: "number", label: "Phone number, with country code", secret: false }),
    ]),
  }),
  date_of_birth: Object.freeze({
    title: "Date of birth",
    fields: Object.freeze([
      Object.freeze({ name: "date", label: "Date of birth (YYYY-MM-DD)", secret: false }),
    ]),
  }),
  passport: documentKind("Passport", { expiryRequired: true }),
  visa: documentKind("Visa", { expiryRequired: true }),
  national_id: documentKind("National ID card"),
  driving_licence: documentKind("Driving licence"),
  residence_permit: documentKind("Residence permit"),
  tax_id: Object.freeze({
    title: "Tax or social security number",
    fields: Object.freeze([
      Object.freeze({ name: "number", label: "Tax or social security number", secret: false }),
    ]),
  }),
  bank_account: Object.freeze({
    title: "Bank account",
    anyOf: Object.freeze(["iban", "accountNumber"]),
    fields: Object.freeze([
      Object.freeze({ name: "iban", label: "IBAN", secret: false, required: false }),
      Object.freeze({ name: "accountNumber", label: "Account number", secret: false, required: false }),
      Object.freeze({
        name: "routingCode",
        label: "BIC, SWIFT, routing or sort code",
        secret: false,
        required: false,
      }),
    ]),
  }),
  health_insurance: Object.freeze({
    title: "Health insurance",
    fields: Object.freeze([
      Object.freeze({ name: "number", label: "Policy number", secret: false }),
      Object.freeze({ name: "provider", label: "Insurer", secret: false, required: false }),
    ]),
  }),
});

// A kind by name, or null. `kind` arrives from the command line, and a plain
// lookup answers `constructor` with a function.
export function personalKind(kind) {
  return typeof kind === "string" && Object.hasOwn(PERSONAL_KINDS, kind)
    ? PERSONAL_KINDS[kind]
    : null;
}

export function loginOtpMode(rec) {
  return rec?.otp == null || rec.otp === "" ? DEFAULT_LOGIN_OTP_MODE : rec.otp;
}

// The recipe step vocabulary auto-login can execute (runRecipe's switch). Kept in
// step with it by hand — validation happens on write, so a drift shows up as a
// recipe the vault accepts and runRecipe then rejects at the `default` arm.
const LOGIN_RECIPE_ACTIONS = Object.freeze([
  "navigate",
  "fill",
  "type",
  "click",
  "press",
  "wait",
]);

// A token endpoint must be reached over TLS — the refresh token + client secret
// travel in its request body. The only carve-out is loopback (local dev / tests),
// where there is no network to eavesdrop (isLoopbackHost, shared with the OIDC stack).
const NAME_RE = /^[a-zA-Z0-9._-]{1,64}$/;

function requireNonEmpty(rec, fields) {
  for (const f of fields) {
    if (typeof rec[f] !== "string" || rec[f].length === 0) {
      throw new Error(`Credential ${rec.name}: '${f}' is required for type ${rec.type}`);
    }
  }
}

export const UPSTREAM_SCHEMES = Object.freeze(["https", "http"]);

// ─── Wallet signing-constraint validators (all optional / default-allow) ──────

function validateChainIdAllowlist(rec) {
  if (rec.chainIdAllowlist == null) return;
  if (!Array.isArray(rec.chainIdAllowlist) || rec.chainIdAllowlist.length === 0) {
    throw new Error(`Credential ${rec.name}: chainIdAllowlist must be a non-empty array`);
  }
  for (const c of rec.chainIdAllowlist) {
    if (!Number.isInteger(c) || c <= 0) {
      throw new Error(`Credential ${rec.name}: chainIdAllowlist entries must be positive integers`);
    }
  }
}

function validateToAllowlist(rec) {
  if (rec.toAllowlist == null) return;
  if (!Array.isArray(rec.toAllowlist) || rec.toAllowlist.length === 0) {
    throw new Error(`Credential ${rec.name}: toAllowlist must be a non-empty array`);
  }
  for (const a of rec.toAllowlist) {
    if (typeof a !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(a)) {
      throw new Error(`Credential ${rec.name}: toAllowlist entries must be 0x EVM addresses`);
    }
  }
}

// Which EIP-712 payloads an EVM key may sign. Default-DENY, unlike the lists
// above: a record without it signs no typed data. Each rule names a primary
// type and the whole domain it is signed under (see `typedDataRuleMatches`).
const TYPED_DATA_DOMAIN_KEYS = ["name", "version", "chainId", "verifyingContract", "salt"];

function validateTypedDataAllowlist(rec) {
  if (rec.typedDataAllowlist == null) return;
  if (!Array.isArray(rec.typedDataAllowlist) || rec.typedDataAllowlist.length === 0) {
    throw new Error(`Credential ${rec.name}: typedDataAllowlist must be a non-empty array`);
  }
  for (const rule of rec.typedDataAllowlist) {
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) {
      throw new Error(`Credential ${rec.name}: each typedDataAllowlist rule must be an object`);
    }
    if (Object.keys(rule).some((key) => key !== "primaryType" && key !== "domain")) {
      throw new Error(
        `Credential ${rec.name}: a typedDataAllowlist rule holds primaryType and domain only`,
      );
    }
    if (
      typeof rule.primaryType !== "string" ||
      !TYPED_STRUCT_RE.test(rule.primaryType) ||
      rule.primaryType === "EIP712Domain"
    ) {
      throw new Error(`Credential ${rec.name}: typedDataAllowlist primaryType must name a message type`);
    }
    const domain = rule.domain;
    if (!domain || typeof domain !== "object" || Array.isArray(domain)) {
      throw new Error(`Credential ${rec.name}: a typedDataAllowlist rule needs a domain object`);
    }
    const keys = Object.keys(domain);
    if (keys.length === 0 || keys.some((key) => !TYPED_DATA_DOMAIN_KEYS.includes(key))) {
      throw new Error(
        `Credential ${rec.name}: a typedDataAllowlist domain holds ${TYPED_DATA_DOMAIN_KEYS.join(", ")} only, and at least one`,
      );
    }
    for (const key of ["name", "version"]) {
      if (domain[key] !== undefined && (typeof domain[key] !== "string" || domain[key] === "")) {
        throw new Error(`Credential ${rec.name}: typedDataAllowlist domain ${key} must be a non-empty string`);
      }
    }
    if (domain.chainId !== undefined && (!Number.isSafeInteger(domain.chainId) || domain.chainId <= 0)) {
      throw new Error(`Credential ${rec.name}: typedDataAllowlist domain chainId must be a positive integer`);
    }
    if (
      domain.verifyingContract !== undefined &&
      (typeof domain.verifyingContract !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(domain.verifyingContract))
    ) {
      throw new Error(`Credential ${rec.name}: typedDataAllowlist domain verifyingContract must be a 0x EVM address`);
    }
    if (
      domain.salt !== undefined &&
      (typeof domain.salt !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(domain.salt))
    ) {
      throw new Error(`Credential ${rec.name}: typedDataAllowlist domain salt must be 32 bytes of 0x hex`);
    }
  }
}

function typedDataRuleKey(rule) {
  const domain = rule.domain || {};
  return JSON.stringify([
    rule.primaryType,
    ...TYPED_DATA_DOMAIN_KEYS.map((key) =>
      domain[key] === undefined ? null : String(domain[key]).toLowerCase(),
    ),
  ]);
}

/**
 * Does `after` let the key sign typed data `before` did not? True when a rule
 * appears that was not there. Dropping rules, or the whole list, only
 * tightens, and applies without the owner.
 */
export function isTypedDataRelaxation(before, after) {
  const had = new Set((before.typedDataAllowlist || []).map(typedDataRuleKey));
  return (after.typedDataAllowlist || []).some((rule) => !had.has(typedDataRuleKey(rule)));
}

// ─── What the owner set for a wallet: where its funds may leave to, and how
// much it may trade in a day ──────────────────────────────────────────────────
//
// Neither is a signing constraint. The vault signs a transaction without
// knowing where its money ends up (a swap is a call to a contract, and the
// destination is inside the call) and without knowing what it is worth, so it
// cannot hold a signature to either one. It KEEPS them, and guards who writes
// them: both are entered by the owner on the secure prompt and are never taken
// from a caller's arguments (`set-withdrawal`, `set-daily-limit`,
// `set-refund`). The process that carries out trades reads them from `list`
// and holds itself to them.

export const WITHDRAWAL_ACCOUNTS_MAX = 16;
export const REFUND_ADDRESSES_MAX = 32;
// A chain as the caller's venue codes it (BTC, SOL, TRON), and an address on
// it as its own chain writes one. The vault knows neither format: what it
// guards is whose hand wrote the address, not whether a chain would take it.
export const REFUND_CHAIN_PATTERN = /^[A-Z][A-Z0-9]{1,11}$/;
export const REFUND_ADDRESS_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/;
export const WITHDRAWAL_LABEL_MAX = 40;
export const DAILY_SPEND_LIMIT_USD_MAX = 10_000_000;

function validateWithdrawalAllowlist(rec) {
  if (rec.withdrawalAllowlist == null) return;
  const accounts = rec.withdrawalAllowlist;
  if (!Array.isArray(accounts) || accounts.length === 0) {
    throw new Error(`Credential ${rec.name}: withdrawalAllowlist must be a non-empty array`);
  }
  if (accounts.length > WITHDRAWAL_ACCOUNTS_MAX) {
    throw new Error(
      `Credential ${rec.name}: withdrawalAllowlist holds at most ${WITHDRAWAL_ACCOUNTS_MAX} accounts`,
    );
  }
  const addresses = new Set();
  const labels = new Set();
  for (const account of accounts) {
    if (!account || typeof account !== "object" || Array.isArray(account)) {
      throw new Error(`Credential ${rec.name}: each withdrawalAllowlist account must be an object`);
    }
    if (Object.keys(account).some((key) => key !== "address" && key !== "label")) {
      throw new Error(`Credential ${rec.name}: a withdrawalAllowlist account holds address and label only`);
    }
    const { address, label } = account;
    if (typeof address !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
      throw new Error(`Credential ${rec.name}: a withdrawalAllowlist address must be a 0x EVM address`);
    }
    // One spelling per address, so that what is listed is what is compared.
    if (address !== toChecksumAddress(address)) {
      throw new Error(`Credential ${rec.name}: a withdrawalAllowlist address is kept in its EIP-55 form`);
    }
    if (/^0x0{40}$/.test(address)) {
      throw new Error(`Credential ${rec.name}: the zero address is nobody's account`);
    }
    if (typeof rec.address === "string" && address.toLowerCase() === rec.address.toLowerCase()) {
      throw new Error(`Credential ${rec.name}: the wallet's own address is not a withdrawal account`);
    }
    if (
      typeof label !== "string" ||
      label.length === 0 ||
      label.length > WITHDRAWAL_LABEL_MAX ||
      label !== label.trim() ||
      /[\u0000-\u001f\u007f]/.test(label)
    ) {
      throw new Error(
        `Credential ${rec.name}: a withdrawalAllowlist label is 1 to ${WITHDRAWAL_LABEL_MAX} printable characters`,
      );
    }
    if (addresses.has(address.toLowerCase())) {
      throw new Error(`Credential ${rec.name}: ${address} is listed twice in withdrawalAllowlist`);
    }
    if (labels.has(label.toLowerCase())) {
      throw new Error(`Credential ${rec.name}: two withdrawalAllowlist accounts are both named "${label}"`);
    }
    addresses.add(address.toLowerCase());
    labels.add(label.toLowerCase());
  }
}

// Where money the owner sends IN from another chain goes back to when the
// swap that carries it cannot be completed: one address per chain, the
// owner's own, typed by them like a withdrawal account. A refund address is a
// destination for the owner's money that no approval ever shows, which is
// why it is theirs alone to write.
function validateRefundAddresses(rec) {
  if (rec.refundAddresses == null) return;
  const refunds = rec.refundAddresses;
  if (!Array.isArray(refunds) || refunds.length === 0) {
    throw new Error(`Credential ${rec.name}: refundAddresses must be a non-empty array`);
  }
  if (refunds.length > REFUND_ADDRESSES_MAX) {
    throw new Error(`Credential ${rec.name}: refundAddresses holds at most ${REFUND_ADDRESSES_MAX} chains`);
  }
  const chains = new Set();
  for (const refund of refunds) {
    if (!refund || typeof refund !== "object" || Array.isArray(refund)) {
      throw new Error(`Credential ${rec.name}: each refundAddresses entry must be an object`);
    }
    if (Object.keys(refund).some((key) => key !== "chain" && key !== "address")) {
      throw new Error(`Credential ${rec.name}: a refundAddresses entry holds chain and address only`);
    }
    const { chain, address } = refund;
    if (typeof chain !== "string" || !REFUND_CHAIN_PATTERN.test(chain)) {
      throw new Error(`Credential ${rec.name}: a refundAddresses chain is a code like BTC or SOL`);
    }
    if (typeof address !== "string" || !REFUND_ADDRESS_PATTERN.test(address)) {
      throw new Error(`Credential ${rec.name}: a refundAddresses address is 8 to 128 letters, digits and . _ : -`);
    }
    // An EVM address is kept in its EIP-55 form, as a withdrawal account is:
    // its capitals are its checksum, and one that fails it holds a typo.
    if (/^0x[0-9a-fA-F]{40}$/.test(address) && address !== toChecksumAddress(address)) {
      throw new Error(`Credential ${rec.name}: an EVM refundAddresses address is kept in its EIP-55 form`);
    }
    if (chains.has(chain)) {
      throw new Error(`Credential ${rec.name}: ${chain} has two refund addresses`);
    }
    chains.add(chain);
  }
}

function validateDailySpendLimit(rec) {
  if (rec.dailySpendLimitUsd == null) return;
  const limit = rec.dailySpendLimitUsd;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > DAILY_SPEND_LIMIT_USD_MAX) {
    throw new Error(
      `Credential ${rec.name}: dailySpendLimitUsd must be a whole number of dollars from 1 to ${DAILY_SPEND_LIMIT_USD_MAX}`,
    );
  }
}

function validateProgramAllowlist(rec) {
  if (rec.programAllowlist == null) return;
  if (!Array.isArray(rec.programAllowlist) || rec.programAllowlist.length === 0) {
    throw new Error(`Credential ${rec.name}: programAllowlist must be a non-empty array`);
  }
  for (const p of rec.programAllowlist) {
    if (typeof p !== "string" || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(p)) {
      throw new Error(`Credential ${rec.name}: programAllowlist entries must be base58 program ids`);
    }
  }
}

// ─── Card field validators ─────────────────────────────────────────────────

// Luhn. A typo in a hand-copied 16-digit number is the single likeliest failure
// of the whole payment flow, and the merchant only reports it after the owner
// has typed and approved. Catching it at the point of storage costs one pass.
function passesLuhn(digits) {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

// `MMYY`, and not already over. `now` is injectable so the check is testable
// without freezing the clock: a card stored in December must not start failing
// on the first of January because the test pinned a literal.
function validateCardExpiry(rec, now = new Date()) {
  const expiry = rec.cardExpiry;
  if (typeof expiry !== "string" || !/^\d{4}$/.test(expiry)) {
    throw new Error(`Credential ${rec.name}: cardExpiry must be MMYY (four digits)`);
  }
  const month = Number(expiry.slice(0, 2));
  const year = 2000 + Number(expiry.slice(2));
  if (month < 1 || month > 12) {
    throw new Error(`Credential ${rec.name}: cardExpiry month must be 01-12`);
  }
  // A card is good through the last day of its stated month.
  const endOfMonth = Date.UTC(year, month, 1);
  if (endOfMonth <= now.getTime()) {
    throw new Error(`Credential ${rec.name}: cardExpiry ${expiry} is in the past`);
  }
}

// The card's own fields, in the order a form asks for them. One list, because
// the validator, the secure form and the read path below must not drift apart:
// a name that differs anywhere is a field that silently stops being filled.
export const CARD_FIELDS = Object.freeze([
  "cardNumber",
  "cardExpiry",
  "cardSecurityCode",
  "cardholderName",
]);

// A billing address, in the order the form asks for it — same reason as
// CARD_FIELDS: the validator, the secure form and the read path must not drift.
// The second street line, the state and the postal code are the fields a person
// may legitimately leave empty — most countries have no states and some sixty
// issue no postal code — so they are listed here but exempted from the
// emptiness check below.
export const ADDRESS_FIELDS = Object.freeze([
  "billingFirstName",
  "billingLastName",
  "billingCountry",
  "billingAddressLine1",
  "billingAddressLine2",
  "billingCity",
  "billingState",
  "billingPostalCode",
]);

export const ADDRESS_OPTIONAL_FIELDS = Object.freeze([
  "billingAddressLine2",
  "billingState",
  "billingPostalCode",
]);

function validateAddressFields(rec) {
  const required = ADDRESS_FIELDS.filter((f) => !ADDRESS_OPTIONAL_FIELDS.includes(f));
  requireNonEmpty(rec, required);
  if (!/^[A-Z]{2}$/.test(rec.billingCountry)) {
    throw new Error(
      `Credential ${rec.name}: billingCountry must be an ISO 3166-1 alpha-2 code, e.g. US`,
    );
  }
  // Deliberately no per-country postal pattern. `SW1A 1AA`, `K1A 0B1` and an
  // Eircode are all valid, and some sixty countries issue no code at all, so a
  // country-shaped regex here buys a false refusal and nothing else. Checked
  // only when one was typed: `test(undefined)` matches the string "undefined".
  const postalCode = rec.billingPostalCode;
  const hasPostalCode = typeof postalCode === "string" && postalCode.length > 0;
  if (hasPostalCode && !/^[0-9A-Za-z][0-9A-Za-z \-]{1,11}$/.test(postalCode)) {
    throw new Error(
      `Credential ${rec.name}: billingPostalCode must be 2-12 letters, digits, spaces or hyphens`,
    );
  }
}

// A card's own billing address, when the owner did not keep it for re-use: the
// same fields, on the card record, invisible to every other card. Kept here
// rather than in a second type so that one payment reads one record.
function validateCardBilling(rec) {
  if (typeof rec.billingAddress === "string" && rec.billingAddress.length > 0) {
    if (ADDRESS_FIELDS.some((f) => rec[f] != null)) {
      throw new Error(
        `Credential ${rec.name}: a card either names a stored address or carries its own, never both`,
      );
    }
    return;
  }
  if (!ADDRESS_FIELDS.some((f) => rec[f] != null)) return;
  validateAddressFields(rec);
}

// `fields` is the owner's values under the names their kind declares. No value
// appears in an error: these messages reach the agent.
function validatePersonalFields(rec) {
  const kind = personalKind(rec.kind);
  if (!kind) {
    throw new Error(
      `Credential ${rec.name}: kind must be one of ${Object.keys(PERSONAL_KINDS).join(", ")}`,
    );
  }
  const fields = rec.fields;
  if (fields == null || typeof fields !== "object" || Array.isArray(fields)) {
    throw new Error(`Credential ${rec.name}: fields must be an object of name → value`);
  }
  const known = kind.fields.map((field) => field.name);
  for (const [key, value] of Object.entries(fields)) {
    if (!known.includes(key)) {
      throw new Error(`Credential ${rec.name}: ${rec.kind} has no field "${key}"`);
    }
    if (typeof value !== "string" || value.length === 0) {
      throw new Error(`Credential ${rec.name}: "${key}" must be a non-empty string`);
    }
  }
  for (const field of kind.fields) {
    if (field.required !== false && !fields[field.name]) {
      throw new Error(`Credential ${rec.name}: "${field.name}" is required for ${rec.kind}`);
    }
  }
  if (kind.anyOf && !kind.anyOf.some((name) => fields[name])) {
    throw new Error(`Credential ${rec.name}: ${rec.kind} needs one of ${kind.anyOf.join(", ")}`);
  }
}

// A card held for its security code alone: a website that keeps the number asks
// only for the code, so the last four name the card and the code is all there is
// to type. The owner completes it into a whole card on the same secure form.
export function isCodeOnlyCard(rec) {
  return rec?.type === "card" && !rec.cardNumber && typeof rec.cardLast4 === "string";
}

function validateCodeOnlyCard(rec) {
  if (!/^\d{4}$/.test(rec.cardLast4)) {
    throw new Error(`Credential ${rec.name}: cardLast4 must be four digits`);
  }
  if (!/^\d{3,4}$/.test(rec.cardSecurityCode ?? "")) {
    throw new Error(`Credential ${rec.name}: cardSecurityCode must be 3 or 4 digits`);
  }
  for (const field of ["cardExpiry", "cardholderName"]) {
    if (rec[field]) {
      throw new Error(`Credential ${rec.name}: ${field} belongs to a whole card, with its number`);
    }
  }
  validateCardBilling(rec);
}

function validateCardFields(rec) {
  if (isCodeOnlyCard(rec)) return validateCodeOnlyCard(rec);
  if (rec.cardLast4 != null) {
    throw new Error(`Credential ${rec.name}: cardLast4 is stored only without the number`);
  }
  requireNonEmpty(rec, CARD_FIELDS);
  const number = rec.cardNumber;
  if (!/^\d{12,19}$/.test(number)) {
    throw new Error(`Credential ${rec.name}: cardNumber must be 12-19 digits, no spaces`);
  }
  if (!passesLuhn(number)) {
    throw new Error(`Credential ${rec.name}: cardNumber fails the Luhn check — it was mistyped`);
  }
  validateCardExpiry(rec);
  if (!/^\d{3,4}$/.test(rec.cardSecurityCode)) {
    throw new Error(`Credential ${rec.name}: cardSecurityCode must be 3 or 4 digits`);
  }
  validateCardBilling(rec);
}

// The last four, for a card the owner is asked to recognise. The only part of a
// number that may leave the vault — everything that renders a card to a human
// (the approval card, `list`, `show`) reads this and never the record.
export function cardLast4(rec) {
  if (isCodeOnlyCard(rec)) return rec.cardLast4;
  return typeof rec?.cardNumber === "string" ? rec.cardNumber.slice(-4) : "";
}

// The key a login's answer to a website's secret question is filed under, and
// the name the browser addresses it by (`<cred>.answers.<key>`): short, and
// safe to show in `list`, since it names the question and not the answer.
export const ANSWER_KEY_PATTERN = /^[a-z0-9_]{1,40}$/;

// `answers` holds a login's replies to the website's secret questions ("your
// first pet"), one string per key. The replies are secrets; the keys are not.
function validateAnswers(rec) {
  if (rec.answers == null) return;
  if (typeof rec.answers !== "object" || Array.isArray(rec.answers)) {
    throw new Error(`Credential ${rec.name}: answers must be an object of key → answer`);
  }
  for (const [key, answer] of Object.entries(rec.answers)) {
    if (!ANSWER_KEY_PATTERN.test(key)) {
      throw new Error(
        `Credential ${rec.name}: answer key "${key}" must be 1-40 of a-z, 0-9 and _`,
      );
    }
    if (typeof answer !== "string" || answer.length === 0) {
      throw new Error(`Credential ${rec.name}: the answer under "${key}" must be a non-empty string`);
    }
  }
}

export function validateRecord(rec) {
  if (!rec || typeof rec !== "object") {
    throw new Error("Record must be an object");
  }
  if (!NAME_RE.test(rec.name || "")) {
    throw new Error(
      `Invalid credential name: ${rec.name} (must match ${NAME_RE.source})`,
    );
  }
  if (!CREDENTIAL_TYPES.includes(rec.type)) {
    throw new Error(`Unknown credential type: ${rec.type}`);
  }
  // A card is the one type that carries no allowlist at all. Nothing writes to it
  // and nothing reads it; what says where a card may be typed is the merchant host
  // on the payment intent the owner approved, which the caller enforces. Empty denies
  // everything — hostMatchesAllowlist returns false for an empty list — so
  // default-deny holds literally here too.
  const allowsEmptyDomains =
    rec.type === "card" || rec.type === "address" || rec.type === "personal";
  if (!Array.isArray(rec.domains) || (rec.domains.length === 0 && !allowsEmptyDomains)) {
    throw new Error(
      `Credential ${rec.name}: 'domains' must be a non-empty array (default-deny)`,
    );
  }
  for (const d of rec.domains) {
    if (typeof d !== "string" || d.length === 0) {
      throw new Error(`Credential ${rec.name}: invalid domain entry`);
    }
  }
  if (rec.upstreamScheme != null && !UPSTREAM_SCHEMES.includes(rec.upstreamScheme)) {
    throw new Error(
      `Credential ${rec.name}: upstreamScheme must be one of ${UPSTREAM_SCHEMES.join(", ")}`,
    );
  }
  // Optional per-credential access level + rules (enforced by the proxy and
  // the browser session server; see access.mjs).
  validateAccessFields(rec);
  // Whether the owner is asked before this record is typed into a website. The
  // vault only stores the answer; the runtime that types the value asks.
  if (rec.confirm != null && typeof rec.confirm !== "boolean") {
    throw new Error(`Credential ${rec.name}: confirm must be true or false`);
  }
  switch (rec.type) {
    case "bearer":
      requireNonEmpty(rec, ["value"]);
      break;
    case "secret":
      // Arbitrary secret blob — an SSH/RSA private key, a PEM, a service-account
      // JSON, or any token. NOT HTTP-injectable: it's consumed via `exec` (env)
      // or materialized to a temp file, never by the proxy. `domains` is unused
      // for this type (callers default it to ["*"]).
      requireNonEmpty(rec, ["value"]);
      break;
    case "basic":
      requireNonEmpty(rec, ["username", "password"]);
      break;
    case "header":
      requireNonEmpty(rec, ["headerName", "value"]);
      break;
    case "query":
      requireNonEmpty(rec, ["paramName", "value"]);
      break;
    case "cookie":
      requireNonEmpty(rec, ["cookieName", "value"]);
      break;
    case "totp":
      requireNonEmpty(rec, ["secret"]);
      break;
    case "cookie-jar":
      if (!rec.cookies || typeof rec.cookies !== "object") {
        throw new Error(`Credential ${rec.name}: 'cookies' object is required`);
      }
      break;
    case "oauth2": {
      // The proxy refreshes an access token from the stored refresh token at
      // injection time, then materializes it as `Authorization: Bearer …`. The
      // agent never sees any of these fields. clientSecret is optional (public /
      // PKCE clients omit it); scope and the seeded accessToken are optional.
      requireNonEmpty(rec, ["tokenEndpoint", "clientId", "refreshToken"]);
      let endpoint;
      try {
        endpoint = new URL(rec.tokenEndpoint);
      } catch {
        throw new Error(`Credential ${rec.name}: tokenEndpoint is not a valid URL`);
      }
      if (endpoint.protocol !== "https:" && !isLoopbackHost(endpoint.hostname)) {
        throw new Error(
          `Credential ${rec.name}: tokenEndpoint must be https (or loopback) — ` +
            "it carries the refresh token and client secret",
        );
      }
      if (rec.clientSecret != null && typeof rec.clientSecret !== "string") {
        throw new Error(`Credential ${rec.name}: clientSecret must be a string`);
      }
      if (rec.scope != null && typeof rec.scope !== "string") {
        throw new Error(`Credential ${rec.name}: scope must be a string`);
      }
      if (rec.accessTokenExpiresAt != null && typeof rec.accessTokenExpiresAt !== "number") {
        throw new Error(`Credential ${rec.name}: accessTokenExpiresAt must be epoch ms`);
      }
      break;
    }
    case "solana-keypair": {
      // Generated INSIDE the vault (`agent-id-vault generate`) — the seed never
      // crosses a process boundary. The proxy signs transactions with it; the
      // agent only ever sees the public key (the wallet address).
      requireNonEmpty(rec, ["secretSeed", "publicKey"]);
      if (!/^[0-9a-fA-F]{64}$/.test(rec.secretSeed)) {
        throw new Error(`Credential ${rec.name}: secretSeed must be 32 bytes of hex`);
      }
      if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(rec.publicKey)) {
        throw new Error(`Credential ${rec.name}: publicKey must be a base58 Solana address`);
      }
      // Optional signing constraint: every instruction's program must be on this
      // allowlist (e.g. restrict to the System Program for transfers only).
      validateProgramAllowlist(rec);
      break;
    }
    case "evm-keypair": {
      // Same sealed treatment as solana-keypair: generated in-vault, the
      // secp256k1 key signs EIP-1559 transactions inside the proxy. Only the
      // EIP-55 address is public.
      requireNonEmpty(rec, ["privateKey", "address"]);
      if (!/^[0-9a-fA-F]{64}$/.test(rec.privateKey)) {
        throw new Error(`Credential ${rec.name}: privateKey must be 32 bytes of hex`);
      }
      if (!/^0x[0-9a-fA-F]{40}$/.test(rec.address)) {
        throw new Error(`Credential ${rec.name}: address must be a 0x-prefixed EVM address`);
      }
      // Optional signing constraints (default-allow when absent): bound which
      // chains and recipients the in-vault key will sign for.
      validateChainIdAllowlist(rec);
      validateToAllowlist(rec);
      // And which EIP-712 payloads it will sign: none, unless listed.
      validateTypedDataAllowlist(rec);
      // What the owner set for it, kept here and enforced by the caller.
      validateWithdrawalAllowlist(rec);
      validateDailySpendLimit(rec);
      validateRefundAddresses(rec);
      break;
    }
    case "address": {
      // A billing address is not an instrument: on its own it spends nothing.
      // It is stored sealed all the same, because it is the owner's home
      // address and a `show` that prints it is a leak of a different kind.
      validateAddressFields(rec);
      break;
    }
    case "personal": {
      // The owner's own details: a phone number, a passport, a bank account. Like
      // an address it spends nothing, and it is sealed all the same, because the
      // whole point of keeping it here is that the agent never holds the value.
      validatePersonalFields(rec);
      break;
    }
    case "card": {
      // Everything a card-not-present payment needs. A read of this record is a
      // complete instrument, which is why the payment path never returns a value
      // and why an owner-approved intent — not the vault — is what gates a spend.
      validateCardFields(rec);
      break;
    }
    case "browser-profile": {
      // Used by `agent-id-browser`, NOT the HTTP proxy. The vault holds only the
      // data-encryption key (DEK) + the sidecar filename; the actual browser
      // profile (cookies, tokens) is sealed at <stateDir>/browser-profiles/<file>
      // with this DEK. `domains` is required by the schema but unused for this
      // type (the profile is launched, not injected) — callers default to ["*"].
      requireNonEmpty(rec, ["dek", "profileFile"]);
      if (!/^[0-9a-fA-F]{64}$/.test(rec.dek)) {
        throw new Error(`Credential ${rec.name}: dek must be 32 bytes of hex`);
      }
      if (/[\\/]/.test(rec.profileFile)) {
        throw new Error(`Credential ${rec.name}: profileFile must be a bare filename (no path)`);
      }
      if (rec.headless != null && typeof rec.headless !== "boolean") {
        throw new Error(`Credential ${rec.name}: headless must be a boolean`);
      }
      break;
    }
    case "login": {
      // A direct service login the sealed browser (agent-id-browser) drives — NOT
      // proxy-injected. `otp` chooses how a one-time code is answered: `none` (no
      // code step), `totp` (generate from a stored seed; requires `totpSecret`), or
      // `interactive` (ask the human for the current code over the secure-prompt
      // channel).
      //
      // `domains` is NOT advisory here, unlike browser-profile / secret: the browser
      // gates fill-secret / fill-otp on it, and auto-login gates every recipe step
      // and navigation on it. A login credential scoped to a host it will never be
      // used on simply cannot be typed.
      //
      // `passwordless` marks a site with no password at all — an identifier is
      // submitted and a code arrives out of band (mail, SMS). It is deliberately a
      // separate axis from `otp`, so "password AND an e-mailed code" stays
      // expressible; collapsing the two would make the pair indistinguishable.
      requireNonEmpty(rec, ["username"]);
      if (!rec.passwordless) requireNonEmpty(rec, ["password"]);
      const otp = loginOtpMode(rec);
      if (!LOGIN_OTP_MODES.includes(otp)) {
        throw new Error(
          `Credential ${rec.name}: otp must be one of ${LOGIN_OTP_MODES.join(", ")}`,
        );
      }
      if (rec.passwordless && otp === "none") {
        throw new Error(
          `Credential ${rec.name}: a passwordless login needs otp=interactive or totp — ` +
            "with no password and no code step there is nothing to sign in with",
        );
      }
      if (otp === "totp") requireNonEmpty(rec, ["totpSecret"]);
      if (rec.loginUrl != null) {
        try {
          new URL(rec.loginUrl);
        } catch {
          throw new Error(`Credential ${rec.name}: loginUrl is not a valid URL`);
        }
      }
      if (rec.profile != null && (typeof rec.profile !== "string" || rec.profile.length === 0)) {
        throw new Error(`Credential ${rec.name}: profile must be a non-empty string`);
      }
      if (rec.recipe != null) {
        if (!Array.isArray(rec.recipe)) {
          throw new Error(`Credential ${rec.name}: recipe must be an array of steps`);
        }
        // Validated on the way IN, not on the way out: an unknown action used to
        // surface as a mid-login throw from runRecipe, after the browser was open
        // and possibly after the owner had typed a code.
        rec.recipe.forEach((step, i) => {
          if (!step || typeof step !== "object" || Array.isArray(step)) {
            throw new Error(`Credential ${rec.name}: recipe step ${i} must be an object`);
          }
          if (!LOGIN_RECIPE_ACTIONS.includes(step.action)) {
            throw new Error(
              `Credential ${rec.name}: recipe step ${i} has action "${step.action}" — ` +
                `must be one of ${LOGIN_RECIPE_ACTIONS.join(", ")}`,
            );
          }
        });
      }
      if (
        rec.selectors != null &&
        (typeof rec.selectors !== "object" || Array.isArray(rec.selectors))
      ) {
        throw new Error(`Credential ${rec.name}: selectors must be an object`);
      }
      validateAnswers(rec);
      break;
    }
  }
}

// ─── Payload serializer ─────────────────────────────────────────────────────────

export function emptyPayload() {
  return { version: 1, credentials: [] };
}

export function parsePayload(jsonString) {
  if (!jsonString || jsonString === "{}") return emptyPayload();
  const parsed = JSON.parse(jsonString);
  if (!parsed.credentials) return emptyPayload();
  for (const rec of parsed.credentials) validateRecord(rec);
  return parsed;
}

export function serializePayload(payload) {
  return JSON.stringify(payload);
}

// ─── CRUD ───────────────────────────────────────────────────────────────────────

export function addCredential(payload, record) {
  validateRecord(record);
  const idx = payload.credentials.findIndex((c) => c.name === record.name);
  const now = nowMs();
  const finalRecord = {
    ...record,
    createdAt: idx >= 0 ? payload.credentials[idx].createdAt : now,
    updatedAt: now,
    lastUsedAt: idx >= 0 ? payload.credentials[idx].lastUsedAt || null : null,
  };
  if (idx >= 0) {
    payload.credentials[idx] = finalRecord;
  } else {
    payload.credentials.push(finalRecord);
  }
  return finalRecord;
}

export function removeCredential(payload, name) {
  const idx = payload.credentials.findIndex((c) => c.name === name);
  if (idx < 0) return null;
  const [removed] = payload.credentials.splice(idx, 1);
  return removed;
}

export function renameCredential(payload, name, to) {
  const idx = payload.credentials.findIndex((c) => c.name === name);
  if (idx < 0) return null;
  if (getCredential(payload, to)) throw new Error(`A credential named '${to}' already exists`);
  const renamed = { ...payload.credentials[idx], name: to, updatedAt: nowMs() };
  validateRecord(renamed);
  payload.credentials[idx] = renamed;
  for (const c of payload.credentials) {
    if (c.billingAddress === name) c.billingAddress = to;
  }
  return renamed;
}

export function getCredential(payload, name) {
  return payload.credentials.find((c) => c.name === name) || null;
}

export function listMetadata(payload) {
  return payload.credentials.map((c) => ({
    name: c.name,
    type: c.type,
    domains: c.domains,
    description: c.description || null,
    // Access level is metadata, not a secret — agents need to see it to know
    // which operations a credential permits (and how to ask for more).
    ...(c.access ? { access: c.access } : {}),
    ...(Array.isArray(c.accessRules) ? { accessRules: c.accessRules } : {}),
    // The wallet address is public by design — agents need it to build
    // transactions and check balances without opening the record.
    ...(c.publicKey ? { publicKey: c.publicKey } : {}),
    ...(c.address ? { address: c.address } : {}),
    // What the key will sign is policy, not a secret: a caller reads it to know
    // which chains, recipients, programs and typed-data domains are open to it.
    ...(Array.isArray(c.chainIdAllowlist) ? { chainIdAllowlist: c.chainIdAllowlist } : {}),
    ...(Array.isArray(c.toAllowlist) ? { toAllowlist: c.toAllowlist } : {}),
    ...(Array.isArray(c.programAllowlist) ? { programAllowlist: c.programAllowlist } : {}),
    ...(Array.isArray(c.typedDataAllowlist) ? { typedDataAllowlist: c.typedDataAllowlist } : {}),
    // What the owner set for a wallet, for the caller that holds itself to it:
    // the accounts its funds may leave to, and how much it may trade in a day.
    ...(Array.isArray(c.withdrawalAllowlist) ? { withdrawalAllowlist: c.withdrawalAllowlist } : {}),
    ...(Number.isSafeInteger(c.dailySpendLimitUsd) ? { dailySpendLimitUsd: c.dailySpendLimitUsd } : {}),
    ...(Array.isArray(c.refundAddresses) ? { refundAddresses: c.refundAddresses } : {}),
    // browser-profile: surface the (non-secret) account label + headless default
    // so an agent can see which profile is which without opening the record.
    ...(c.account ? { account: c.account } : {}),
    ...(c.type === "browser-profile" ? { headless: c.headless !== false } : {}),
    // card: the last four, so an approval card can name which instrument is
    // about to be charged. The only part of a number that leaves the vault.
    ...(c.type === "card" ? { cardLast4: cardLast4(c) } : {}),
    // The code alone, so a caller can tell it cannot fill a whole card form.
    ...(isCodeOnlyCard(c) ? { codeOnly: true } : {}),
    // personal: what it is and which fields it holds, names only, so a caller can
    // tell a stored phone number is there without opening the record.
    ...(c.type === "personal" ? { kind: c.kind, fields: Object.keys(c.fields || {}) } : {}),
    // Metadata, not a secret: the caller needs it to know the owner will be asked.
    ...(typeof c.confirm === "boolean" ? { confirm: c.confirm } : {}),
    // login: the non-secret shape of the sign-in, so a caller can tell what a
    // stored credential will ask for before driving it — whether a password
    // exists at all, how a code is answered, where to start, and whether an
    // explicit recipe is on file. Without these, re-using a stored login means
    // guessing.
    ...(c.type === "login"
      ? {
          otp: loginOtpMode(c),
          passwordless: c.passwordless === true,
          loginUrl: c.loginUrl || null,
          hasRecipe: Array.isArray(c.recipe) && c.recipe.length > 0,
          answerKeys: Object.keys(c.answers || {}),
        }
      : {}),
    // The owner unticked "Save to vault": this record is here for one sign-in
    // and goes when it completes (or when `transient.until` passes). A caller
    // planning a later sign-in must not count on it.
    ...(isTransient(c) ? { transient: true } : {}),
    createdAt: c.createdAt,
    updatedAt: c.updatedAt,
    lastUsedAt: c.lastUsedAt || null,
  }));
}

export function touchLastUsed(payload, name) {
  const rec = getCredential(payload, name);
  if (rec) rec.lastUsedAt = nowMs();
}

export function isTransient(rec) {
  return Boolean(rec && rec.transient && typeof rec.transient === "object");
}

// The sign-in a transient record was kept for has completed: drop it. True when
// a record went, false when there was none or it is a kept one.
export function consumeTransient(payload, name) {
  const rec = getCredential(payload, name);
  if (!isTransient(rec)) return false;
  removeCredential(payload, name);
  return true;
}

// Drop every transient record whose time is up. Runs on every open, so a
// credential the owner chose not to keep is never returned past its window
// even when the sign-in that asked for it never came back to remove it.
// Returns the names removed; a non-empty list is the caller's cue to save.
export function sweepTransient(payload, now = nowMs()) {
  if (!payload || !Array.isArray(payload.credentials)) return [];
  const expired = payload.credentials.filter(
    (c) => isTransient(c) && typeof c.transient.until === "number" && c.transient.until <= now,
  );
  for (const c of expired) removeCredential(payload, c.name);
  return expired.map((c) => c.name);
}

// Every per-type field that holds secret material — the single source of truth.
// Used in three places that MUST agree, so they all import this one list:
//   - wipePayload (here): scrub decrypted secrets when the vault locks
//   - `show` (cli): redact these on sealed/non-exportable records
//   - `exec` (cli): refuse to inject a sealed record's secret field into a child
// Adding a new secret-bearing field/type means editing ONLY this array; forget
// it and a secret either survives idle-lock or escapes via `show`.
export const SECRET_FIELDS = Object.freeze([
  "value", // bearer / header / query / cookie
  "username",
  "password", // basic
  "secret", // totp
  "cookies", // cookie-jar (object of name → value)
  "refreshToken",
  "clientSecret",
  "accessToken", // oauth2
  "secretSeed", // solana-keypair
  "privateKey", // evm-keypair
  "dek", // browser-profile (data-encryption key for the sealed profile)
  "totpSecret", // login (the stored 2FA seed; username + password already listed above)
  "answers", // login (replies to the website's secret questions, key → answer)
  "cardNumber",
  "cardExpiry",
  "cardSecurityCode",
  "cardholderName", // card — every field of one, so none of it survives a lock
  ...ADDRESS_FIELDS, // address — the owner's own address, and a card may carry a copy
  "fields", // personal (the owner's values, name → value)
]);

// Best-effort scrub of decrypted secret material when the vault locks. JS
// strings are immutable and cannot be overwritten in place, so the strongest
// achievable guarantee is to drop every reference (Buffers are zero-filled) so
// the values become GC-eligible immediately instead of lingering in the live
// object graph (and any later heap dump / core file) until the next GC.
export function wipePayload(payload) {
  if (!payload || !Array.isArray(payload.credentials)) return;
  for (const cred of payload.credentials) {
    if (!cred || typeof cred !== "object") continue;
    for (const f of SECRET_FIELDS) {
      const v = cred[f];
      if (Buffer.isBuffer(v)) v.fill(0);
      // Drop the vault's reference to the secret (string or nested object) so it
      // becomes GC-eligible. We deliberately do NOT recurse into nested objects
      // to delete their keys: a record's object fields (e.g. a cookie-jar's
      // `cookies`) may be aliased by the caller that supplied them via
      // vault.add(), and the vault must not destroy objects it doesn't
      // exclusively own. Releasing the reference is the achievable guarantee.
      // Callers depend on that shallowness: the proxy hands an in-flight request
      // a SHALLOW copy of the record so a concurrent vault swap cannot empty it
      // mid-request. Making this recurse means fixing that copy too.
      if (f in cred) delete cred[f];
    }
  }
  payload.credentials.length = 0;
}

