# Changelog

Versions before 0.16.0 are described in their commit messages and on npm.

## Unreleased

- **SPEC 11.13, a draft: named sign-offs.** How an organisation records which of its people
  made, reviewed, approved, sent back, read, corrected or removed a record, so its records can be
  used under good-practice documentation rules (EU GACP Rev. 1, EU GMP Annex 11, 21 CFR Part 11
  as a reference): a charter (admins, k of n counted by person, a recovery key, restarts shown as
  breaks), enrolment of each person's key under a fixed person id, suspension (one admin, at
  once, marked suspect after the fact when set in the past) and reinstatement (k admins),
  sign-offs with fixed meanings, dates that lead with the timestamp authority's time and always
  show the gap from the device clock, checkpoints and the head an auditor keeps, and exactly what
  a verifier reports. W3C credentials with `eddsa-jcs-2022`; no new record format, profile or
  contract. New vectors, `conformance/signoffs-v1.json` (177: 6 name commitments, 5 objects,
  70 refusals, 96 histories), made from the text by `conformance/signoffs-vectors.mjs` with
  `node:crypto` alone, the reports written out by hand; a test checks the file is what the
  generator makes and that its signatures check on their own. No implementation in this package
  offers sign-offs yet; the VeilCore web application runs the vectors.
  Revised on 4 December after independent reviews. Each case they found where a
  removed admin, or one person, could count as the organisation or as their own second person
  is now refused or shown, with a vector; that is not a proof that no other way exists. The
  first round: the organisation's id is fixed by its first charter; a restart needs the
  recovery or outward key and every sign-off under it says so; enrolments, key changes and
  checkpoints name the charter in force when dated; whoever signed `made` or `corrected` can't
  approve, whatever that sign-off's timing; an approval with no maker held counts but is flagged;
  the maker's own review doesn't meet review-before-approval; only a pinned timestamp
  authority's time leads; the earliest sealing counts; a reinstatement names the suspension it
  lifts; a compromised admin key can be suspended from a past date. The second round: only the
  charter in force can be replaced or restarted, one version on, so a replaced charter can't be
  forked or extended later and a dropped recovery key can't restart anything; a suspended admin
  key doesn't count on a charter change; one admin person or a threshold of 1 is carried forward
  as `one-admin-history` to later charters and every sign-off under them; a history is read for
  one organisation, everything else is set aside and listed, as are objects out of form; the
  maker is the person the signing key is enrolled to; an approval before its made is flagged; a
  key is one person's, admin or staff. Section 11.13.10 now says plainly that two person ids are
  not shown to be two people.
  The third round: within one second, key changes are read before charter changes, so a
  suspension in the same second as a charter change applies to it, and two charter changes in
  one second cannot follow one another (the second is `charter-not-in-force`); the maker is the
  person of the valid enrolment of the signing key, and every person any enrolment of that key
  names is treated as a maker too, so the check fails safe; counters are capped at 2^32 and
  missing numbers are reported as ranges; a kept checkpoint head that no longer continues says
  why (`signer-suspended` when a later suspension took it back); a person may suspend their own
  admin key from their staff key; a charter that lists another person's staff key as an admin
  key is reported and that key doesn't count; an outward key can't be an admin key.
  The fourth round: key changes, charters and enrolments are read together in time order, so a
  suspended staff key listed as an admin key doesn't count on a charter change (in the same
  second too), and another person's staff key doesn't count as an admin on a charter change
  either; an object given twice is read once; the sole-operator exception is for the sole admin
  only; times before 1970 are refused.
  The fifth round: a suspension by fewer than the threshold (not by the recovery key, not the
  person's own) takes effect only from its own dated time, marks what a backdated start covers
  without taking it back, and cannot leave fewer than the threshold admins unsuspended
  (`would-freeze`); within one second suspensions are read before reinstatements; reinstatements
  are checked again, to a fixed point, once every suspension is known; another person's staff key
  can't sign a checkpoint as an admin; only enrolments the key itself signed name its makers;
  objects nested more than 16 deep or with more than 64 proofs are refused for their form.
  The sixth round replaced the suspension rules with a simpler model: anyone can hit pause; only
  the group can change the past or the rules. Any admin, or the person, can pause a key from its
  dated time on; a backdated pause only marks the window (`marked-suspect-by-pause`); a paused
  key's sign-offs, checkpoints, enrolment signatures and pauses stop counting, but a paused admin
  still votes on charter changes, confirmations and reinstatements, so `would-freeze` is gone.
  Only a suspension confirmed by the threshold or the recovery key takes back what the key signed
  from `compromisedFrom` (enrolment signatures, checkpoints, pauses, reinstatement votes); a
  self-suspension is a pause. Suspensions in one second are read together; reinstatements are
  re-checked to a fixed point. A maker comes only from a valid enrolment, and an approval with no
  maker no longer counts (`maker-unknown`). The two cap refusals now break only their own rule.
  The seventh round: a charter whose threshold is all its admin people and that has no recovery
  key is refused for its form (`no-way-back`), so one lost or stolen key can never stop an
  organisation. What the recovery key does alone (a suspension, a restart) is a recovery act: it
  waits seven days, the admins' threshold can `cancel` it in that time (a new key change), and
  it never reaches back before its own date. On a charter change the old recovery key counts as
  one more admin, never the only one. An enrolment taken back by a later confirmed suspension
  says so, with the date (`taken-back`, `enrolment-taken-back`, `maker-enrolment-taken-back`). A
  charter change is decided once, against the enrolments as first read. Datings not in form set
  the object aside for its form.
- **A sighting that names no contract gives no date (SPEC 9.4 (4) and (5)).** `datedRecords`
  gave a commitment found with no contract address the date and name of the first pinned
  contract on the network, a default contract that rule 5 forbids. It is now refused as
  `no-contract-named` (address `null` in the refusal), even when the network pins only one
  contract; off mainnet with no version named, `version-not-named` is still the reason given.
  A missing and a null address are treated alike. Five new date sets in
  `conformance/pinned-contracts-v1.json` (50 vectors in that file, was 45), appended: the 45
  before them are unchanged. A check with no address still tries every pinned contract.
- **Building an evidence package refuses a contract address that is not 64 lowercase hex
  (SPEC 9.4).** `buildEvidencePackage` now checks `contractAddress` on the record's anchors and
  the inclusion proof's anchor and refuses capitals, `0x`, a wrong length or a non-string with a
  plain message, instead of building a package its own `verify.py` then fails. No address at all
  still builds.
- **verify.py names the contract a ledger anchor's transaction must have called (SPEC 9.2.1 and
  9.4).** The evidence package's `verify.py` carries VeilCore's pinned contracts for mainnet and
  preprod (`_PINNED_CONTRACTS`, the list in the VeilCore repository's `deployments/*.json`). For
  a Midnight anchor on those networks it now asks you to confirm the transaction called that
  version's contract and no other VeilCore contract, listing them. An anchor naming a contract
  not on the list, or an address not in lowercase hex, is a failed check: it dates nothing. With
  no contract named, every pinned main contract is a candidate. Other networks read as before.
  Tests check the list's mainnet main contracts against SPEC 9.2.1; the VeilCore repository's
  tests check the whole list against its deployments files. A record, commitment or vector does
  not change.
- **SPEC 9.2.1: the contracts that publish VeilCore's batch roots.** A pinned list, version 1
  only (VeilCore's mainnet contract), with what a checker reads from each and how a successor
  contract is added as a new row without removing the old one. Editorial (GOVERNANCE.md): no
  record, commitment, proof or vector changes, and no code reads it.
- **Four gaps in the specification closed, where implementations disagreed or the text was
  silent (SPEC 11.8 to 11.12).** No record that was valid before changes its commitment or
  fingerprint: every earlier vector is unchanged and still passes.
  - *Counts in laboratory results are read by value* (11.12): `12.0` and `1.2e1` are the count
    12, `-0` is 0, `12.5` is refused. JavaScript's `JSON.parse` cannot tell `12.0` from `12`, so a
    rule that depended on how a count is written could not be followed in TypeScript. TypeScript
    and Rust already read counts this way; Python refused `12.0`, and wrote a count of `12.0` into
    a field-set slot as "12.0" rather than "12". Both fixed in `conformance/impl.py`.
  - *What a `recordId` looks like* (11.8, used by 11.9 and 11.11): 1 to 128 characters, an ASCII
    letter or digit, then only ASCII letters, digits, `.`, `_`, `:` and `-`. This is what all three
    implementations already accepted.
  - *What white space is* (11.8, used by 11.9 to 11.12): exactly what ECMAScript's
    `String.prototype.trim()` removes, listed by code point, U+FEFF included; U+0085, U+180E and
    U+200B are not. All three implementations already used this set at the ends of one-line text;
    Python's laboratory-result check now names it too, rather than Python's own `strip()`.
  - *"The five below" was six* (11.12): a `numbers` result names a form other than the six call
    forms. Two binding vectors now try a `numbers` result under the viability and the retraction
    forms.
  - Vectors: `conformance/profile-forms-v1.json` (new, from `profile-forms-vectors.mjs`), 41
    records testing record ids and white space in the three profiles, in `vectors.json` as
    `profileForms`; `lab-result-v2.json` gains 26 (184 in all), among them counts written `12.0`,
    `1e1`, `1.2E1`, `-0`, `1.0000000000000001`, `1e9`, `12.5`, `1000000001`, beyond 2^53 and
    `1e400`. Those carry the statement as text (`statementText`), which both runners send exactly
    as written. Section 10's counts brought up to date (it still said 88 laboratory-result
    vectors and left out the document profile's 36).
- **Deal records: settled on chain (SPEC 11.10, draft).** A statement paid in a dollar stablecoin
  on Cardano (USDCx or USDM, at 1:1 under the issuer's signed payout, `rate: "1"`) is settled
  without `received` when the reader finds the payment: valid, 10 blocks deep, its CIP-20 message
  carrying exactly one `vc1:` reference and it is this statement's (SHA-256 over the statement's
  signature and the payout address), and at least what the statement leaves to pay (owed less
  declared tax) to that address. `checkDealRecord(record, { cardano })` takes the reader's own
  lookup (no network code here); without one, such payments are reported as not checked.
  `paymentReference`, `cardanoVerdict`, `toTokenUnits`, `CARDANO_TOKENS`; 19 vectors in
  `conformance/onchain-settle-v1.json` (from `onchain-settle-vectors.mjs`), run by
  `conformance/run.mjs`. Nothing changes for records without such payments.
- **Viability results: "1.000" refused, and a result that replaces its own pair (SPEC 11.12,
  draft).** A `lod` or `count` whose whole part is not 0, followed by a point and exactly 3
  digits ("1.000", "12.500", "1234.567", "1000.000"), is refused: German, French and Spanish write
  the point between thousands, so a reader there takes "1.000 CFU/g" for a thousand and
  "1000.000 CFU/g" for a million. "1", "1000", "1.5" and "0.125" stand ("0.125" because a
  thousands group never starts with 0, and a misreading could only make it look bigger). A pair also
  no longer stands when the after-sample's result itself replaces the before-sample's, or the
  other way round, as the section already said ("a result the verifier holds" includes the two).
  The section no longer says the before-sample "also" recovered none when the after-sample
  recovered something. 9 more vectors (158 in all); Python too.
- **Viability results, fixes from an independent check (SPEC 11.12, draft).** A pair no longer
  stands when either result is replaced or withdrawn by a result the verifier holds
  (`labViabilityPairProblems` takes `afterCode` and `held`); both tests must name the same
  `target`, and a verifier says so when the methods differ, since only then does the pair speak to
  the method. None recovered carries no `count` (a report gives "< LOD", never 0) and some
  recovered may carry one (enrichment and presence/absence tests give none), above 0 when given. "1,000", "1.000,5" and "1 000" are named as refused, and a form
  taking a number from a person refuses them too. The claim section says a claim on the call does
  not show the stage. The standards are cited correctly: USP <71> invalidity is growth in the
  negative control, a failed positive control is a failed growth promotion or method suitability
  test; the before-sample count is ISO 11737-1 bioburden. Holders are told what several result
  files show together. The example pair now uses one method; more vectors (withdrawn and replaced
  pairs, target and method, count signs, exponents and separators). Python too.
- **Laboratory results v2: a `viability` kind (SPEC 11.12, draft).** A laboratory signs a test for
  viable organisms in a sample taken before or after a kill step (a heat treatment, an
  inactivation, a sterilisation): the batch, the stage, the kill step's method and parameters, the
  portion tested, each medium with its incubation time and temperature, the limit of detection,
  whether anything was recovered and how much, and the controls. A run whose positive control did
  not grow, or whose negative control grew, can't be signed. The batch ties to the strain record it
  was made from by proof code only (`strain`), and an after-sample may name the result for its
  before-sample (`before`), which a verifier reads as a pair only under the rules of the section.
  The call and the stage are a new call form, `veilcore/schema/viability/v1`. The section says what
  it does not establish: none recovered is not dead or sterile. `labViabilityPairProblems`; 45 more
  vectors (133 in all); Python too; a new conformance op, `labViabilityPair`.
- **Laboratory results v2: the laboratory's name binding is salted (SPEC 11.12, draft).** The
  binding a laboratory publishes to name itself on a result was SHA-256 over a tag, its key and
  the tested record's proof code. The key is in every result file and the result's code is the
  binding's own subject, so anyone with a list of proof codes could hash each one and see which
  record a laboratory tested, and a registry could do it for all of them. The binding now also
  covers `bindingSalt`, 32 random bytes per result carried in the statement (so the laboratory's
  signature covers it and it travels with the result), and has its own tag. A holder shows the
  salt with the result or beside a claim; without it the binding tests nothing. Bindings of the
  earlier form are not read. Statements without the salt (signed under the earlier text of this
  draft) still check as signed, without a laboratory's name. `labNameBinding`; 12 more
  vectors (88 in all: a salted statement, four salt refusals, four name bindings, three
  refusals); Python too.
- **Laboratory results, version 2 (SPEC 11.12, draft).** A laboratory signs a result bound to the
  record its sample came from: a result statement (the record's proof code, the sample ID, the
  laboratory's accession number, the method and panel with their versions, QC figures, the
  dates, the call, and an optional earlier result it replaces, with a re-test, correction or
  retraction reason) sealed into the signed document record as a file entry, with the call in a
  field set so a holder can prove it on a ledger. Kinds: numbers under a form, pathogen or viroid
  tests, a comparison with another record and a parentage check (both by proof code only, no
  genotype), a sealed DNA mark (shown only in a dispute), and a withdrawal. `labStatementProblems`,
  `labStatementFile`, `labBindingProblems`, `labCallValues` and `dnaMarkSeal`; the five call forms
  in `profiles/fields/`, with the seed-quality form the web application publishes (the `numbers` vectors seal under it, so the vectors need its document); 76 vectors (`conformance/lab-result-v2.json`, computed by
  `lab-result-vectors.mjs` from the section with node:crypto and the canonicaliser only); Python
  too; `--without-lab-results` for implementations that don't offer them. Version 1 results are
  unchanged.
- **Deal records: the same statement twice counts once.** Two statements that say exactly the
  same thing (every field but `at` and `statementId`, so the same period and content) are one
  statement, the first; a reply, payment or confirmation naming either counts for it, and the
  line notes the copy. One message saved twice is read once too: before, it made two lines and
  its amount was counted twice in `open`. A report sent again after a lost answer, signed with
  a new time, no longer doubles what is owed (SPEC 11.10). "The same" is exact: the canonical
  form without `from`, `at` and `statementId`; any other field counts, even one the checker
  doesn't read. `test/fixtures/deal-record-copies.json` is the cross-check.
- **Deal records: the registry's order, and exact payments.** A record's messages are read in
  the order of the registry's `seq` saved beside each one, never the senders' signed times,
  which either side can set; `order` says which was used (an older record without `seq` falls
  back to signed times). A `paid` counts only once the statement is accepted, and settles it
  only when it is the full amount the statement leaves to pay (less the tax it declared), in
  its currency. Anything less is a short payment: `short` says what is still owed, and that
  stays in `open`, even if the short amount is confirmed received.
- **Strain and line records (SPEC 11.9): version 1 is final (3 November 2026).** No field
  changed; records made under the draft check exactly as before.
- **Field sets on records that name their key (SPEC 3.6.1).** `computeRecordFingerprint` takes
  fields with `fieldSchema` and `fieldSetRoot`: the content hash is then the SPEC 4.5
  commitment, so a claims-contract proof about that commitment is about the record. Eight more
  key-bound vectors (two records, two checks, four refusals); Python too. The Rust
  implementation needs the same change before it passes them.
- **Document records (SPEC 11.11, version 1 final on 31 October 2026).** `computeDocumentRecordFingerprint`,
  `documentProblems` and `isDocumentRecord`; `document_record_fingerprint` in Python; 36
  vectors (`conformance/document-v1.json`, from the web application) with
  `--without-document-profile` for implementations that don't check the profile. A document is
  sealed by each file's SHA-256, name and size; the file never is. `veilcore backup` checks a
  document record's form.
- **A document record may carry a field set** (`fieldSchema` and `fieldSetRoot`, both or neither):
  a certificate's numbers, sealed with it so one can be proved later (SPEC 4.5). SPEC 11.11 now
  lists the two fields and the claims a document is offered.
- **SPEC 11.8 says version 1 is final**, as decided on 16 October; the heading still said draft.
- **SPEC 11.8 and 11.9:** agreements are now offered for animal and strain records, each with
  terms of its own (`subject` in the terms).
- **SPEC 9.4: several contracts.** How a verifier checks records when more than one VeilCore
  contract is on a ledger: a pinned list per network (section 9.2.1's rows are its mainnet
  entries); a contract identified only by its pinned address, never by a version or
  `predecessor` field it states; an address is 64 lowercase hex, and any other form is refused,
  not normalised; a record that names a contract is checked only against a transaction that
  calls it; each transaction decoded by the one pinned contract it calls; the same commitment on
  two contracts is two records with two dates, never joined; no default contract, and off
  mainnet a check names its version (one taken from a list entry is defaulted, not named). No
  record, commitment or proof changes. `pinnedContracts`, `contractForTransaction` and
  `datedRecords` take the caller's own list (the package holds none); 45 vectors in
  `conformance/pinned-contracts-v1.json` (from `pinned-contracts-vectors.mjs`), on a made-up
  two-contract fixture, run by `conformance/run.mjs`. Not tested by any vector yet: refusing a
  contract state that matches none of its listed key states, and choosing the decoder by the
  ledger era of a transaction's bytes.

## 0.18.1

- **Deal records:** `handon` and `handon-ask` (handing a license on to a new holder, with the
  licensor's approval) and `handon-off` (the licensor calling one off) are read and checked
  for the right sender. A signed message of a kind
  this version doesn't know is reported as unread, not as a failure, so newer records still
  check with an older tool.

## 0.18.0

- **Deal records (SPEC 11.10, a draft).** `checkDealRecord` and `veilcore deal <file>`: checks
  every signature in a license deal's record (or every deal in a backup), refuses messages from
  the wrong side, and totals what both sides signed as paid and received. Built for showing a
  royalty history to someone else, such as a lender. Says plainly what it cannot show: who
  holds the keys. `verifyEd25519`: the strict Ed25519 check the other verifiers use.

## 0.17.1

- Same code as 0.17.0, which was tagged but never reached npm. Releases are now staged on npm
  from CI with provenance and go live only when a maintainer approves them with 2FA
  (RELEASING.md).

## 0.17.0

- **`veilcore backup <file> [--out <folder>]`.** Opens a VeilCore web app backup file and
  checks every record in it with nothing from VeilCore: recomputes each record's fingerprint
  from the sealed fields the file carries, folds each inclusion proof to its batch root, and
  names the transaction that dates the root (to look up on any explorer; the tool doesn't go
  online). Opens password-locked files (version 4: PBKDF2-SHA256, AES-256-GCM); the password
  comes from `VEILCORE_BACKUP_PASSWORD` or is asked for. Keys in the file are never printed.
  Files saved before 23 October 2026 carry keys only, and it says so.
- **Strain and line records (SPEC 11.9, a draft).** The `strain` profile, for microbial strains,
  cell lines and insect lines: `strainProblems`, `isStrainRecord` and
  `computeStrainRecordFingerprint`; the Python implementation's `strain_record_fingerprint`.
  30 new vectors, copied unchanged from the web application's `strain-v1.json`: five records
  and 25 sets of fields the profile refuses. `veilcore backup` checks a strain record's form.
- 181 conformance vectors in all. TypeScript and Python pass all 181; the Rust implementation
  (veilcore-rs 0.4.0, unchanged) passes 131, leaving both profiles' 50 refusals to this package
  (`--without-animal-profile --without-strain-profile`).

## 0.16.0

Nothing about existing fingerprints changes: every record that verified under 0.15.0
verifies the same way.

- **Records that name their own key (SPEC 3.6.1).** `computeRecordFingerprint` and
  `verifyRecordFingerprint` give and check `sha256/key-bound/v1` fingerprints
  (`H("veilcore:v1:keyrecord", keyBinding, contentHash)`) for records that carry
  `keyBinding`, and the plain content hash for records that don't. `keyMatchesRecord`,
  `identityFromSecret`, `keySaltOf`, `keyBindingOf`, `keyBoundFingerprint` and
  `bindingForSecret` make and compare the pieces. 20 new vectors. Records sealed on
  veilcore.org since 14 October 2026 need this to check.
- **A report paired on a ledger (SPEC 3.7).** `dnaPairBinding` computes
  `H("veilcore:v1:dnapair", reportHash, identity, salt)`. 1 new vector.
- **Animal records (SPEC 11.8, a draft).** The `animal-individual-v1` profile:
  `animalIndividualProblems`, `isAnimalIndividual` and `computeAnimalRecordFingerprint`.
  30 new vectors: five animal records and 25 sets of fields the profile refuses.
- **SPEC 4.5, claims check 8:** a mask over every described slot is refused, and
  `supersedes` is matched beyond `recordId`.
- 151 conformance vectors in all (0.15.0 had 100). The Python implementation passes all
  151; the Rust implementation (veilcore-rs 0.4.0) passes 126, leaving the animal profile's
  25 refusals to this package.
- CI runs the tests and every vector, in TypeScript and Python, on every push and pull
  request.
