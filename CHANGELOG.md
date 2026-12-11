# Changelog

Versions before 0.16.0 are described in their commit messages and on npm.

## 0.19.1

- **Contract version 2 is on the pinned lists (SPEC 9.2.1, and `verify.py`).** VeilCore's
  version 2 contracts went on Midnight mainnet on 25 November 2026, deployed for testing by
  VeilCore and not yet independently reviewed; not for your records. SPEC 9.2.1 gains a row for
  v2's main contract (`2f3392b6…7406`), with that status and where its batch root sits (the same
  place as v1's), and `verify.py`'s mainnet list gains v2 main and v2 claims (`f5bc670d…f1dc`),
  copied from `deployments/mainnet.json` in the VeilCore repository. An evidence package whose
  anchor names v2 now asks you to confirm the transaction called v2, instead of failing. A v1
  anchor reads as before, with v2 listed among the contracts it must not also have called.
  Preprod's list is unchanged. A record, commitment or vector does not change. Version 1 stays
  the contract VeilCore's public site uses.
- **verify.py: v2's status can't be missed on a printout.** When an anchor names v2, or names
  no contract so could be on v2, the status line is marked `[note]` (a new marker; v1 output
  never has one), followed by v2's key state in the VeilCore site's words, as of this release:
  "Who can change that contract, as of this release: one key, not yet handed to the committee.
  This file does not read the contract's state, so check it on chain." The RESULT line ends
  "(contract version 2: for testing, not for your records)", or "(if contract version 2: …)"
  when no contract is named, whether the checks passed or failed. Output for a v1 anchor is
  byte for byte as before, apart from the longer contract list.
- **SPEC 9.4, editorial:** it said section 9.2.1's rows are the mainnet entries of its pinned
  list. They are the mainnet main contracts, the ones that publish batch roots; the list also
  holds the claims contracts, which have no row in 9.2.1. No rows added.
- **package.json:** `engines` says Node 20 or later, as the README does, so npm warns on an
  older Node. Keywords add `midnight`, `animal-genetics` and `microbial`: the chain VeilCore
  dates on, and the animal (SPEC 11.8) and strain and line (SPEC 11.9) profiles. No code changes.
- **README: one count for the vectors.** It still said 181 (121 in the main set). In
  0.19.0 there are 746: 129 in the main set (100 for the record format, one for the report
  pairing and 28 for records that name their own key), 137 for the profiles, 184 for laboratory results, 50 for several
  contracts, 19 for settlement on chain and 227 for named sign-offs; and what each
  implementation runs (TypeScript 519, Python 450, Rust 388 over the runner and the 50 contract
  vectors in its own tests). Counted on 10 December 2026 from the 0.19.0 package on npm.
- **SPEC (status and section 10), INTEGRATING.md, RELEASING.md: the same count everywhere.**
  They still said 121 vectors and twenty for records that name their own key; there are 129
  (100 for the record format, one for the report pairing and 28 for records that name their
  own key: 2 keys, 6 records, 11 checks and 9 refusals), as the README already says. Counted
  from `conformance/vectors.json`. No code changes.
- **SPEC 9.4, editorial:** "licences" spelled "licenses", as everywhere else in the text.
- **INTEGRATING.md:** the sample's anchor names a placeholder network with a note ("mainnet" for
  dates that count, a test network's name while trying it), not `undeployed`, which means never
  anchored. The VeilCore site's copy already reads this way.

## 0.19.0

- **Registry lookups no longer put the record in the address.** A host logs each request's
  address beside the caller's IP address (VeilCore's registry host keeps that log 90 days), so
  `verifyAgainstRegistry` (`/verify/<id>`, `/lineage/ancestors/<commitment>`) and
  `resolveRecord` (`/records/<id>`) now send the lookup in the body of `POST <registry>/call`,
  as the VeilCore site does, with the site's rules: the old address is used only when `/call`
  answers 404, 405 or 501 without the `X-VeilCore-Via-Body` header (a registry with no `/call`;
  the site checks 404 alone because it only asks VeilCore's registry, which marks every answer),
  and that registry is then asked by address for ten minutes; a 429, 413, 502, any other answer or a
  network error is returned as it is and never re-sent by address. Only lookups on the
  registry's own `/call` list are sent there, and an identifier it would refuse (a `/` or `\`
  in it, `.` or `..`) is looked up by address as before. The functions, their arguments and
  their results are unchanged; `fetch` only, in Node and browsers; no new dependency. A
  registry without `/call` sees one extra request. One that answers `POST /call` with
  something else (a 403, or in a browser a 404 without CORS headers) now gets a failed lookup
  where it got an answer. No record, commitment or vector changes.
- **SPEC 11.13, a draft: named sign-offs.** How an organisation records which of its people
  made, reviewed, approved, sent back, read, corrected or removed a record, meant to let its
  records be used under good-practice documentation rules (EU GACP Rev. 1, EU GMP Annex 11, 21 CFR Part 11
  as a reference). W3C credentials with `eddsa-jcs-2022`; no new record format, profile or
  contract. What the draft now says:
  - A charter names the admins, a threshold counted by person, and a recovery key kept offline.
    One whose threshold is all its admin people, with no recovery key, is refused
    (`no-way-back`), so one lost or stolen key can never stop an organisation. An outward key
    (a lab or website key) names the organisation and has no power over the charter.
  - Each person's key is enrolled under a fixed person id; a key is one person's.
  - Any admin, or the person themselves, can hit pause; only the group can change the past or
    the rules. A pause applies at once and from then on only, and never removes an admin's
    vote. Only a suspension the admins' threshold confirms takes back what a key signed, from a
    past date if it says so. Reinstating takes the threshold, and a reinstatement holds only while
    it has that many votes as the history stands: it falls if a confirmed suspension takes back a
    vote it counted, or if a key it counted turns out to be another person's staff key, and it can
    stand again if losing another reinstatement gives a vote back.
  - One rule for the order of reading: each decision (whether a suspension is confirmed, whether a
    charter change, a cancel or a recovery act holds) is made once, when read, on the history as
    the report would show it if the history ended there; everything else is judged in time order
    with every decision, so each decision matches the history as it stood when it was made.
  - The recovery key never acts at once. What it does without the threshold (a suspension, a
    restart, the vote a charter change lacks) waits seven days. It is void if the admins cancel
    it, lift it or replace the recovery key, or if an admin it neither names nor signed with a
    key that still has its vote does work in that week that the verifier holds, as the history
    stands when the wait ends: a confirmation read later does not revive work the act was decided
    without, and honest admins can still reinstate the key it suspended. It never reaches
    back before its own date. A history that ends inside the wait shows the act as
    `recovery-pending`. Said plainly in the draft: a stolen recovery key alone needs every admin
    but one to be quiet for a week, nobody in a one-person organisation; with one admin key it
    can remove the other admin of a two-person organisation while they work. Guard it as all
    the admin keys together, offline. Any working key, admin or staff, of an admin it neither
    names nor signed with a key that still has its vote, stolen or not, stalls recovery, and only a confirmed suspension stops a key's votes.
    When a key is stolen: where enough admins remain, confirm the suspension from when the key
    was stolen (`compromisedFrom`); in two-of-two, pause every key of that person, then replace the charter.
  - The maker of a record is the person the signing key is validly enrolled to; they cannot
    approve it, and an approval with no maker does not count. Taken-back enrolments, and a key
    re-enrolled to someone else, are shown.
  - Dates lead with the timestamp authority's time and always show the gap from the device
    clock; checkpoints and the head an auditor keeps; exactly what a verifier reports.
  Vectors: `conformance/signoffs-v1.json` (227: 6 name commitments, 5 objects, 74 refusals,
  142 histories), made from the text by `conformance/signoffs-vectors.mjs` with `node:crypto`
  alone, the reports written out by hand; a test checks the file is what the generator makes
  and that its signatures check on their own. No implementation in this package offers
  sign-offs yet; the VeilCore web application runs the vectors. Revised fourteen times on
  4 and 5 December after independent reviews; each case they found is now a vector with the result
  the text gives. That is not a proof that no other way exists, and section 11.13.10 says
  plainly that two person ids are not shown to be two people.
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
  implementation needs the same change before it passes them. **The output changes for such
  fields:** 0.18.1 returned the plain JSON digest for them, which was wrong; this is the value the
  VeilCore web application uses, under the algorithm name `sha256/fields/v1`. Giving only one of
  `fieldSchema` and `fieldSetRoot` now throws.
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
