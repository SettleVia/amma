<!-- © 2026 SettleVIA Inc. SPDX-License-Identifier: W3C-20150513 -->

# AMMA 0.7 change report

What changed from AMMA 0.6 to 0.7, why it changed, and how the changes were checked. Version 0.7 answers
several rounds of feedback from SettleVIA management on publishing AMMA as an open standard, and fixes a
canonicalization bug found in 0.6.

*Updated 30 October 2026. This report is not part of the repository. The normative summary of these changes
is the specification's appendix "Changes in version 0.7, from version 0.6"
(`CG-DRAFT-amma-v0.7-20261030.html`). Where this report and the specification differ, the specification is
normative.*

## Contents

1. [Summary](#1-summary)
2. [The requests and how each was implemented](#2-the-requests-and-how-each-was-implemented)
3. [Changes committed by SettleVIA management](#3-changes-committed-by-settlevia-management)
4. [Follow-up changes](#4-follow-up-changes)
5. [Changes by file](#5-changes-by-file)
6. [Compatibility with 0.6](#6-compatibility-with-06)
7. [Problems found and fixed along the way](#7-problems-found-and-fixed-along-the-way)
8. [Verification](#8-verification)
9. [Open items for legal review](#9-open-items-for-legal-review)

## 1. Summary

AMMA 0.7 keeps every feature of 0.6: party data, Quorum Presentations and conflict reporting, mandates
and delegation, and the reference evaluator. The CEL profile, the Funds library, input binding and the
CEL types are unchanged. The `.proto` differs from 0.6 only in its comments.

The changes fall into six groups:

- **Canonicalization.** The JCS serializer now follows RFC 8785 exactly. 0.6 escaped U+2028 and
  U+2029, so it could compute a different digest from a strict implementation of the same artifact.
  AMMA documents must now also be strict I-JSON, and new JCS test vectors cover every case.
- **Party-data evidence.** The SIM-swap example and its terminology are replaced by a general
  description of values that rest on outside evidence. `ProviderEvidence` is renamed
  `PartyDataEvidence`. The salted commitment is defined once. The illustrative example is now a
  beneficiary's proof of life.
- **Verification without evaluation.** A new Go module, `ammaverify`, verifies AMMA documents using only
  the Go standard library, with no CEL evaluator. It can also check a single Decision Artifact or Quorum
  Presentation at a reference time, for platforms that explain decisions to people.
- **More examples.** Two more complete, signed decisions: a simple MET and a NOT_MET with a public
  `fail:` reason. The verifier's test records are now generated with the examples.
- **Licensing and notices.** The specification and its machine-readable files, including the verifier's
  test records, are under the W3C Software and Document Notice and License. The code is under Apache 2.0.
  The release adds a `NOTICE` file with the copyright, trademark and patent statements, a copyright and
  license line in every file, and `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md`. SettleVIA's patent and
  Community Group statements replace the CLA statement.
- **Hygiene.** The examples' keys are labeled as test-only and derived from new seeds. "SettleVIA" is
  spelled consistently, and AMMA uses American spelling throughout, including "program" and "license". The README says "Advisory only."

## 2. The requests and how each was implemented

The second round of feedback superseded the first. The table follows the second round's numbering.

| # | Request | What was done | Where |
|---|---|---|---|
| 1 | Draft a royalty-free patent commitment on claims essential to implementing AMMA, to assure public entities. | Drafted for counsel in markdown, with bracketed options and notes. It is not in the repository. | `ammaPatentCommitment-draft.md` (in the Project) |
| 2 | Keep `ammav06`, party data, quorum, and mandates and delegation; don't reduce functionality or usability. | Every feature kept. The evaluator continues as `ammav07`; only its JCS code changed (§7.1). | `ammav07/`, specification |
| 3 | Generalize SIM swap into abstract party-data evidence with a salted commitment. | New sections "Party-data evidence" and "Salted commitments". New terms *evidence source*, *party-data evidence* and *salted commitment*. `ProviderEvidence` renamed `PartyDataEvidence`. SIM swap removed from every file. The new example is a 90-day proof-of-life check. | Specification; schema; JSON-LD; protocol; examples |
| 4 | Add a standalone verifier with no cel-go or `ammav06` dependency, keeping the full build path. | New module `ammaverify` (package and command), standard library only. `ammaCelCheck`, `ammav07` and the build script are unchanged in role. | `ammaverify/` |
| 5 | README says "Advisory only."; leave the `execute-by` duty as is. | Done. | `README.md` |
| 6 | Specification text under the W3C Software and Document License, code under Apache 2.0. What license should the repository have? | The repository has no single license: each file has its own. The specification, its machine-readable files and the verifier's test records are W3C; programs are Apache 2.0. `LICENSE` holds the Apache text so tools detect it; `LICENSES/` holds both texts; `NOTICE` and `REUSE.toml` say which license covers each file. | `LICENSE`, `LICENSES/`, `NOTICE`, `REUSE.toml` |
| 7 | Copyright "© 2026 SettleVIA Inc." as widely as possible, without "all rights reserved". | A copyright line with an SPDX identifier is in every file that allows a comment, and in the comment members of the JSON files that have one. `REUSE.toml` covers the rest. The rendered copyright line in the specification names SettleVIA Inc. and the license. | All files |
| 8 | Add the trademark line; write SettleVIA with a capital VIA everywhere. | "SettleVIA™ is a trademark of SettleVIA Inc." is in `NOTICE`, the README and the specification's copyright line. ™ appears in the editors block and on first use. The GitHub path is now `SettleVIA/amma-spec`. | `NOTICE`, `README.md`, specification |
| 9 | Patent commitment statement. | Included word for word. | Specification status section, `README.md`, `NOTICE` |
| 10 | Community Group and CLA statement. | Included word for word. It replaces "Contributions to the Community Group are made under the W3C CLA". | Specification status section, `README.md`, `NOTICE` |
| 11 | Label the test keys, use the SettleVIA spelling, mark 0.6 as superseded in the README. | Seeds are now `AMMA-TEST-ONLY-NOT-FOR-USE-<operator>`. Key IDs are `test-key-0` and `test-key-1`. Labels are in the build script, the examples' `_comment`, the README and `NOTICE`. The README says 0.7 supersedes 0.6. | Build script, examples, `README.md`, `NOTICE` |
| 12 | Fix `JCS` diverging from RFC 8785 on U+2028 and U+2029, and add a vector. | Fixed by writing the serializer directly rather than post-processing `encoding/json`. 16 JCS test vectors added. The example decision's caveat message contains U+2028 (§7.1). | `ammav07/jcs.go`, build script, examples, specification § Digests and nonces |
| 13 | Add two more signed examples, a simple MET and a NOT_MET with a public `fail:` reason, include them in the test data and reference them. | `metDecisionExample` (KES 2,500.00, MET, no public caveat) and `notMetDecisionExample` (KES 3,000.01, NOT_MET with `fail:exceeds-program-cap`), each with its signed request, attestations, party-data evidence, evidence tree and Decision Artifact. The checker re-derives both in cel-go. Both are verifier test records (`met.json`, `not-met-public-reason.json`) and are referenced in the specification's examples and the README. | Build script, examples, checker, `ammaverify/`, specification, `README.md` |
| — | A change report for 0.7, and an update to `ammaRuleCategories.md`. | This report, plus the specification's Changes appendix. The rule-categories report is re-validated under 0.7 and describes party-data evidence in category 5. | `ammaChanges-v0.7.md` (outside the repository), `ammaRuleCategories.md` |

Two first-round requests were kept even though the second round did not repeat them: the `NOTICE` file
keeps the patent-pending statement and "No license under any patent is granted except as expressly
stated", and every key is labeled as test-only.

## 3. Changes committed by SettleVIA management

These changes were made directly in the repository on 30 October, and were checked and kept.

- **The specification's file name** is now `CG-DRAFT-amma-v0.7-20261030.html`. Its content was unchanged;
  references to it in the README, `NOTICE`, `REUSE.toml`, the proto and both JSON schemas were updated.
- **"Integrating an AI platform"**, a new README section, on three integration points: explaining
  decisions, acting within limits and drafting rules.
- **`ammaverify artifact`**, a command and function (`VerifyDecisionArtifact`) to verify one Decision
  Artifact and report a finding only when every check passes, with reference and tampered test records.
- **`CONTRIBUTING.md`** (no contributions of text or code until the Community Group is chartered; issues
  welcome) and **`CODE_OF_CONDUCT.md`** (the W3C Code of Conduct).
- **README edits:** the statement that 0.7 is unreleased pending legal review was removed, and the
  "Licence" heading became "License". The change report is no longer listed, because it is not part of
  the repository.

## 4. Follow-up changes

These changes were made after reviewing the management changes, on 30 October.

- **Explaining the right record.** In a network, the result that counts is the Quorum Presentation, so a
  platform that explains decisions now explains the verified Quorum Presentation. A standalone operator's
  Decision Artifact is still the record to explain for that operator. New function `VerifyPresentation`
  and command `ammaverify presentation`. An artifact's finding now reports its conformance level and
  operator role, and the command says when it is one operator's finding in a network.
- **Reliance window.** Both commands and functions take a reference time (`--at`, default now). The
  specification says a Decision Artifact past its `validUntil` is still authentic and verifiable, but
  only a historical record of a past determination. A record verified after `validUntil` is therefore
  reported as `historical` rather than rejected. `--require-current` makes it fail instead, for a relying
  party that must act on a current determination. A record verified before its `validFrom` fails. The
  README's guidance for AI platforms now has six rules, including explaining the Quorum Presentation and
  presenting historical records as past determinations.
- **Generated test records.** The build script now writes `ammaverify/testdata` with the examples: the
  reference records are exact copies of objects in the examples, and the tampered ones are generated from
  them. A new verifier test fails if the reference records no longer match the examples file. Three
  tampered Quorum Presentations were added: a wrong overall verdict, a home operator counted toward quorum,
  and an altered artifact.
- **Licenses.** The verifier's test records are copies of artifacts in the examples, so they are now under
  the W3C license like the examples. `REUSE.toml` gives them their own annotation, listed after the code
  annotation so that it takes precedence, and `NOTICE` lists them with the specification files.
- **Spelling.** "programme" is now "program" everywhere, including example labels, identifiers and caveat
  codes (for example `info:approaching-program-cap` and `https://registry.example/amma/types/program-amount-cap`),
  and "licence" is now "license". These are example values, not terms the specification defines. The
  remaining British spellings in prose now use American spelling too: "behavior", "organized", "offense",
  "enrollment" and "labeled".
- **Small fixes.** The README's double space was removed, and the specification's `publishDate` now
  matches the date in its file name, 2026-10-30.

## 5. Changes by file

The 0.6 files are not part of 0.7. The files below are 0.7's.

| File | Change |
|---|---|
| `CG-DRAFT-amma-v0.7-20261030.html` | The specification. Party-data evidence rewritten, with new sections on party-data evidence and salted commitments. New JCS and I-JSON rules in § Data model and § Digests and nonces. Recommended party-data keys and `evidenceSource` values changed in § Labels. The example method's caveat message contains U+2028. New status text, copyright line and editors block. `ammaverify` and its commands described. The two new decisions described in the Examples appendix, with a new example block. Every example block regenerated from the 0.7 examples. A new Changes appendix replaces the 0.6 one. The CAMARA and W3C CLA references are removed, and Apache 2.0 and AMMA 0.6 references added. |
| `ammaJsonSchema-v0.7.json` | `ProviderEvidence` renamed `PartyDataEvidence`, with the same members. Descriptions of `PartyDataAttestation`, `PartyDataItem`, `evidenceDigest` and `evidenceSource` generalized. Copyright and changes in `$comment`. No other structural change. |
| `ammaJsonLD-v0.7.json` | Terms `ProviderEvidence` and `providerEvidence` renamed `PartyDataEvidence` and `partyDataEvidence`. |
| `ammaFunctions-v0.7.json` | `EvidenceLookupResponse.providerEvidence` renamed `partyDataEvidence`. Descriptions generalized. Copyright in `$comment`. |
| `amma-v0.7.proto` | Copyright header and the specification's file name only. The CEL types are unchanged. |
| `ammaCodeLists-v0.7.json` | Copyright in `_comment`. The lists, and therefore their digests, are unchanged. |
| `ammaExamples-v0.7.json` | Rebuilt. The proof-of-life obligation replaces the SIM-swap obligation, with the same number of method, `appliesWhen` and reference-data vectors. New `metDecisionExample` and `notMetDecisionExample`. New `jcsVectors` (16). `partyDataEvidence` replaces `providerEvidence`. The cap caveat has a message with U+2028. "program" spelling. Test keys. Every key-dependent digest and signature changes. |
| `ammaBuildExamples-v0.7.py` | Direct RFC 8785 serializer and strict I-JSON parser. One `commitment()` helper for salted commitments. Proof-of-life example. The two new decisions. JCS vectors. Writes the verifier's test records. Test-key seeds and labels. Copyright header. |
| `ammav07/` | Copied from `ammav06`. `jcs.go` is rewritten: `JCS` writes RFC 8785 directly and returns an error for invalid input; `MustJCS`, `ParseJSON` (strict I-JSON) and `Commitment` are added. New test `TestJCS`. Every other file differs only in its package name and copyright header. |
| `ammaCelCheck-v0.7.go` | Re-derives all three decisions in cel-go (the decision check is now a function applied to each). Checks the JCS vectors and the new decisions' evidence trees and party-data evidence. Uses `Commitment`. Reads `partyDataEvidence`. Marked `//go:build ignore` so that it can sit beside another version's checker; `go run` with the file name still works. |
| `ammaverify/` | New Go module `w3id.org/amma/ammaverify` with no requirements. It verifies Data Integrity proofs and message signatures, `actionHash`, `configurationDigest`, definition, method, dataset and code-list digests, evidence trees and obligation nodes, salted commitments, RFC 9162 receipts and Quorum Presentation assembly, and checks the JCS vectors. `VerifyDecisionArtifact` and `VerifyPresentation`, and the `artifact` and `presentation` commands, verify one record at a reference time. Generated test records in `testdata/`, with tests for reference, tampered, historical and current records and for staleness. |
| `ammaRuleCategories.md` | Re-validated under 0.7. New paragraph on evidence from outside sources, and a proof-of-life example of category 5. Notes on the ETR example's evidence. Copyright header. |
| `README.md` | Version 0.7, superseding 0.6. "Advisory only." Party-data evidence wording. "Integrating an AI platform", with the explanation rules. `ammaverify` and its commands, and how to run them. The new examples. New check counts. Test keys. License, trademark, patent and Community Group statements. |
| `NOTICE`, `LICENSE`, `LICENSES/`, `REUSE.toml`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` | New. |
| `go.mod`, `requirements.txt` | Copyright header only. |

## 6. Compatibility with 0.6

An implementation of 0.6 needs these changes to implement 0.7:

- **Canonical form.** Write strings exactly as RFC 8785 §3.2.2.2 requires: U+2028, U+2029, U+007F and
  the C1 controls are written literally. Sort members by UTF-16 code units. A 0.6 implementation that
  used `encoding/json` computes the wrong digest for any document whose strings contain U+2028 or U+2029.
- **Stricter documents.** Reject, rather than repair, documents with invalid UTF-8, an escaped lone
  surrogate or a repeated member name. Reject numbers written with a fraction or exponent, such as
  `1.0`, even when the value is an integer.
- **Renamed type and members.** `ProviderEvidence` is now `PartyDataEvidence`, in the schema and the
  JSON-LD context. `EvidenceLookupResponse.providerEvidence` is now `partyDataEvidence`.
- **Recommended keys.** The recommended party-data keys for evidence are now `proof-of-life`,
  `identity-verification` and `account-ownership`. These are recommendations. Keys are labels, so a
  network may agree others.
- **Version identifiers.** As with every version, the namespace is `https://w3id.org/amma/v0.7`, the
  proto package is `amma.v0_7` and the Go package is `ammav07`.

Nothing changes in methods: an obligation definition written for 0.6 validates and evaluates the same
way under 0.7, apart from its version identifiers. The "program" spelling changes only example values.

## 7. Problems found and fixed along the way

### 7.1 JCS (request 12)

Go's `encoding/json` always escapes U+2028 and U+2029, even with `SetEscapeHTML(false)`. 0.6's
`ammav06.JCS` used it. Two further divergences from RFC 8785 were found and fixed at the same time:

- `encoding/json` silently replaces invalid UTF-8 with U+FFFD, where RFC 8785 requires an error.
- `json.Number` values are passed through unchanged: `1.50` stays `1.50` instead of being rejected or
  canonicalized.

One correction to the original report: the 0.6 examples were built in Python and re-checked in Go, which
are independent implementations, and the Python serializer was already correct for U+2028. The checker
missed the bug only because no example contained the affected characters. To confirm the fix, the 0.6
serializer was swapped back into `ammav07` and run against the 0.7 examples: the checker fails on the
example decision's evidence tree. With the new serializer, it passes.

### 7.2 Copyright notice

ReSpec adds its own copyright notice to unofficial drafts unless one is set. 0.6 did not set one, so it
rendered with ReSpec's default notice, which names a different license from the one the status section
states. 0.7 sets its own notice.

### 7.3 Stale examples in the specification

In the 0.6 specification, the examples of a request beyond a structural limit and its Quorum
Presentation had digests that did not match `ammaExamples-v0.6.json`. All example blocks in the 0.7
specification are regenerated from the 0.7 examples file, and a check confirms that each matches.

### 7.4 Signature checking

The 0.6 checker checked that every signature was made while its key was valid, but did not verify the
signatures cryptographically; only the Python build script did. `ammaverify` now verifies every
signature in Go as well.

### 7.5 Explaining a single operator's artifact

The first version of `ammaverify artifact` would report an operator's Decision Artifact as verified
without saying it was one operator's finding in a network, and would report an expired artifact as
verified without saying it was historical. Both are fixed (§4).

## 8. Verification

Every check below was run on a clean rebuild of the 0.7 files on 30 October.

| Check | Result |
|---|---|
| Rebuild the examples and test records twice | Byte-identical |
| Schema validation in the build script (data model and protocol messages), including the new decisions | Passes |
| `go run ammaCelCheck-v0.7.go amma-v0.7.proto ammaExamples-v0.7.json` | 1338 checks passed, 0 failed (0.6: 923) |
| The checker on deliberately altered copies of the new decisions | Fails, as it should |
| `go test -race ./ammav07/` | Passes, including `TestJCS` |
| `go run ./cmd/ammaverify ../ammaExamples-v0.7.json ../ammaCodeLists-v0.7.json` | 123 checks passed, 0 failed |
| `go test -race ./...` in `ammaverify/` | Passes: reference, tampered, historical and current records, presentations, staleness, tamper tests, and no requirements |
| `ammaverify` dependency list | Standard library only |
| The 0.6 JCS serializer swapped in | Fails on the example decision, as it should |
| Specification example blocks against the examples file | All 20 JSON blocks match |
| Specification internal links, term references and element nesting | All resolve and balance |
| `ammaRuleCategories.md`: 11 definitions against the 0.7 schema; methods, `appliesWhen` conditions, `methodDigest`s and interpretation digests under `ammav07` | All pass |
| Search of every 0.7 file for SIM swap, CAMARA, telecom signal terms, "programme" and "licence" | None found |

The specification was not rendered with ReSpec, because the build environment cannot reach w3.org.
Render it once before review to confirm the copyright notice and references.

## 9. Open items for legal review

1. **Patent commitment scope.** Party data, Quorum Presentations and mandates stay in the normative
   specification. A commitment on essential claims therefore makes any SettleVIA claims essential to
   them royalty-free. The draft explains this and the options.
2. **Version scope of the commitment.** Either every version SettleVIA publishes, or 0.7 only.
3. **W3C license version.** 0.7 uses the 2015 text of the W3C Software and Document Notice and License
   (SPDX `W3C-20150513`). The 2023 version has the same terms and differs in how it identifies the
   copyright holder, but it has no SPDX identifier, and its exact text could not be retrieved here.
4. **License for the machine-readable files.** The schema, JSON-LD context, proto, code lists,
   protocol messages, examples and verifier test records are under the W3C license, as part of the
   specification. The proto could instead be treated as code.
5. **Apache 2.0 patent grant.** Apache 2.0 includes a patent license for claims the published code
   necessarily infringes. Counsel should confirm this is acceptable for `ammav07` and `ammaverify`.
6. **Earlier disclosure.** An earlier draft and version 0.5 were shared with the ITU. Counsel should
   know what was shared, when and on what terms.
7. **Recommended keys.** The device-location and number-verification keys were removed along with
   SIM swap, because they are telecom signals. They can be restored if that is not a concern.
8. **"CG-DRAFT" file name.** The file name anticipates the Community Group, while the content still
   describes an unofficial draft for a group being formed. That is accurate while the repository is
   private. When the group is chartered, the ReSpec configuration should change to a Community Group draft
   (`specStatus: "CG-DRAFT"` and the group's short name), and the status text with it.
