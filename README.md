<!-- © 2026 SettleVIA Inc. SPDX-License-Identifier: W3C-20150513 -->

# Agentic Money-Movement Attestation (AMMA)

AMMA is a draft standard of evidence that shows whether a payment or other monetary action met, or failed to meet, the obligations that apply to it. "Agentic" covers any actor that moves money: a person, a business system or an AI agent.

Before an action executes, independent operators evaluate it against machine-readable obligation definitions, such as eligibility rules, amount caps, duplicate-payment checks or a recent proof-of-life check. Each operator issues a signed **Decision Artifact**, a W3C Verifiable Credential that records the verdict, binds it to the exact action, and commits to the full evidence behind it in a Merkle tree. Anyone holding the artifact can later verify it and reconstruct the decision.

AMMA is at version **0.7**, a pre-release draft that supersedes version 0.6. It is intended to become a W3C Community Group report.

## The problem

AI agents, and the platforms they run on, are starting to initiate payments for people and businesses. Each platform checks its own rules in its own way, so a bank, a regulator or an auditor receiving the payment has no common, verifiable record of what was checked, by whom, against which rules, or with what result. The IMF describes the problem and a layered architecture for it in [How Agentic AI Will Reshape Payments](https://www.imf.org/en/publications/imf-notes/issues/2026/04/22/how-agentic-ai-will-reshape-payments-575560) (IMF Note, April 2026).

## What AMMA defines

- **Obligation definitions.** Each obligation is a pure function written in [CEL](https://cel.dev) under a restricted, deterministic profile (no floating point, a closed function set, exact money arithmetic with the `Funds` type, named rounding modes and explicit currency conversion). A method returns a verdict and optional caveats.
- **Traceability.** Every definition records the provisions it gives effect to, the interpretation it implements and the offices that reviewed it, as its authority requires, and every decision copies that trace into its evidence. Approving and reviewing authorities are named publicly; the people behind a review are committed by a salted digest.
- **Exact money at every boundary.** Amounts are written in methods as decimals (`amma.funds("2850.50", "KES")`), checked before a rule is published, and mapped exactly to and from ISO 20022 amounts, minor units, fixed-point decimals and `google.type.Money`. A binary floating-point amount is accepted only when it is exact; nothing is ever rounded silently.
- **Verdicts and caveats.** `MET`, `MET_WITH_CAVEATS`, `NOT_MET` and `UNDETERMINED`. A failure attributable to the action is `NOT_MET`; when no finding can be made, including when a value is beyond one of AMMA's stated structural limits, the result is `UNDETERMINED` with a reason that says why. Caveat codes carry a prefix (`fail:`, `duty:`, `review:`, `info:`) and are confidential unless their definition makes them public, so a caveat that records a suspicion never tips anyone off; a withheld reason shows publicly only as `fail:unspecified`.
- **Decision Artifacts.** Signed Verifiable Credentials with the verdict, reason codes, public caveats, `actionHash`, `requestedAt`, the network configuration's digest and the root of the evidence tree.
- **Evidence trees.** A two-branch Merkle tree of inputs and obligation evaluations, with per-node disclosure classes, so evidence can be released selectively and verified against the root.
- **Party data and party-data evidence.** A party's home operator attests the data its obligations need, including values that rest on outside evidence, such as a proof-of-life or identity check, with a salted commitment to the raw evidence. Attestations can be bound to one action or reused across a batch, and a home operator can attest totals across all of one customer's accounts without revealing them.
- **Network configuration.** Trust lists, code lists, datasets (such as a sanctions list edition or a program cap, named by digest, with no default) and jurisdiction groups (such as a regional bloc), fixed by one digest that every decision records.
- **Quorum.** In a network, each obligation must be decided the same way by two independent operators; a disagreement produces a conflict report rather than a silent choice.
- **Logs.** Every decision is appended to a transparency log (RFC 9162) with receipts and consistency proofs.
- **Protocol.** Evaluation, party data, evidence lookup, audit, identity resolution, discovery and configuration messages, with REST, MCP and A2A bindings.

## Integrating an AI platform

AI systems meet money at three points, and AMMA gives each one an open, checkable interface. Start with the first: it needs no change to how any payment is made.

1. **Explaining decisions (evidence out).** A platform that explains decisions to officials or citizens explains the record that states the decision. In a network that is the Quorum Presentation, verified with `ammaverify presentation --json`; from a standalone operator it is that operator's Decision Artifact, verified with `ammaverify artifact --json`. The platform verifies the record first, then explains only what the verified `finding` records. Six rules keep the explanation faithful to the decision:
   - explain only a verified record, and report one that fails verification as unverifiable, never explain it;
   - in a network, explain the Quorum Presentation's overall verdict, not one operator's Decision Artifact, which is only that operator's finding and may differ from the network's result;
   - cite only the verdict, the reason codes and the public caveat codes the finding records;
   - check the `reliance` the finding reports: a `historical` record, past its `validUntil`, is a past determination, so say so and never present it as current;
   - never re-evaluate, soften or contradict the recorded verdict;
   - translate and simplify freely, but add no findings of your own.
2. **Acting within limits (actions in).** An agent that requests a payment sends an Evaluation Request, with its mandate or delegation chain and the limits a person set, and receives a signed verdict. The messages, and templates for exposing them as Model Context Protocol tools, are in [ammaFunctions-v0.7.json](ammaFunctions-v0.7.json); REST and A2A bindings use the same messages.
3. **Drafting rules (rules in).** A platform that drafts candidate obligations from published regulatory texts writes them as AMMA obligation definitions, then checks each draft with the reference evaluator, `ammav07`, against test cases before experts review it. Only a definition approved by its competent authority becomes operative. [ammaRuleCategories.md](ammaRuleCategories.md) shows ten categories of financial law encoded and tested this way.

AMMA is advisory throughout: it records what was checked and the result, and the platform, the institution and the authority decide what to do with it.

## Conformance levels

| `conformanceLevel` | Operator | Summary |
|---|---|---|
| `standalone` | A single operator, for example a bank checking its own customers' payments | Issues signed Decision Artifacts with full evidence trees and logs them. No trust list or quorum. |
| `networked` | A member of an AMMA network | Everything in `standalone`, plus party data exchange, Quorum Presentations, configuration synchronization and conflict reporting. |

## Key properties

- **Deterministic.** The same inputs always produce the same verdict. Time-dependent checks use the request's own `requestedAt`, not an operator's clock.
- **Verifiable.** Every decision is signed, logged and backed by an evidence tree anyone authorized can recompute.
- **Independent.** In a network, the verdict rests on operators independent of the action's parties.
- **Private.** No personal data in anything broadcast or signed; party identifiers are opaque; low-entropy evidence is committed with a salt.
- **Rail- and identity-agnostic.** Works with mobile money, cards, bank transfers, ISO 20022 and other rails, and any identity scheme.
- **Advisory only.** AMMA records what was checked and the result. How a payment system uses the verdict is its own decision.

## Files

| File | Description |
|---|---|
| [CG-DRAFT-amma-v0.7-20261030.html](CG-DRAFT-amma-v0.7-20261030.html) | The specification (ReSpec). Normative where any file differs. |
| [ammaJsonSchema-v0.7.json](ammaJsonSchema-v0.7.json) | JSON Schema (2020-12) for Decision Artifacts, Quorum Presentations, Party Data Attestations, obligation definitions, network configurations, datasets and code lists. |
| [ammaJsonLD-v0.7.json](ammaJsonLD-v0.7.json) | JSON-LD context for the vocabulary, at the placeholder namespace `https://w3id.org/amma/v0.7`. |
| [amma-v0.7.proto](amma-v0.7.proto) | The CEL types (package `amma.v0_7`), including `Funds`, `Rate`, `Actor`, `Result` and `Caveat`. |
| [ammaFunctions-v0.7.json](ammaFunctions-v0.7.json) | Protocol messages and MCP tool templates. |
| [ammaCodeLists-v0.7.json](ammaCodeLists-v0.7.json) | Default ISO 4217 and ISO 3166-1 code lists. |
| [ammaExamples-v0.7.json](ammaExamples-v0.7.json) | Signed examples and test vectors: a full decision that is MET with caveats, a simple MET decision (`metDecisionExample`) and a NOT_MET decision with a public `fail:` reason (`notMetDecisionExample`), and (Funds library, methods, `appliesWhen`, profile, binding, reference-data, interchange, configuration-selection, replay, key-validity and JCS vectors). Every key in it is a test key. |
| [ammaBuildExamples-v0.7.py](ammaBuildExamples-v0.7.py) | Builds the examples file and validates it against the schema. |
| [ammav07](ammav07) | Reference implementation as an importable Go package (`w3id.org/amma/ammav07`): the CEL profile, Funds library, binding, evaluation, interchange mappings, configuration selection, replay protection and key validity. Safe for concurrent use in a long-running service. |
| [ammaCelCheck-v0.7.go](ammaCelCheck-v0.7.go) | Conformance checker: re-checks every item in the examples through the `ammav07` API, recomputes every `actionHash`, evidence tree hash, party-data-evidence and review-record commitment, checks provenance, checks every signature against its key's validity, and checks the JCS vectors. |
| [ammaverify](ammaverify) | Standalone verifier: a separate Go module (`w3id.org/amma/ammaverify`) with no dependency outside the Go standard library and no CEL evaluator. It verifies every proof and message signature, recomputes every digest, evidence tree and salted commitment, checks log receipts and Quorum Presentation assembly, and checks the JCS vectors, without evaluating any obligation. Usable as a package or as the `ammaverify` command, which also verifies a single Quorum Presentation (`ammaverify presentation`) or Decision Artifact (`ammaverify artifact`) at a reference time. Reference and tampered test records, generated with the examples, are in `ammaverify/testdata`. |
| [go.mod](go.mod), [requirements.txt](requirements.txt) | Exact pins for the Go package's, the checker's and the build script's dependencies. |
| [NOTICE](NOTICE), [LICENSE](LICENSE), [LICENSES](LICENSES), [REUSE.toml](REUSE.toml) | Copyright, trademark and patent notices; the license texts; and the license of every file. |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to send questions and comments. |
| [ammaRuleCategories.md](ammaRuleCategories.md) | Report: ten categories of financial rules encoded as AMMA obligations, with international references. |

## How to verify

Rebuild the examples (Python 3.11 or later):

```sh
python3 -m pip install -r requirements.txt
python3 ammaBuildExamples-v0.7.py ammaExamples-v0.7.json ammaJsonSchema-v0.7.json
```

The build also writes the verifier's test data in `ammaverify/testdata`. It is deterministic, so the rebuilt `ammaExamples-v0.7.json` and test data should be byte-identical to the published ones (`git diff --exit-code`).

Re-check everything in Go (1.22 or later):

```sh
go mod tidy    # records checksums, verified against sum.golang.org, in go.sum
go run ammaCelCheck-v0.7.go amma-v0.7.proto ammaExamples-v0.7.json
```

It prints `1338 checks passed, 0 failed` and exits with status 0. Set `AMMA_VERBOSE=1` to see the rules each profile vector triggers.

Run the package's own tests, which evaluate under two network configurations at once and check resource limits, the replay record and the JCS serializer, with the race detector:

```sh
go test -race ./ammav07/
```

Verify the examples without evaluating anything, using only the Go standard library:

```sh
cd ammaverify
go run ./cmd/ammaverify ../ammaExamples-v0.7.json ../ammaCodeLists-v0.7.json
go test -race ./...
```

It prints `123 checks passed, 0 failed`. The verifier needs no `go mod tidy`, because its module has no dependencies.

Verify one Quorum Presentation, the network's result for an action, or one Decision Artifact, with or without its evidence tree:

```sh
cd ammaverify
go run ./cmd/ammaverify presentation --at 2026-10-12T14:05:00Z testdata/reference/quorum-presentation.json testdata/keys.json
go run ./cmd/ammaverify artifact --at 2026-10-12T14:05:00Z testdata/reference/met-with-caveats.json testdata/keys.json \
    testdata/reference/met-with-caveats.evidence-tree.json
go run ./cmd/ammaverify artifact --json testdata/reference/met-with-caveats.json testdata/keys.json
```

Each prints its checks and `VERIFIED`, or, with `--json`, a report whose `finding` (the verdict, reason codes, public caveat codes, `actionHash` and more) is present only when every check passes. `--at` sets the reference time; it defaults to now. A record verified after its `validUntil` is still authentic but is reported as `HISTORICAL` (`"reliance": "historical"`): a past determination, not a current one. `--require-current` makes such a record fail instead. The reference records include the simple MET decision (`met.json`) and the NOT_MET decision with a public reason (`not-met-public-reason.json`). Every record in `testdata/tampered` fails: a flipped verdict, an altered or removed caveat, a swapped `actionHash`, a wrong issuer, a bad signature, a signature made before the key was valid, an altered evidence tree, and Quorum Presentations with a wrong overall verdict, a home operator counted toward quorum, or an altered artifact.

The test data is written by `ammaBuildExamples-v0.7.py` each time it builds the examples, and the verifier's tests fail if the reference files no longer match the examples file. The changes from version 0.6 are listed in the specification's section *Changes in version 0.7, from version 0.6*.

## Using the Go package in a service

The package keeps no mutable package-level state. An `Engine` holds what never changes for AMMA v0.7; a `Snapshot` holds one network configuration, and every evaluation runs against the snapshot it started with:

```go
file, _ := ammav07.LoadProto("amma-v0.7.proto")   // or generated Go types: ammav07.NewTypes(pb.File_amma_v0_7_proto, protoregistry.GlobalTypes)
types, _ := ammav07.DynamicTypes(file)
engine, _ := ammav07.NewEngine(types, ammav07.Options{CostLimit: 10_000_000})

// Once per network configuration (select it per request with ammav07.SelectConfiguration):
snap, _ := engine.NewSnapshot(ammav07.Configuration{Digest: cfgDigest, MinorUnits: minorUnits, JurisdictionGroups: groups})

// Per obligation; validation is cached by source, so this is cheap after the first call:
method := engine.Method(source, map[string]string{"payment": "Funds", "cap": "Funds"})
payment, err := snap.Bind("Funds", rawPayment)    // input-invalid, or limit-exceeded via ammav07.BindFailure(err)
out := snap.Evaluate(ctx, method, map[string]any{"payment": payment, "cap": cap}, caveatCodes)
```

Generated types must come from the published `amma-v0.7.proto` unchanged; `ammav07.CheckDescriptor(published, generated)` confirms it.

## Test keys

Every private key in the examples and the build script derives from a published seed beginning `AMMA-TEST-ONLY-NOT-FOR-USE-`, and the key identifiers are `test-key-0` and `test-key-1`. Anyone can recompute these keys. They are for testing only: never use or reuse them to sign anything, and never trust them outside these test vectors.

## Status and namespace

AMMA is an individual draft by SettleVIA™ Inc., intended for a W3C Community Group. Version 0.7 supersedes version 0.6. Versions numbered 0.x may change incompatibly. The namespace `https://w3id.org/amma/v0.7` is a placeholder; a `w3.org/ns` namespace will be requested once the Community Group exists.

## License

© 2026 SettleVIA Inc. SettleVIA™ is a trademark of SettleVIA Inc.

The specification and its machine-readable files (the HTML specification, the JSON Schema, the JSON-LD context, the proto, the protocol messages, the code lists, the examples and this README) are available under the [W3C Software and Document Notice and License](https://www.w3.org/Consortium/Legal/2015/copyright-software-and-document) (`W3C-20150513`). The code (`ammav07`, `ammaverify`, the conformance checker and the build script) is available under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0) (`Apache-2.0`). [NOTICE](NOTICE) and [REUSE.toml](REUSE.toml) say which applies to each file.

Aspects of the systems described are patent-pending. No license under any patent is granted except as expressly stated.

SettleVIA will make a royalty-free patent commitment covering claims essential to implementing AMMA, on terms published before a Community Group is chartered.

SettleVIA intends to contribute AMMA to a W3C Community Group; contributions will then be made under the W3C CLA.

## Links

- [How Agentic AI Will Reshape Payments](https://www.imf.org/en/publications/imf-notes/issues/2026/04/22/how-agentic-ai-will-reshape-payments-575560), IMF Note, April 2026
- [Verifiable Credentials Data Model v2.0](https://www.w3.org/TR/vc-data-model-2.0/)
- [Common Expression Language](https://cel.dev)
- [JSON Canonicalization Scheme (RFC 8785)](https://www.rfc-editor.org/rfc/rfc8785)
- [Certificate Transparency v2 (RFC 9162)](https://www.rfc-editor.org/rfc/rfc9162)
- [Model Context Protocol](https://modelcontextprotocol.io/specification)
