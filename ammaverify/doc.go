// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

// Package ammaverify verifies AMMA v0.7 documents without evaluating any obligation.
//
// It depends only on the Go standard library: it has no CEL evaluator and does not import the reference
// evaluator package ammav07. A verifier, auditor or relying party can use it to check what operators signed
// and committed to, without trusting any operator:
//
//   - eddsa-jcs-2022 Data Integrity proofs and message signatures, each made while its key was valid;
//   - actionHash, configurationDigest, definitionDigest, methodDigest and dataset and code-list digests;
//   - every evidence tree node hash, the tree's shape, and a Decision Artifact's rootHash, inputsHash,
//     obligationsHash and obligation nodes;
//   - salted commitments: evidenceDigest against released party-data evidence, and reviewRecordDigest
//     against released review records;
//   - RFC 9162 log receipts: the signed tree head and the inclusion proof;
//   - the assembly of a Quorum Presentation from the verdicts its artifacts record.
//
// VerifyDecisionArtifact verifies one Decision Artifact, and its evidence tree when supplied, and returns a
// Report whose Finding (issuer, verdict, reason codes, public caveat codes, actionHash) is set only when every
// check passes. VerifyPresentation does the same for a Quorum Presentation, the network's result for an
// action. Both take a reference time: a record past its validUntil is still authentic but only historical, and
// fails if a current record is required. The ammaverify command exposes them as "ammaverify artifact" and
// "ammaverify presentation", with --json output for programs.
//
// Re-running obligations, and so confirming that a verdict is the one the method produces, needs an
// evaluator of the AMMA CEL profile, such as ammav07; ammaverify confirms everything else.
//
// JCS here is the same strict RFC 8785 serializer as in ammav07, kept as a separate copy so that this
// package stays free of dependencies.
package ammaverify
