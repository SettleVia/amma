// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

// Package ammav07 is the reference implementation of the AMMA v0.7 CEL profile (informative): the Funds
// library, static validation of methods, input binding, evaluation and the mapping of results to verdicts,
// the interchange mappings, and the rules a long-running operator applies (configuration selection,
// replay protection and key validity).
//
// It is built for services that run indefinitely and evaluate concurrently:
//
//   - An Engine holds what never changes for an AMMA version: the protobuf types and the checking
//     environments. It caches validated expressions by a digest of their source and declarations, which is
//     safe because static validation does not depend on the network configuration. An Engine is safe for
//     concurrent use.
//   - A Snapshot holds what an evaluation reads from the effective network configuration: the currency
//     list's minor units and the jurisdiction groups. A Snapshot never changes after it is made; an
//     evaluation runs entirely against the Snapshot it started with, so a configuration update never affects
//     an evaluation in progress. Snapshots are safe for concurrent use, and each caches its compiled programs.
//   - Nothing in the package is a mutable package-level variable: its package-level values (regular
//     expressions, constants and lookup tables) are only read after initialization.
//
// The package works with either dynamic messages built from the published amma-v0.7.proto (DynamicTypes,
// as the conformance checker does) or Go types generated from that file (NewTypes with
// protoregistry.GlobalTypes). Either way, CheckDescriptor confirms that the descriptor in use is the
// published one.
package ammav07
