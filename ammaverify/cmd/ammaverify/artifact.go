// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"w3id.org/amma/ammaverify"
)

const artifactUsage = `usage: ammaverify artifact [--json] [--at TIME] [--require-current] ARTIFACT.json KEYS.json [EVIDENCE-TREE.json]
       ammaverify presentation [--json] [--at TIME] [--require-current] PRESENTATION.json KEYS.json

Verifies one Decision Artifact, or one Quorum Presentation, without evaluating any obligation.

  ARTIFACT.json       a Decision Artifact (a Verifiable Credential)
  PRESENTATION.json   a Quorum Presentation (a Verifiable Presentation): the network's result for one action
  KEYS.json           the issuers' keys: {operatorId: JWK}, {operatorId: [JWK, ...]} or an operator profile
  EVIDENCE-TREE.json  optional: the artifact's evidence tree nodes (a JSON array), to recompute rootHash

  --json              print the report as JSON (for programs, such as an AI platform that explains decisions)
  --at TIME           the reference time, as an RFC 3339 UTC time such as 2026-10-12T14:05:00Z (default: now)
  --require-current   fail a record whose reliance window (validFrom to validUntil) has ended at TIME;
                      without it, such a record verifies as a historical record of a past determination

In a network, explain the Quorum Presentation: a Decision Artifact is one operator's finding.

Exit status 0 means the record verified; 1 means it did not; 2 means the input could not be read.`

// runVerify implements "ammaverify artifact" and "ammaverify presentation" and returns the exit status.
func runVerify(kind string, args []string) int {
	asJSON := false
	opts := ammaverify.Options{}
	var files []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--json":
			asJSON = true
		case a == "--require-current":
			opts.RequireCurrent = true
		case a == "--at" || strings.HasPrefix(a, "--at="):
			v := strings.TrimPrefix(a, "--at=")
			if a == "--at" {
				if i+1 >= len(args) {
					fmt.Fprintln(os.Stderr, artifactUsage)
					return 2
				}
				i++
				v = args[i]
			}
			t, err := time.Parse(time.RFC3339, v)
			if err != nil || !strings.HasSuffix(v, "Z") {
				fmt.Fprintln(os.Stderr, "--at: not an RFC 3339 UTC time:", v)
				return 2
			}
			opts.At = t
		case a == "-h" || a == "--help":
			fmt.Println(artifactUsage)
			return 0
		default:
			files = append(files, a)
		}
	}
	max := 3
	if kind == "presentation" {
		max = 2
	}
	if len(files) < 2 || len(files) > max {
		fmt.Fprintln(os.Stderr, artifactUsage)
		return 2
	}
	read := func(path string) (any, bool) {
		b, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return nil, false
		}
		v, err := ammaverify.ParseJSON(b)
		if err != nil {
			fmt.Fprintln(os.Stderr, path+":", err)
			return nil, false
		}
		return v, true
	}
	doc, ok := read(files[0])
	if !ok {
		return 2
	}
	keys, ok := read(files[1])
	if !ok {
		return 2
	}
	ks := ammaverify.KeySet{}
	if err := ks.AddKeys(m(keys)); err != nil {
		fmt.Fprintln(os.Stderr, files[1]+":", err)
		return 2
	}

	var verified bool
	var checks []ammaverify.Check
	var report any
	var summary []string
	if kind == "presentation" {
		r := ammaverify.VerifyPresentation(ks, m(doc), opts)
		verified, checks, report = r.Verified, r.Checks, r
		if f := r.Finding; f != nil {
			s := fmt.Sprintf("VERIFIED  The network's result is %s", f.OverallVerdict)
			if len(f.ReasonCodes) > 0 {
				s += fmt.Sprintf(" with reason codes %v", f.ReasonCodes)
			}
			if len(f.PublicCaveats) > 0 {
				s += fmt.Sprintf(" with public caveats %v", f.PublicCaveats)
			}
			summary = append(summary, s+".")
			summary = append(summary, reliance(f.Reliance, f.ValidUntil, f.CheckedAt))
		}
	} else {
		var nodes []any
		if len(files) == 3 {
			tree, ok := read(files[2])
			if !ok {
				return 2
			}
			if nodes = l(tree); nodes == nil {
				fmt.Fprintln(os.Stderr, files[2]+": the evidence tree must be a JSON array of nodes")
				return 2
			}
		}
		r := ammaverify.VerifyDecisionArtifact(ks, m(doc), nodes, opts)
		verified, checks, report = r.Verified, r.Checks, r
		if f := r.Finding; f != nil {
			s := fmt.Sprintf("VERIFIED  %s recorded %s", f.Issuer, f.Verdict)
			if len(f.ReasonCodes) > 0 {
				s += fmt.Sprintf(" with reason codes %v", f.ReasonCodes)
			}
			if len(f.PublicCaveats) > 0 {
				s += fmt.Sprintf(" with public caveats %v", f.PublicCaveats)
			}
			summary = append(summary, s+".")
			summary = append(summary, reliance(f.Reliance, f.ValidUntil, f.CheckedAt))
			if f.ConformanceLevel == "networked" {
				summary = append(summary, "This is one operator's finding in a network; the network's result is the Quorum Presentation.")
			}
			if !f.EvidenceTree {
				summary = append(summary, "The evidence tree was not supplied, so rootHash was not recomputed.")
			}
		}
	}

	if asJSON {
		out, _ := json.MarshalIndent(report, "", "  ")
		fmt.Println(string(out))
	} else {
		for _, c := range checks {
			mark := "PASS"
			if !c.OK {
				mark = "FAIL"
			}
			if c.Detail != "" {
				fmt.Printf("%s  %s: %s\n", mark, c.Name, c.Detail)
			} else {
				fmt.Printf("%s  %s\n", mark, c.Name)
			}
		}
		fmt.Println()
		switch {
		case verified:
			fmt.Println(strings.Join(summary, "\n"))
		case onlyNotCurrent(checks):
			fmt.Println("NOT CURRENT  The record is authentic, but its reliance window has ended; do not treat its verdict as a current determination.")
		default:
			fmt.Println("NOT VERIFIED  Report this record as unverifiable; do not rely on or explain its verdict.")
		}
	}
	if !verified {
		return 1
	}
	return 0
}

// onlyNotCurrent reports whether the only failed check is the reliance window required by --require-current.
func onlyNotCurrent(checks []ammaverify.Check) bool {
	failed := 0
	window := false
	for _, c := range checks {
		if !c.OK {
			failed++
			window = window || strings.HasPrefix(c.Name, "within its reliance window")
		}
	}
	return failed == 1 && window
}

func reliance(r, until, at string) string {
	if r == ammaverify.RelianceHistorical {
		return fmt.Sprintf("HISTORICAL  Its reliance window ended at %s, before %s: present it as a past determination, not a current one.", until, at)
	}
	return fmt.Sprintf("CURRENT  It is within its reliance window at %s (until %s).", at, until)
}
