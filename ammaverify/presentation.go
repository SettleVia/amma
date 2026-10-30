// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammaverify

import (
	"fmt"
	"time"
)

// PresentationFinding is what a verified Quorum Presentation records: the network's result for one action.
// It is filled in only when every check passes.
type PresentationFinding struct {
	Holder         string   `json:"holder"`
	OverallVerdict string   `json:"overallVerdict"`
	ReasonCodes    []string `json:"reasonCodes"`
	PublicCaveats  []string `json:"publicCaveats"`
	ActionHash     string   `json:"actionHash"`
	CorrelationID  string   `json:"correlationId"`
	ConfigDigest   string   `json:"configurationDigest"`
	AssembledAt    string   `json:"assembledAt,omitempty"`
	Coverage       []string `json:"coverage"`
	Operators      []string `json:"operators"`
	ValidUntil     string   `json:"validUntil"`
	CheckedAt      string   `json:"checkedAt"`
	Reliance       string   `json:"reliance"`
}

// PresentationReport is the result of verifying one Quorum Presentation.
type PresentationReport struct {
	Verified bool                 `json:"verified"`
	Checks   []Check              `json:"checks"`
	Finding  *PresentationFinding `json:"finding,omitempty"`
}

// VerifyPresentation verifies one Quorum Presentation without evaluating any obligation: its type, every
// embedded artifact's proof, and its assembly from the verdicts those artifacts record
// (VerifyQuorumPresentation); and that every embedded artifact had been issued by the reference time. The
// presentation's reliance window ends at the earliest validUntil of its artifacts; with RequireCurrent, a
// presentation past it fails.
//
// In a network, this is the record a platform that explains decisions should explain: its overall verdict is
// the network's result, which one operator's artifact may not match.
func VerifyPresentation(ks KeySet, qp map[string]any, opts Options) PresentationReport {
	r := PresentationReport{}
	add := func(name string, err error) {
		c := Check{Name: name, OK: err == nil}
		if err != nil {
			c.Detail = err.Error()
		}
		r.Checks = append(r.Checks, c)
	}
	types := stringList(qp["type"])
	add("is a Quorum Presentation (VerifiablePresentation, QuorumPresentation)",
		errIf(!contains(types, "VerifiablePresentation") || !contains(types, "QuorumPresentation"), "type is %v", qp["type"]))
	arts := asList(qp["verifiableCredential"])
	add("carries at least one Decision Artifact", errIf(len(arts) == 0, "no artifacts"))
	add("every artifact's proof verifies, and the presentation was assembled correctly from them",
		ks.VerifyQuorumPresentation(qp))

	at := opts.at()
	reliance := RelianceCurrent
	var earliest time.Time
	var issuedErr error
	for _, a := range arts {
		am := asMap(a)
		rl, err := relianceAt(am, at)
		if err != nil && issuedErr == nil {
			issuedErr = fmt.Errorf("artifact %v: %w", am["id"], err)
		}
		if rl == RelianceHistorical {
			reliance = RelianceHistorical
		}
		if u, err := parseTime(am["validUntil"]); err == nil && (earliest.IsZero() || u.Before(earliest)) {
			earliest = u
		}
	}
	add("every artifact was issued by the reference time "+at.Format(time.RFC3339), issuedErr)
	if opts.RequireCurrent {
		add("within its reliance window (to the earliest validUntil of its artifacts) at the reference time",
			errIf(issuedErr == nil && reliance != RelianceCurrent, "validUntil %s has passed", earliest.Format(time.RFC3339)))
	}

	r.Verified = true
	for _, c := range r.Checks {
		r.Verified = r.Verified && c.OK
	}
	if !r.Verified {
		return r
	}
	f := &PresentationFinding{
		Holder:         str(qp["holder"]),
		OverallVerdict: str(qp["overallVerdict"]),
		ReasonCodes:    orEmpty(stringList(qp["reasonCodes"])),
		PublicCaveats:  caveatCodes(qp["caveats"]),
		ActionHash:     str(qp["actionHash"]),
		CorrelationID:  str(qp["correlationId"]),
		ConfigDigest:   str(qp["configurationDigest"]),
		AssembledAt:    str(qp["assembledAt"]),
		Coverage:       []string{},
		Operators:      []string{},
		ValidUntil:     earliest.Format(time.RFC3339),
		CheckedAt:      at.Format(time.RFC3339),
		Reliance:       reliance,
	}
	for _, c := range asList(qp["coverage"]) {
		cm := asMap(c)
		f.Coverage = append(f.Coverage, fmt.Sprintf("%s: %s by %v", str(cm["obligationType"]), str(cm["obligationVerdict"]), stringList(cm["operators"])))
	}
	for _, a := range arts {
		f.Operators = append(f.Operators, str(asMap(a)["issuer"]))
	}
	r.Finding = f
	return r
}
