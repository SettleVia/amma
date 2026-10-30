// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammaverify

import (
	"fmt"
	"time"
)

// Check is the outcome of one verification step.
type Check struct {
	Name   string `json:"check"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Reliance says how a verified record may be presented at the reference time. A record is "current" from its
// validFrom to its validUntil, the reliance window, during which its verdict is a current determination. After
// validUntil it is "historical": still authentic and verifiable, but only a record of a past determination.
const (
	RelianceCurrent    = "current"
	RelianceHistorical = "historical"
)

// Options sets how a record is verified.
type Options struct {
	// At is the reference time. The zero value means the time of verification.
	At time.Time
	// RequireCurrent makes a record past its validUntil fail verification, for a relying party that must act
	// on a current determination. Without it, such a record verifies as historical.
	RequireCurrent bool
}

func (o Options) at() time.Time {
	if o.At.IsZero() {
		return time.Now().UTC()
	}
	return o.At.UTC()
}

// Finding is what a verified Decision Artifact records: the facts a relying party, or a platform that explains
// decisions to people, may rely on. It is filled in only when every check passes.
//
// In a network, a Decision Artifact is one operator's finding; the network's result is the Quorum Presentation
// (see VerifyPresentation). A standalone operator's artifact is its decision.
type Finding struct {
	Issuer           string   `json:"issuer"`
	ConformanceLevel string   `json:"conformanceLevel,omitempty"`
	OperatorRole     string   `json:"operatorRole,omitempty"`
	Verdict          string   `json:"verdict"`
	ReasonCodes      []string `json:"reasonCodes"`
	PublicCaveats    []string `json:"publicCaveats"`
	ActionHash       string   `json:"actionHash"`
	RequestedAt      string   `json:"requestedAt,omitempty"`
	ConfigDigest     string   `json:"configurationDigest,omitempty"`
	Obligations      []string `json:"obligationsEvaluated"`
	EvidenceTree     bool     `json:"evidenceTreeChecked"`
	ValidFrom        string   `json:"validFrom"`
	ValidUntil       string   `json:"validUntil"`
	CheckedAt        string   `json:"checkedAt"`
	Reliance         string   `json:"reliance"`
}

// Report is the result of verifying one Decision Artifact.
type Report struct {
	Verified bool     `json:"verified"`
	Checks   []Check  `json:"checks"`
	Finding  *Finding `json:"finding,omitempty"`
}

// VerifyDecisionArtifact verifies one Decision Artifact without evaluating any obligation: its type and subject,
// its eddsa-jcs-2022 proof against the issuer's key valid at the time of signing, that it had been issued by
// the reference time and, when the evidence tree is supplied (nodes non-nil), the complete tree against
// rootHash, inputsHash and obligationsHash. The Finding's Reliance says whether the reference time is within
// the artifact's reliance window; with RequireCurrent, a historical artifact fails.
//
// The Finding is set only when Verified is true. A platform that explains decisions should explain only a
// verified record, cite only the verdict, reason codes and public caveat codes it records, present a
// historical record as a past determination, and never re-evaluate or contradict the verdict; a record that
// fails verification is reported as unverifiable, not explained. In a network, it should explain the Quorum
// Presentation rather than one operator's artifact.
func VerifyDecisionArtifact(ks KeySet, artifact map[string]any, nodes []any, opts Options) Report {
	r := Report{}
	add := func(name string, err error) bool {
		c := Check{Name: name, OK: err == nil}
		if err != nil {
			c.Detail = err.Error()
		}
		r.Checks = append(r.Checks, c)
		return err == nil
	}

	types := stringList(artifact["type"])
	isDA := contains(types, "VerifiableCredential") && contains(types, "DecisionArtifact")
	add("is a Decision Artifact (VerifiableCredential, DecisionArtifact)", errIf(!isDA, "type is %v", artifact["type"]))
	subj := asMap(artifact["credentialSubject"])
	add("has a credentialSubject with verdict, actionHash and rootHash",
		errIf(subj == nil || str(subj["verdict"]) == "" || str(subj["actionHash"]) == "" || str(subj["rootHash"]) == "",
			"credentialSubject is incomplete"))

	issuer := str(artifact["issuer"])
	proof := asMap(artifact["proof"])
	vm := str(proof["verificationMethod"])
	add("the proof's verificationMethod belongs to the issuer",
		errIf(issuer == "" || len(vm) <= len(issuer) || vm[:len(issuer)+1] != issuer+"#", "verificationMethod %q, issuer %q", vm, issuer))
	add("the proof verifies against the issuer's key valid when it signed", ks.VerifyProof(artifact))

	if nodes != nil && subj != nil {
		add("the evidence tree recomputes to rootHash, inputsHash and obligationsHash", VerifyEvidenceTree(subj, nodes))
	}
	at := opts.at()
	reliance, err := relianceAt(artifact, at)
	add("issued by the reference time "+at.Format(time.RFC3339), err)
	if opts.RequireCurrent {
		add("within its reliance window (validFrom to validUntil) at the reference time",
			errIf(err == nil && reliance != RelianceCurrent, "validUntil %v has passed", artifact["validUntil"]))
	}

	r.Verified = true
	for _, c := range r.Checks {
		r.Verified = r.Verified && c.OK
	}
	if !r.Verified {
		return r
	}
	f := &Finding{
		Issuer:           issuer,
		ConformanceLevel: str(subj["conformanceLevel"]),
		OperatorRole:     str(subj["operatorRole"]),
		Verdict:          str(subj["verdict"]),
		ReasonCodes:      orEmpty(stringList(subj["reasonCodes"])),
		PublicCaveats:    caveatCodes(subj["caveats"]),
		ActionHash:       str(subj["actionHash"]),
		RequestedAt:      str(subj["requestedAt"]),
		ConfigDigest:     str(subj["configurationDigest"]),
		EvidenceTree:     nodes != nil,
		ValidFrom:        str(artifact["validFrom"]),
		ValidUntil:       str(artifact["validUntil"]),
		CheckedAt:        at.Format(time.RFC3339),
		Reliance:         reliance,
	}
	f.Obligations = []string{}
	for _, e := range asList(subj["obligationsEvaluated"]) {
		em := asMap(e)
		f.Obligations = append(f.Obligations, fmt.Sprintf("%s %s: %s", str(em["obligationType"]), str(em["obligationVersion"]), str(em["obligationVerdict"])))
	}
	r.Finding = f
	return r
}

// AddKeys adds every key in keys, which is either a map of operator id to one JWK or to a list of JWKs, or an
// AMMA operator profile ({"operatorId": ..., "keys": [...]}).
func (ks KeySet) AddKeys(keys map[string]any) error {
	if op := str(keys["operatorId"]); op != "" {
		for _, k := range asList(keys["keys"]) {
			if err := ks.AddJWK(op, asMap(k)); err != nil {
				return err
			}
		}
		return nil
	}
	for op, v := range keys {
		switch x := v.(type) {
		case map[string]any:
			if err := ks.AddJWK(op, x); err != nil {
				return err
			}
		case []any:
			for _, k := range x {
				if err := ks.AddJWK(op, asMap(k)); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("keys for %s are neither a JWK nor a list of JWKs", op)
		}
	}
	return nil
}

// relianceAt returns the record's reliance at t, or an error if t is before its validFrom (the record did not
// yet exist) or its validity window is malformed.
func relianceAt(cred map[string]any, t time.Time) (string, error) {
	from, err := parseTime(cred["validFrom"])
	if err != nil {
		return "", fmt.Errorf("validFrom: %w", err)
	}
	until, err := parseTime(cred["validUntil"])
	if err != nil {
		return "", fmt.Errorf("validUntil: %w", err)
	}
	if until.Before(from) {
		return "", fmt.Errorf("validUntil %v is before validFrom %v", cred["validUntil"], cred["validFrom"])
	}
	if t.Before(from) {
		return "", fmt.Errorf("the reference time is before validFrom %v", cred["validFrom"])
	}
	if t.After(until) {
		return RelianceHistorical, nil
	}
	return RelianceCurrent, nil
}

func caveatCodes(v any) []string {
	out := []string{}
	for _, c := range asList(v) {
		out = append(out, str(asMap(c)["code"]))
	}
	return out
}

func orEmpty(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func errIf(cond bool, format string, args ...any) error {
	if cond {
		return fmt.Errorf(format, args...)
	}
	return nil
}
