// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammaverify

import (
	"os"
	"strings"
	"testing"
)

func examples(t *testing.T) (map[string]any, KeySet) {
	t.Helper()
	b, err := os.ReadFile("../ammaExamples-v0.7.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := ParseJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	ex := v.(map[string]any)
	ks := KeySet{}
	for op, jwk := range ex["keys"].(map[string]any) {
		if err := ks.AddJWK(op, jwk.(map[string]any)); err != nil {
			t.Fatal(err)
		}
	}
	return ex, ks
}

// clone returns a deep copy, so that a test can tamper with it.
func clone(v any) any {
	b := MustJCS(v)
	c, _ := ParseJSON(b)
	return c
}

func TestTampering(t *testing.T) {
	ex, ks := examples(t)
	da := ex["decisionArtifact"].(map[string]any)
	if err := ks.VerifyProof(da); err != nil {
		t.Fatalf("untouched artifact: %v", err)
	}

	// A public caveat message whose U+2028 was replaced by a space: the proof no longer verifies.
	bad := clone(da).(map[string]any)
	cv := bad["credentialSubject"].(map[string]any)["caveats"].([]any)[0].(map[string]any)
	if !strings.Contains(cv["message"].(string), " ") {
		t.Fatal("the example caveat message should contain U+2028")
	}
	cv["message"] = strings.ReplaceAll(cv["message"].(string), " ", " ")
	if ks.VerifyProof(bad) == nil {
		t.Error("a changed caveat message still verifies")
	}

	// A signature checked against a time when the key was not yet valid.
	early := clone(da).(map[string]any)
	early["proof"].(map[string]any)["created"] = "2025-06-01T00:00:00Z"
	if ks.VerifyProof(early) == nil {
		t.Error("a proof dated before its key's validFrom verifies")
	}

	// An evidence leaf whose content changed.
	nodes := clone(ex["evidenceTree"]).([]any)
	nodes[0].(map[string]any)["content"].(map[string]any)["requestedAt"] = "2026-10-12T14:00:01Z"
	if VerifyEvidenceTree(da["credentialSubject"].(map[string]any), nodes) == nil {
		t.Error("a changed evidence leaf still verifies")
	}

	// A coverage entry that names a home operator of a party to the action.
	qp := clone(ex["quorumPresentation"]).(map[string]any)
	if err := ks.VerifyQuorumPresentation(qp); err != nil {
		t.Fatalf("untouched presentation: %v", err)
	}
	qp["coverage"].([]any)[0].(map[string]any)["operators"].([]any)[1] = "https://mobile-money.example/amma"
	if ks.VerifyQuorumPresentation(qp) == nil {
		t.Error("coverage by a home operator verifies")
	}

	// An overall verdict that does not aggregate the covered verdicts.
	qp = clone(ex["quorumPresentation"]).(map[string]any)
	qp["overallVerdict"] = "MET"
	if ks.VerifyQuorumPresentation(qp) == nil {
		t.Error("a wrong overallVerdict verifies")
	}

	// Party-data evidence released with a different salt.
	pe := ex["partyDataEvidence"].([]any)[0].(map[string]any)
	if VerifyCommitment("uEiA", "AAAAAAAAAAAAAAAAAAAAAA", pe["evidence"].(string)) == nil {
		t.Error("a commitment with the wrong salt verifies")
	}
	if VerifyCommitment("x", "AAAA", pe["evidence"].(string)) == nil {
		t.Error("a salt shorter than 16 bytes is accepted")
	}
}

func TestStandardLibraryOnly(t *testing.T) {
	b, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "require") {
		t.Error("ammaverify must not require any module")
	}
}
