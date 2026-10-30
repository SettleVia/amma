// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammaverify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readJSON(t *testing.T, path string) any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := ParseJSON(b)
	if err != nil {
		t.Fatal(path, err)
	}
	return v
}

func testKeys(t *testing.T) KeySet {
	t.Helper()
	ks := KeySet{}
	if err := ks.AddKeys(asMap(readJSON(t, "testdata/keys.json"))); err != nil {
		t.Fatal(err)
	}
	return ks
}

func mustTime(s string) time.Time { t, _ := time.Parse(time.RFC3339, s); return t }

// During the examples' reliance windows, and long after them.
var (
	duringWindow = Options{At: mustTime("2026-10-12T14:10:05Z")}
	afterWindow  = Options{At: mustTime("2027-01-01T00:00:00Z")}
)

// Every reference artifact verifies with its evidence tree; the finding records its verdict and reliance.
// The simple MET artifact has no public caveats; the NOT_MET one has the public reason fail:exceeds-program-cap.
func TestReferenceArtifacts(t *testing.T) {
	ks := testKeys(t)
	want := map[string]string{
		"met.json":                         "MET",
		"not-met-public-reason.json":       "NOT_MET",
		"met-with-caveats.json":            "MET_WITH_CAVEATS",
		"not-met-malformed-request.json":   "NOT_MET",
		"undetermined-limit-exceeded.json": "UNDETERMINED",
	}
	for name, verdict := range want {
		art := asMap(readJSON(t, filepath.Join("testdata/reference", name)))
		tree := asList(readJSON(t, filepath.Join("testdata/reference", strings.TrimSuffix(name, ".json")+".evidence-tree.json")))
		at := Options{At: mustTime(str(art["validFrom"]))}
		r := VerifyDecisionArtifact(ks, art, tree, at)
		if !r.Verified || r.Finding == nil || r.Finding.Verdict != verdict || !r.Finding.EvidenceTree || r.Finding.Reliance != RelianceCurrent {
			t.Errorf("%s: %+v", name, r)
		}
		if name == "met.json" && (len(r.Finding.PublicCaveats) != 0 || len(r.Finding.ReasonCodes) != 0) {
			t.Errorf("met.json: caveats or reason codes %+v", r.Finding)
		}
		if name == "not-met-public-reason.json" && (len(r.Finding.PublicCaveats) != 1 || r.Finding.PublicCaveats[0] != "fail:exceeds-program-cap" ||
			len(r.Finding.ReasonCodes) != 1 || r.Finding.ReasonCodes[0] != "obligation-not-met") {
			t.Errorf("not-met-public-reason.json: %+v", r.Finding)
		}
		if r := VerifyDecisionArtifact(ks, art, nil, at); !r.Verified || r.Finding.EvidenceTree {
			t.Errorf("%s without its tree: %+v", name, r)
		}
		// After validUntil the artifact is still authentic, but only a historical record.
		if r := VerifyDecisionArtifact(ks, art, tree, afterWindow); !r.Verified || r.Finding.Reliance != RelianceHistorical {
			t.Errorf("%s after validUntil: %+v", name, r)
		}
		if r := VerifyDecisionArtifact(ks, art, tree, Options{At: afterWindow.At, RequireCurrent: true}); r.Verified || r.Finding != nil {
			t.Errorf("%s after validUntil verified although a current record was required", name)
		}
		// Before validFrom the artifact did not yet exist.
		if r := VerifyDecisionArtifact(ks, art, tree, Options{At: mustTime("2026-10-01T00:00:00Z")}); r.Verified {
			t.Errorf("%s verified before its validFrom", name)
		}
	}
}

// Every tampered artifact fails, and no finding is reported for it.
func TestTamperedArtifacts(t *testing.T) {
	ks := testKeys(t)
	files, _ := filepath.Glob("testdata/tampered/*.json")
	n := 0
	for _, f := range files {
		if strings.Contains(f, "evidence-tree") || strings.Contains(f, "quorum-presentation") {
			continue
		}
		n++
		if r := VerifyDecisionArtifact(ks, asMap(readJSON(t, f)), nil, duringWindow); r.Verified || r.Finding != nil {
			t.Errorf("%s verified", f)
		}
	}
	if n < 7 {
		t.Fatalf("only %d tampered artifacts", n)
	}
	art := asMap(readJSON(t, "testdata/reference/met-with-caveats.json"))
	tree := asList(readJSON(t, "testdata/tampered/met-with-caveats.altered-evidence-tree.json"))
	if r := VerifyDecisionArtifact(ks, art, tree, duringWindow); r.Verified {
		t.Error("an altered evidence tree verified")
	}
}

// The reference Quorum Presentations verify; the tampered ones fail.
func TestPresentations(t *testing.T) {
	ks := testKeys(t)
	want := map[string]string{"quorum-presentation.json": "MET_WITH_CAVEATS", "quorum-presentation-limit-exceeded.json": "UNDETERMINED"}
	for name, verdict := range want {
		qp := asMap(readJSON(t, filepath.Join("testdata/reference", name)))
		r := VerifyPresentation(ks, qp, duringWindow)
		if !r.Verified || r.Finding.OverallVerdict != verdict || r.Finding.Reliance != RelianceCurrent {
			t.Errorf("%s: %+v", name, r)
		}
		if r := VerifyPresentation(ks, qp, afterWindow); !r.Verified || r.Finding.Reliance != RelianceHistorical {
			t.Errorf("%s after validUntil: %+v", name, r)
		}
		if r := VerifyPresentation(ks, qp, Options{At: afterWindow.At, RequireCurrent: true}); r.Verified {
			t.Errorf("%s after validUntil verified although a current record was required", name)
		}
	}
	files, _ := filepath.Glob("testdata/tampered/quorum-presentation-*.json")
	if len(files) < 3 {
		t.Fatalf("only %d tampered presentations", len(files))
	}
	for _, f := range files {
		if r := VerifyPresentation(ks, asMap(readJSON(t, f)), duringWindow); r.Verified || r.Finding != nil {
			t.Errorf("%s verified", f)
		}
	}
	// A Decision Artifact is not a Quorum Presentation.
	if r := VerifyPresentation(ks, asMap(readJSON(t, "testdata/reference/met-with-caveats.json")), duringWindow); r.Verified {
		t.Error("a Decision Artifact verified as a Quorum Presentation")
	}
}

// An artifact verified with the wrong operator's keys fails.
func TestUnknownKey(t *testing.T) {
	art := asMap(readJSON(t, "testdata/reference/met-with-caveats.json"))
	if r := VerifyDecisionArtifact(KeySet{}, art, nil, duringWindow); r.Verified {
		t.Error("verified without keys")
	}
}

// The test data is generated by ammaBuildExamples-v0.7.py from the examples. Each reference file must still
// be an exact copy of its object in the examples, so test data left behind by an old build is caught.
func TestTestdataMatchesExamples(t *testing.T) {
	ex := asMap(readJSON(t, "../ammaExamples-v0.7.json"))
	lim := asMap(ex["limitExceededRequest"])
	pairs := map[string]any{
		"met.json":                                       asMap(ex["metDecisionExample"])["decisionArtifact"],
		"met.evidence-tree.json":                         asMap(ex["metDecisionExample"])["evidenceTree"],
		"not-met-public-reason.json":                     asMap(ex["notMetDecisionExample"])["decisionArtifact"],
		"not-met-public-reason.evidence-tree.json":       asMap(ex["notMetDecisionExample"])["evidenceTree"],
		"met-with-caveats.json":                          ex["decisionArtifact"],
		"met-with-caveats.evidence-tree.json":            ex["evidenceTree"],
		"not-met-malformed-request.json":                 ex["malformedRequestArtifact"],
		"not-met-malformed-request.evidence-tree.json":   ex["malformedRequestEvidenceTree"],
		"undetermined-limit-exceeded.json":               asList(lim["decisionArtifacts"])[0],
		"undetermined-limit-exceeded.evidence-tree.json": lim["evidenceTree"],
		"quorum-presentation.json":                       ex["quorumPresentation"],
		"quorum-presentation-limit-exceeded.json":        lim["quorumPresentation"],
	}
	for name, want := range pairs {
		if !equalJSON(readJSON(t, filepath.Join("testdata/reference", name)), want) {
			t.Errorf("testdata/reference/%s differs from the examples: rerun ammaBuildExamples-v0.7.py", name)
		}
	}
	keys := asMap(readJSON(t, "testdata/keys.json"))
	for op, jwk := range asMap(ex["keys"]) {
		found := false
		for _, k := range asList(keys[op]) {
			found = found || equalJSON(k, jwk)
		}
		if !found {
			t.Errorf("testdata/keys.json lacks the current key of %s: rerun ammaBuildExamples-v0.7.py", op)
		}
	}
}
