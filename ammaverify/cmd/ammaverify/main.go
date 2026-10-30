// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

// Command ammaverify verifies the AMMA v0.7 examples without evaluating any obligation. It has no dependency
// outside the Go standard library.
//
// Usage, from the ammaverify folder:
//
//	go run ./cmd/ammaverify ../ammaExamples-v0.7.json [../ammaCodeLists-v0.7.json]
//	go run ./cmd/ammaverify artifact [--json] [--at TIME] [--require-current] ARTIFACT.json KEYS.json [EVIDENCE-TREE.json]
//	go run ./cmd/ammaverify presentation [--json] [--at TIME] [--require-current] PRESENTATION.json KEYS.json
//
// The first form verifies the whole examples file; the second verifies one Decision Artifact; the third
// verifies one Quorum Presentation, the network's result for an action. Exit status 0 means every check passed.
package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"

	"w3id.org/amma/ammaverify"
)

type checker struct{ pass, fail int }

func (c *checker) ok(err error, what string, detail ...any) {
	if err == nil {
		c.pass++
		return
	}
	c.fail++
	fmt.Printf("FAIL %s %v: %v\n", what, detail, err)
}

func (c *checker) is(cond bool, what string, detail ...any) {
	if cond {
		c.ok(nil, what)
	} else {
		c.ok(fmt.Errorf("not true"), what, detail...)
	}
}

func m(v any) map[string]any { x, _ := v.(map[string]any); return x }
func l(v any) []any          { x, _ := v.([]any); return x }
func s(v any) string         { x, _ := v.(string); return x }

func load(path string) map[string]any {
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Println(err)
		os.Exit(2)
	}
	v, err := ammaverify.ParseJSON(b)
	if err != nil {
		fmt.Println(path+":", err)
		os.Exit(1)
	}
	return m(v)
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "artifact" || os.Args[1] == "presentation") {
		os.Exit(runVerify(os.Args[1], os.Args[2:]))
	}
	if len(os.Args) < 2 || len(os.Args) > 3 {
		fmt.Println("usage: ammaverify ammaExamples-v0.7.json [ammaCodeLists-v0.7.json]")
		fmt.Println("       ammaverify artifact [--json] [--at TIME] [--require-current] ARTIFACT.json KEYS.json [EVIDENCE-TREE.json]")
		fmt.Println("       ammaverify presentation [--json] [--at TIME] [--require-current] PRESENTATION.json KEYS.json")
		os.Exit(2)
	}
	ex := load(os.Args[1])
	c := &checker{}

	// Keys: each operator's current key, and the retired keys its profile still lists.
	ks := ammaverify.KeySet{}
	for op, jwk := range m(ex["keys"]) {
		c.ok(ks.AddJWK(op, m(jwk)), "key", op)
	}
	prof := m(ex["operatorProfile"])
	for _, k := range l(prof["keys"]) {
		c.ok(ks.AddJWK(s(prof["operatorId"]), m(k)), "profile key", k)
	}

	// Every Data Integrity proof and message signature in the file, wherever it is nested.
	proofs, sigs := 0, 0
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch x := v.(type) {
		case map[string]any:
			if _, ok := x["proof"].(map[string]any); ok {
				c.ok(ks.VerifyProof(x), "Data Integrity proof", path)
				proofs++
			}
			if _, ok := x["messageSignature"].(map[string]any); ok {
				c.ok(ks.VerifyMessageSignature(x), "message signature", path)
				sigs++
			}
			for k, y := range x {
				walk(y, path+"/"+k)
			}
		case []any:
			for i, y := range x {
				walk(y, fmt.Sprintf("%s[%d]", path, i))
			}
		}
	}
	walk(ex, "")
	c.is(proofs >= 19 && sigs >= 9, "the examples' proofs and signatures were all checked", proofs, sigs)

	// actionHash, configurationDigest, datasets, definitions and method sources.
	da := m(ex["decisionArtifact"])
	subj := m(da["credentialSubject"])
	ah, err := ammaverify.DocumentDigest(ex["actionHashInput"])
	c.ok(err, "actionHashInput canonicalizes")
	c.is(ah == subj["actionHash"], "actionHash recomputes from actionHashInput", ah)
	cfg := m(ex["networkConfiguration"])
	cd, err := ammaverify.ConfigurationDigest(cfg)
	c.ok(err, "network configuration canonicalizes")
	c.is(cd == cfg["configurationDigest"] && cd == subj["configurationDigest"], "configurationDigest recomputes", cd)
	datasetDigests := map[string]bool{}
	for _, d := range l(ex["datasets"]) {
		dd, err := ammaverify.DocumentDigest(d)
		c.ok(err, "dataset canonicalizes")
		datasetDigests[dd] = true
	}
	for _, r := range l(cfg["datasets"]) {
		c.is(datasetDigests[s(m(r)["digest"])], "dataset digest named by the configuration matches a published dataset", m(r)["datasetKey"])
	}
	methods := map[string]bool{}
	for _, ms := range l(ex["methodSources"]) {
		d := ammaverify.MethodDigest(s(m(ms)["expression"]))
		c.is(d == m(ms)["methodDigest"], "methodDigest recomputes from the method source", d)
		methods[d] = true
	}
	defs := map[string]map[string]any{}
	for _, d := range l(ex["obligationDefinitions"]) {
		dd, err := ammaverify.DocumentDigest(d)
		c.ok(err, "definition canonicalizes")
		defs[dd] = m(d)
		c.is(methods[s(m(m(d)["method"])["methodDigest"])], "the definition's method source is published", m(d)["id"])
	}
	for _, e := range l(subj["obligationsEvaluated"]) {
		c.is(defs[s(m(e)["definitionDigest"])] != nil, "definitionDigest recomputes from a published definition", m(e)["obligationType"])
	}

	// Evidence trees.
	c.ok(ammaverify.VerifyEvidenceTree(subj, l(ex["evidenceTree"])), "example decision: evidence tree")
	c.ok(ammaverify.VerifyEvidenceTree(m(m(ex["malformedRequestArtifact"])["credentialSubject"]), l(ex["malformedRequestEvidenceTree"])),
		"malformed request: evidence tree")
	lim := m(ex["limitExceededRequest"])
	for _, a := range l(lim["decisionArtifacts"]) {
		c.ok(ammaverify.VerifyEvidenceTree(m(m(a)["credentialSubject"]), l(lim["evidenceTree"])), "limit request: evidence tree", m(a)["issuer"])
	}
	// The simple MET and NOT_MET decisions: actionHash, evidence tree, attestation digests and party-data evidence.
	for _, k := range []string{"metDecisionExample", "notMetDecisionExample"} {
		e := m(ex[k])
		sub := m(m(e["decisionArtifact"])["credentialSubject"])
		ah, err := ammaverify.DocumentDigest(e["actionHashInput"])
		c.is(err == nil && ah == sub["actionHash"], k+": actionHash recomputes from actionHashInput", ah)
		c.ok(ammaverify.VerifyEvidenceTree(sub, l(e["evidenceTree"])), k+": evidence tree")
		local := map[string]map[string]any{}
		for _, a := range l(e["partyDataAttestations"]) {
			d, _ := ammaverify.DocumentDigest(a)
			local[d] = m(a)
		}
		for _, n := range l(e["evidenceTree"]) {
			if m(n)["leafType"] == "party-data-input" {
				ct := m(m(n)["content"])
				c.is(local[s(ct["attestationDigest"])] != nil, k+": party-data-input leaf names a published attestation", ct["attestationId"])
			}
		}
		for _, pe := range l(e["partyDataEvidence"]) {
			pm := m(pe)
			var digest string
			for _, a := range local {
				if a["id"] == pm["attestationId"] {
					for _, it := range l(m(a["credentialSubject"])["partyData"]) {
						if m(it)["key"] == pm["key"] {
							digest = s(m(it)["evidenceDigest"])
						}
					}
				}
			}
			c.ok(ammaverify.VerifyCommitment(digest, s(pm["salt"]), s(pm["evidence"])), k+": party-data evidence commitment", pm["key"])
		}
	}
	for _, k := range []string{"notMetObligationExample", "withheldCaveatExample", "personalRuleExample", "limitExceededObligationExample"} {
		e := m(ex[k])
		idx, err := ammaverify.Nodes(l(e["nodes"]))
		c.ok(err, k+": node hashes")
		if err == nil {
			c.ok(ammaverify.CheckObligationNode(idx, m(e["obligationEvaluation"])), k+": obligation node")
		}
	}

	// Party data: each attestation an input leaf names is published with that digest, and each party-data
	// evidence commitment matches its released salt and evidence.
	atts := map[string]map[string]any{}
	for _, a := range l(ex["partyDataAttestations"]) {
		d, err := ammaverify.DocumentDigest(a)
		c.ok(err, "attestation canonicalizes")
		atts[d] = m(a)
	}
	for _, n := range l(ex["evidenceTree"]) {
		if m(n)["leafType"] == "party-data-input" {
			ct := m(m(n)["content"])
			a := atts[s(ct["attestationDigest"])]
			c.is(a != nil && a["id"] == ct["attestationId"], "party-data-input leaf names a published attestation", ct["attestationId"])
		}
	}
	evidence := 0
	for _, pe := range l(ex["partyDataEvidence"]) {
		pm := m(pe)
		var digest string
		for _, a := range atts {
			if a["id"] != pm["attestationId"] {
				continue
			}
			for _, it := range l(m(a["credentialSubject"])["partyData"]) {
				if m(it)["key"] == pm["key"] {
					digest = s(m(it)["evidenceDigest"])
				}
			}
		}
		c.ok(ammaverify.VerifyCommitment(digest, s(pm["salt"]), s(pm["evidence"])), "party-data evidence commitment", pm["key"])
		evidence++
	}
	c.is(evidence > 0, "party-data evidence is present")

	// Provenance: review-record commitments and interpretation documents.
	allDefs := []map[string]any{}
	for _, d := range defs {
		allDefs = append(allDefs, d)
	}
	for _, d := range l(ex["vectorOnlyDefinitions"]) {
		allDefs = append(allDefs, m(d))
	}
	for _, r := range l(ex["reviewRecords"]) {
		rm := m(r)
		var digest string
		for _, d := range allDefs {
			if d["id"] != rm["definitionId"] {
				continue
			}
			for _, rv := range l(d["reviews"]) {
				if m(rv)["reviewedBy"] == rm["reviewedBy"] {
					digest = s(m(rv)["reviewRecordDigest"])
				}
			}
		}
		c.ok(ammaverify.VerifyCommitment(digest, s(rm["salt"]), s(rm["record"])), "review record commitment", rm["reviewedBy"])
	}
	for _, i := range l(ex["interpretations"]) {
		doc, err := base64.RawURLEncoding.DecodeString(s(m(i)["document"]))
		c.is(err == nil && ammaverify.Digest(doc) == m(i)["digest"], "interpretation document matches its digest", m(i)["digest"])
	}

	// The log receipt, and the Quorum Presentations.
	resp := m(ex["evaluationResponse"])
	c.ok(ks.VerifyReceipt(m(resp["decisionArtifact"]), m(resp["logReceipt"])), "log receipt: tree head and inclusion proof")
	c.ok(ks.VerifyQuorumPresentation(m(ex["quorumPresentation"])), "Quorum Presentation assembly")
	c.ok(ks.VerifyQuorumPresentation(m(lim["quorumPresentation"])), "limit request: Quorum Presentation assembly")

	// The default code lists, when given.
	if len(os.Args) == 3 {
		cl := load(os.Args[2])
		for _, list := range l(cl["codeLists"]) {
			d, err := ammaverify.DocumentDigest(list)
			c.ok(err, "code list canonicalizes")
			hit := false
			for _, r := range l(ex["defaultCodeLists"]) {
				hit = hit || (m(r)["listType"] == m(list)["listType"] && m(r)["digest"] == d)
			}
			c.is(hit, "default code list digest recomputes", m(list)["listType"])
		}
	}

	// JCS vectors.
	for _, v := range l(ex["jcsVectors"]) {
		vm := m(v)
		raw, _ := base64.RawURLEncoding.DecodeString(s(vm["input"]))
		parsed, err := ammaverify.ParseJSON(raw)
		var out []byte
		if err == nil {
			out, err = ammaverify.JCS(parsed)
		}
		if vm["valid"] != true {
			c.is(err != nil, "jcs vector: invalid input rejected", vm["description"])
			continue
		}
		want, _ := base64.RawURLEncoding.DecodeString(s(vm["canonical"]))
		c.is(err == nil && bytes.Equal(out, want) && ammaverify.Digest(out) == vm["digest"], "jcs vector: canonical form", vm["description"])
	}

	fmt.Printf("%d checks passed, %d failed\n", c.pass, c.fail)
	if c.fail > 0 {
		os.Exit(1)
	}
}
