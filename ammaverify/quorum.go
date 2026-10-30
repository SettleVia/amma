// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammaverify

import (
	"errors"
	"fmt"
)

// VerifyQuorumPresentation checks that a Quorum Presentation was assembled correctly from the artifacts it
// carries, using only their signed contents (no obligation is evaluated):
//
//   - every artifact's proof verifies, and every artifact has the presentation's actionHash, correlationId and
//     configurationDigest; none is the presenting operator's (holder's) own;
//   - each coverage entry names two different operators that are neither the holder nor a home operator of a
//     party to the action, and each of them has an artifact in the presentation that decided the obligation
//     (same obligationType and definitionDigest) with the entry's verdict and the same public caveats;
//   - when coverage covers every obligation the artifacts decided, overallVerdict is their aggregate: NOT_MET
//     if any is NOT_MET, otherwise MET_WITH_CAVEATS if any is MET_WITH_CAVEATS, otherwise MET;
//   - with empty coverage (an unevaluated request), at least two artifacts record overallVerdict with the
//     presentation's single reason code.
func (ks KeySet) VerifyQuorumPresentation(qp map[string]any) error {
	arts := asList(qp["verifiableCredential"])
	holder := str(qp["holder"])
	byIssuer := map[string]map[string]any{}
	home := map[string]bool{}
	for _, a := range arts {
		am := asMap(a)
		if err := ks.VerifyProof(am); err != nil {
			return fmt.Errorf("artifact %v: %w", am["id"], err)
		}
		s := asMap(am["credentialSubject"])
		for _, k := range []string{"actionHash", "correlationId", "configurationDigest"} {
			if s[k] != qp[k] {
				return fmt.Errorf("artifact %v: %s differs from the presentation's", am["id"], k)
			}
		}
		if str(am["issuer"]) == holder {
			return errors.New("the presenting operator's own artifact is in the presentation")
		}
		byIssuer[str(am["issuer"])] = s
		td := asMap(s["transactionDescriptor"])
		for _, p := range []string{"sender", "receiver"} {
			if h := str(asMap(td[p])["homeOperator"]); h != "" {
				home[h] = true
			}
		}
	}
	coverage := asList(qp["coverage"])
	if len(coverage) == 0 {
		codes := stringList(qp["reasonCodes"])
		if len(codes) != 1 {
			return errors.New("a presentation without coverage must carry exactly one reason code")
		}
		agree := 0
		for _, s := range byIssuer {
			if s["verdict"] == qp["overallVerdict"] && equalJSON(s["reasonCodes"], []any{codes[0]}) {
				agree++
			}
		}
		if agree < 2 {
			return errors.New("fewer than two artifacts record the presentation's verdict and reason code")
		}
		return nil
	}
	decided := map[string]string{} // obligationType\x00definitionDigest -> verdict, over every artifact
	for _, s := range byIssuer {
		for _, e := range asList(s["obligationsEvaluated"]) {
			em := asMap(e)
			if v := str(em["obligationVerdict"]); v != "UNDETERMINED" {
				decided[str(em["obligationType"])+"\x00"+str(em["definitionDigest"])] = v
			}
		}
	}
	covered := map[string]bool{}
	notMet, caveats := false, false
	for _, c := range coverage {
		cm := asMap(c)
		key := str(cm["obligationType"]) + "\x00" + str(cm["definitionDigest"])
		ops := stringList(cm["operators"])
		if len(ops) != 2 || ops[0] == ops[1] {
			return fmt.Errorf("coverage of %v does not name two different operators", cm["obligationType"])
		}
		var first any
		for i, op := range ops {
			if op == holder || home[op] {
				return fmt.Errorf("coverage of %v names %s, which is not independent", cm["obligationType"], op)
			}
			s := byIssuer[op]
			if s == nil {
				return fmt.Errorf("coverage of %v names %s, whose artifact is not in the presentation", cm["obligationType"], op)
			}
			var hit map[string]any
			for _, e := range asList(s["obligationsEvaluated"]) {
				em := asMap(e)
				if str(em["obligationType"])+"\x00"+str(em["definitionDigest"]) == key {
					hit = em
				}
			}
			if hit == nil || hit["obligationVerdict"] != cm["obligationVerdict"] || hit["obligationVerdict"] == "UNDETERMINED" {
				return fmt.Errorf("%s did not decide %v as the coverage records", op, cm["obligationType"])
			}
			if i == 0 {
				first = hit["caveats"]
			} else if !equalJSON(first, hit["caveats"]) {
				return fmt.Errorf("the two operators' public caveats for %v differ", cm["obligationType"])
			}
		}
		covered[key] = true
		switch cm["obligationVerdict"] {
		case "NOT_MET":
			notMet = true
		case "MET_WITH_CAVEATS":
			caveats = true
		}
	}
	for k := range decided {
		if !covered[k] {
			return nil // some obligation lacks two independent deciders: the verdict depends on peers not shown
		}
	}
	want := "MET"
	switch {
	case notMet:
		want = "NOT_MET"
	case caveats:
		want = "MET_WITH_CAVEATS"
	}
	if qp["overallVerdict"] != want {
		return fmt.Errorf("overallVerdict is %v; the covered verdicts aggregate to %s", qp["overallVerdict"], want)
	}
	return nil
}
