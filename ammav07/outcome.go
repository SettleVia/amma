// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammav07

import (
	"encoding/json"
	"strings"
)

// PrefixAllows reports whether a caveat code's prefix allows the verdict: fail: only with NOT_MET,
// review: only with MET, duty: and info: with either.
func PrefixAllows(code, verdict string) bool {
	switch strings.SplitN(code, ":", 2)[0] {
	case "fail":
		return verdict == "NOT_MET"
	case "review":
		return verdict == "MET"
	case "duty", "info":
		return verdict == "MET" || verdict == "NOT_MET"
	}
	return false
}

// WithheldClasses returns the disclosure classes whose caveats are withheld from the Decision Artifact.
func WithheldClasses() []string { return []string{"restricted", "confidential", "internal"} }

// RecordCaveats splits a method's caveats by the definition's declarations (its JSON form) into the
// public caveats recorded in the artifact, adding fail:unspecified to a NOT_MET without a public fail:
// caveat, and the withheld caveats of each other class. It returns the obligation's recorded verdict.
func RecordCaveats(def map[string]any, verdict string, caveats []any) (string, []any, map[string][]any) {
	decl := map[string]map[string]any{}
	for _, cc := range asList(def["caveatCodes"]) {
		decl[asMap(cc)["code"].(string)] = asMap(cc)
	}
	otype := def["obligationType"]
	public, withheld := []any{}, map[string][]any{}
	for _, k := range WithheldClasses() {
		withheld[k] = []any{}
	}
	hasFail := false
	for _, cv := range caveats {
		cm := asMap(normalize(cv))
		rec := map[string]any{"obligationType": otype}
		for k, v := range cm {
			rec[k] = v
		}
		d := decl[cm["code"].(string)]
		cls, _ := d["disclosureClass"].(string)
		if cls == "" {
			cls = "confidential"
		}
		if cls == "public" {
			public = append(public, rec)
			hasFail = hasFail || strings.HasPrefix(cm["code"].(string), "fail:")
			continue
		}
		entry := map[string]any{"caveat": rec}
		if cls == "restricted" {
			entry["recipients"] = d["recipients"]
		}
		withheld[cls] = append(withheld[cls], entry)
	}
	if verdict == "NOT_MET" && !hasFail {
		public = append(public, map[string]any{"obligationType": otype, "code": "fail:unspecified"})
	}
	if verdict == "MET" && len(public) > 0 {
		verdict = "MET_WITH_CAVEATS"
	}
	return verdict, public, withheld
}

// ProvenanceLeaf is the content of an obligation's provenance leaf: the definition's provenance members,
// copied exactly.
func ProvenanceLeaf(def map[string]any) map[string]any {
	out := map[string]any{"definitionId": def["id"], "authority": def["authority"], "authorizedBy": def["authorizedBy"], "version": def["version"]}
	for _, k := range []string{"authorizedAt", "mandateIssuer", "sourceProvisions", "interpretation", "reviews"} {
		if v, ok := def[k]; ok {
			out[k] = v
		}
	}
	return out
}

// ProvenanceRequired lists the provenance members each authority requires.
func ProvenanceRequired(authority string) []string {
	switch authority {
	case "law", "regulation":
		return []string{"sourceProvisions", "interpretation", "reviews"}
	case "budget", "policy", "contract":
		return []string{"sourceProvisions"}
	}
	return nil
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func asList(v any) []any         { l, _ := v.([]any); return l }

func normalize(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}
