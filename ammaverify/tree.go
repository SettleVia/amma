// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammaverify

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
)

// LeafHash is an evidence tree leaf's hash: Digest(0x00 || JCS({leafType, content})).
func LeafHash(leafType string, content any) (string, error) {
	b, err := JCS(map[string]any{"leafType": leafType, "content": content})
	if err != nil {
		return "", err
	}
	return Digest(append([]byte{0x00}, b...)), nil
}

// NodeHash is an internal node's hash: Digest(0x01 || JCS({nodeType, label, childHashes})), with childHashes
// sorted by the byte value of their decoded multihashes.
func NodeHash(nodeType, label string, children []string) (string, error) {
	sorted, err := sortDigests(children)
	if err != nil {
		return "", err
	}
	b, err := JCS(map[string]any{"nodeType": nodeType, "label": label, "childHashes": sorted})
	if err != nil {
		return "", err
	}
	return Digest(append([]byte{0x01}, b...)), nil
}

func sortDigests(ds []string) ([]any, error) {
	type kd struct {
		raw []byte
		d   string
	}
	ks := make([]kd, len(ds))
	for i, d := range ds {
		raw, err := DecodeDigest(d)
		if err != nil {
			return nil, err
		}
		ks[i] = kd{raw, d}
	}
	sort.Slice(ks, func(i, j int) bool { return bytes.Compare(ks[i].raw, ks[j].raw) < 0 })
	out := make([]any, len(ks))
	for i, k := range ks {
		out[i] = k.d
	}
	return out, nil
}

// Nodes indexes evidence tree nodes by nodeHash after recomputing every hash. An internal node's
// childHashes must already be in the sorted order.
func Nodes(nodes []any) (map[string]map[string]any, error) {
	idx := map[string]map[string]any{}
	for _, n := range nodes {
		m, ok := n.(map[string]any)
		if !ok {
			return nil, errors.New("evidence node is not an object")
		}
		var h string
		var err error
		if lt, ok := m["leafType"].(string); ok {
			h, err = LeafHash(lt, m["content"])
		} else {
			children := stringList(m["childHashes"])
			h, err = NodeHash(str(m["nodeType"]), str(m["label"]), children)
			if err == nil {
				sorted, _ := sortDigests(children)
				if !equalJSON(sorted, m["childHashes"]) {
					err = fmt.Errorf("childHashes of %s are not sorted", m["nodeHash"])
				}
			}
		}
		if err != nil {
			return nil, err
		}
		if h != m["nodeHash"] {
			return nil, fmt.Errorf("node %v: hash recomputes to %s", m["nodeHash"], h)
		}
		idx[h] = m
	}
	return idx, nil
}

// VerifyEvidenceTree checks a complete evidence tree against the Decision Artifact subject it backs:
// every node hash recomputes; the root is rootHash and has exactly the inputs and obligations branches,
// inputsHash and obligationsHash; every node below the root is present; each entry of obligationsEvaluated
// names an obligation node, labeled with its obligationType, with exactly its five leaves, whose
// obligation-evaluation leaf records the same definitionDigest and verdict; there is no other obligation
// node; and a transaction-input leaf that records an actionHash records the subject's.
func VerifyEvidenceTree(subject map[string]any, nodes []any) error {
	idx, err := Nodes(nodes)
	if err != nil {
		return err
	}
	root := idx[str(subject["rootHash"])]
	if root == nil || root["nodeType"] != "root" {
		return errors.New("rootHash is not the tree's root node")
	}
	in, ob := idx[str(subject["inputsHash"])], idx[str(subject["obligationsHash"])]
	if in == nil || in["nodeType"] != "inputs-branch" || ob == nil || ob["nodeType"] != "obligations-branch" {
		return errors.New("inputsHash and obligationsHash are not the inputs and obligations branches")
	}
	if rc := stringList(root["childHashes"]); len(rc) != 2 || !contains(rc, str(subject["inputsHash"])) || !contains(rc, str(subject["obligationsHash"])) {
		return errors.New("the root's children are not exactly inputsHash and obligationsHash")
	}
	obligationNodes := map[string]bool{}
	var walk func(h string) error
	walk = func(h string) error {
		n := idx[h]
		if n == nil {
			return fmt.Errorf("node %s is missing", h)
		}
		if n["nodeType"] == "obligation" {
			obligationNodes[h] = true
		}
		if n["leafType"] == "transaction-input" {
			if ah, ok := asMap(n["content"])["actionHash"]; ok && ah != subject["actionHash"] {
				return errors.New("the transaction-input leaf records a different actionHash")
			}
		}
		for _, c := range stringList(n["childHashes"]) {
			if err := walk(c); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(str(subject["rootHash"])); err != nil {
		return err
	}
	evaluated := asList(subject["obligationsEvaluated"])
	if len(evaluated) != len(obligationNodes) {
		return fmt.Errorf("%d obligation nodes, %d obligations evaluated", len(obligationNodes), len(evaluated))
	}
	for _, e := range evaluated {
		em := asMap(e)
		if err := CheckObligationNode(idx, em); err != nil {
			return fmt.Errorf("%v: %w", em["obligationType"], err)
		}
	}
	return nil
}

// CheckObligationNode checks that an obligationsEvaluated entry names an obligation node with exactly its
// five leaves: the obligation-evaluation leaf recording the entry's obligationType, definitionDigest and
// verdict, a provenance leaf, and the restricted, confidential and internal withheld-caveats leaves.
func CheckObligationNode(idx map[string]map[string]any, entry map[string]any) error {
	n := idx[str(entry["nodeHash"])]
	if n == nil || n["nodeType"] != "obligation" || n["label"] != entry["obligationType"] {
		return errors.New("nodeHash is not an obligation node labeled with its obligationType")
	}
	kinds := map[string]int{}
	for _, c := range stringList(n["childHashes"]) {
		l := idx[c]
		if l == nil {
			return fmt.Errorf("leaf %s is missing", c)
		}
		lt := str(l["leafType"])
		switch lt {
		case "obligation-evaluation":
			cm := asMap(l["content"])
			if cm["obligationType"] != entry["obligationType"] || cm["definitionDigest"] != entry["definitionDigest"] ||
				cm["obligationVerdict"] != entry["obligationVerdict"] {
				return errors.New("the obligation-evaluation leaf does not match the artifact")
			}
		case "withheld-caveats":
			lt += "/" + str(asMap(l["content"])["disclosureClass"])
		}
		kinds[lt]++
	}
	for _, k := range []string{"obligation-evaluation", "provenance", "withheld-caveats/restricted",
		"withheld-caveats/confidential", "withheld-caveats/internal"} {
		if kinds[k] != 1 {
			return fmt.Errorf("the obligation node does not have exactly one %s leaf", k)
		}
	}
	if len(stringList(n["childHashes"])) != 5 {
		return errors.New("the obligation node does not have exactly five leaves")
	}
	return nil
}

func stringList(v any) []string {
	var out []string
	for _, x := range asList(v) {
		out = append(out, str(x))
	}
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func asList(v any) []any         { l, _ := v.([]any); return l }

func equalJSON(a, b any) bool {
	ja, ea := JCS(a)
	jb, eb := JCS(b)
	return ea == nil && eb == nil && bytes.Equal(ja, jb)
}
