// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

// The ignore constraint keeps this program out of the folder's package, so that checkers for several AMMA
// versions can sit side by side; go run with the file name still builds it.

//go:build ignore

// ammaCelCheck-v0.7.go: conformance checker for AMMA v0.7 (informative).
//
// It re-checks every item in ammaExamples-v0.7.json, which the Python build script produced with an
// independent implementation, through the exported API of the reference package w3id.org/amma/ammav07 (the
// ammav07 folder next to this file), so the checks exercise what an integrator imports:
//
//   - each obligation definition: methodDigest, static validation, appliesWhen, and the verdict and
//     caveats recorded in the example Decision Artifact (order, aggregate verdict and caveat list),
//     with inputs bound from the request, the transaction and party data (party, field, reusable,
//     validity at requestedAt)
//   - actionHash, every evidence tree node hash (the example decision and the malformed request),
//     and every party-data evidence commitment
//   - caveat rules: declared codes, prefixes allowed with each verdict, public caveats in the artifact,
//     withheld caveats in the restricted, confidential and internal withheld-caveats leaves, and the
//     fail:unspecified caveat the operator adds
//   - the network configuration digest (including effectiveFrom), datasets (digest, validity at
//     requestedAt) and jurisdiction groups, and the request-level fields bound by actionHash
//   - the simple MET and NOT_MET decisions (metDecisionExample, notMetDecisionExample), re-derived the
//     same way as the example decision, with their evidence trees and party-data evidence
//   - the NOT_MET, withheld-caveat, personal-rule and limit-exceeded obligation examples, including
//     each obligation's provenance leaf and, for an evaluation error, its errorKind
//   - the provenance each definition's authority requires, the interpretation documents' digests and
//     the review records behind each reviewRecordDigest (H(salt || record))
//   - the unevaluated request beyond a structural limit (a batch total outside int64): its artifacts,
//     evidence tree and the Quorum Presentation that carries the shared limit-exceeded code
//   - fundsLibraryVectors (with each error's errorKind), methodVectors, appliesWhenVectors,
//     profileVectors (including funds-literal and comprehension-depth), bindingVectors (input-invalid or
//     limit-exceeded, including size-range), referenceDataVectors and interchangeVectors
//   - for long-running operators: configurationSelectionVectors (effectiveFrom), replayVectors (nonce
//     retention, retries and recovery after a lost record) and keyValidityVectors, and that every
//     signature in the examples was made while its key was valid
//
// Usage, from the folder with go.mod:
//
//	go mod tidy   # records the dependencies' checksums, verified against sum.golang.org, in go.sum
//	go run ammaCelCheck-v0.7.go amma-v0.7.proto ammaExamples-v0.7.json
//	go test -race ./ammav07/   # the package's own tests, including concurrent evaluation
//
// Set AMMA_VERBOSE=1 to print the rules each profile vector triggers.
// Exit status 0 means every check passed.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"w3id.org/amma/ammav07"
)

func digest(b []byte) string { return ammav07.Digest(b) }
func jcs(v any) []byte {
	b, err := ammav07.JCS(v)
	if err != nil {
		fmt.Println("FAIL jcs:", err)
		os.Exit(1)
	}
	return b
}

// commit is the salted commitment, or "" (which matches no digest) when the salt is too short.
func commit(salt, data []byte) string { d, _ := ammav07.Commitment(salt, data); return d }

// ---------------------------------------------------------------- the checks

type checker struct{ pass, fail int }

func (c *checker) ok(cond bool, what string, detail ...any) {
	if cond {
		c.pass++
		return
	}
	c.fail++
	fmt.Printf("FAIL %s %v\n", what, detail)
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func asList(v any) []any         { l, _ := v.([]any); return l }

// expand replaces each {"$generate": {...}} in a vector value with the large string or list it stands for.
func expand(v any) any {
	switch x := v.(type) {
	case map[string]any:
		if g, ok := x["$generate"].(map[string]any); ok && len(x) == 1 {
			n := int(g["count"].(float64))
			if s, ok := g["stringOf"].(string); ok {
				then, _ := g["then"].(string)
				return strings.Repeat(s, n) + then
			}
			out := make([]any, 0, n)
			for i := 0; i < n; i++ {
				out = append(out, g["listOf"])
			}
			then, _ := g["then"].([]any)
			return append(out, then...)
		}
		out := map[string]any{}
		for k, y := range x {
			out[k] = expand(y)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, y := range x {
			out[i] = expand(y)
		}
		return out
	}
	return v
}

func normalize(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func main() {
	if len(os.Args) != 3 {
		fmt.Println("usage: go run ammaCelCheck-v0.7.go amma-v0.7.proto ammaExamples-v0.7.json")
		os.Exit(2)
	}
	file, err := ammav07.LoadProto(os.Args[1])
	if err != nil {
		fmt.Println("proto:", err)
		os.Exit(2)
	}
	typs, err := ammav07.DynamicTypes(file)
	if err != nil {
		fmt.Println("proto:", err)
		os.Exit(2)
	}
	engine, err := ammav07.NewEngine(typs, ammav07.Options{})
	if err != nil {
		fmt.Println(err)
		os.Exit(2)
	}
	ctx := context.Background()
	raw, err := os.ReadFile(os.Args[2])
	if err != nil {
		fmt.Println(err)
		os.Exit(2)
	}
	var ex map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&ex); err != nil {
		fmt.Println(err)
		os.Exit(2)
	}
	c := &checker{}
	minorUnits := map[string]int{}

	// The effective currency list for the Funds library: the embedded default, from the code lists file
	// next to the examples, checked against the digests the examples record.
	clRaw, err := os.ReadFile(filepath.Join(filepath.Dir(os.Args[2]), "ammaCodeLists-v0.7.json"))
	if err != nil {
		fmt.Println("code lists:", err)
		os.Exit(2)
	}
	var clDoc map[string]any
	_ = json.Unmarshal(clRaw, &clDoc)
	for _, l := range asList(clDoc["codeLists"]) {
		lm := asMap(l)
		hit := false
		for _, ref := range asList(ex["defaultCodeLists"]) {
			hit = hit || (asMap(ref)["listType"] == lm["listType"] && asMap(ref)["digest"] == digest(jcs(lm)))
		}
		c.ok(hit, "default code list digest matches the examples", lm["listType"])
		if lm["listType"] == "currency" {
			for _, e := range asList(lm["codes"]) {
				em := asMap(e)
				minorUnits[em["code"].(string)] = int(em["minorUnit"].(float64))
			}
		}
	}

	sources := map[string]string{}
	for _, s := range asList(ex["methodSources"]) {
		sm := asMap(s)
		src := sm["expression"].(string)
		c.ok(digest([]byte(src)) == sm["methodDigest"], "methodSources digest", sm["methodDigest"])
		sources[sm["methodDigest"].(string)] = src
	}

	type prepared struct {
		def         map[string]any
		method      *ammav07.Expression
		appliesWhen *ammav07.Expression // nil when the definition has no appliesWhen
		inputs      map[string]string   // inputName -> valueType
		specs       []map[string]any
		caveatCodes map[string]bool
	}
	defs := map[string]prepared{}
	scenario := map[string]bool{}
	for _, d := range asList(ex["obligationDefinitions"]) {
		scenario[asMap(d)["id"].(string)] = true
	}
	for _, d := range append(asList(ex["obligationDefinitions"]), asList(ex["vectorOnlyDefinitions"])...) {
		dm := asMap(d)
		id := dm["id"].(string)
		inputs := map[string]string{}
		var specs []map[string]any
		for _, in := range asList(dm["inputs"]) {
			im := asMap(in)
			inputs[im["inputName"].(string)] = im["valueType"].(string)
			specs = append(specs, im)
		}
		codes := map[string]bool{}
		for _, cc := range asList(dm["caveatCodes"]) {
			codes[asMap(cc)["code"].(string)] = true
		}
		src, found := sources[asMap(dm["method"])["methodDigest"].(string)]
		c.ok(found, "method source present", id)
		method := engine.Method(src, inputs)
		c.ok(method.Err() == nil, "method declarations", id, method.Err())
		c.ok(method.Valid(), "definition method passes the profile", id, method.Violations())
		var applies *ammav07.Expression
		if aw, ok := dm["appliesWhen"].(string); ok {
			applies = engine.AppliesWhen(aw)
			c.ok(applies.Valid(), "definition appliesWhen passes the profile", id, applies.Violations())
		}
		defs[id] = prepared{dm, method, applies, inputs, specs, codes}
		for _, k := range ammav07.ProvenanceRequired(fmt.Sprint(dm["authority"])) {
			_, has := dm[k]
			c.ok(has, "definition carries the provenance its authority requires", id, k)
		}
	}
	// Interpretation documents and review records: every commitment recomputes.
	interps := map[string]bool{}
	for _, d := range asList(ex["interpretations"]) {
		dm := asMap(d)
		b, err := base64.RawURLEncoding.DecodeString(fmt.Sprint(dm["document"]))
		c.ok(err == nil && digest(b) == dm["digest"], "interpretation document matches its digest", dm["digest"])
		interps[fmt.Sprint(dm["digest"])] = true
	}
	for id, p := range defs {
		if ip, ok := p.def["interpretation"].(map[string]any); ok {
			c.ok(interps[fmt.Sprint(ip["digest"])], "the definition's interpretation document is published", id)
		}
	}
	for _, r := range asList(ex["reviewRecords"]) {
		rm := asMap(r)
		salt, e1 := base64.RawURLEncoding.DecodeString(fmt.Sprint(rm["salt"]))
		rec, e2 := base64.RawURLEncoding.DecodeString(fmt.Sprint(rm["record"]))
		c.ok(e1 == nil && e2 == nil && len(salt) >= 16, "review record decodes, salt at least 16 bytes")
		hit := false
		for _, rv := range asList(defs[fmt.Sprint(rm["definitionId"])].def["reviews"]) {
			rvm := asMap(rv)
			hit = hit || (rvm["reviewedBy"] == rm["reviewedBy"] && rvm["reviewRecordDigest"] == commit(salt, rec))
		}
		c.ok(hit, "reviewRecordDigest = digest(salt || record)", rm["definitionId"], rm["reviewedBy"])
	}

	// The network configuration: its digest, its datasets and its jurisdiction groups.
	config := asMap(ex["networkConfiguration"])
	core := map[string]any{}
	for k, v := range config {
		if k != "issuedAt" && k != "configurationDigest" && k != "messageSignature" {
			core[k] = v
		}
	}
	c.ok(digest(jcs(core)) == config["configurationDigest"], "configurationDigest recomputed from the network configuration")
	datasetsByDigest := map[string]map[string]any{}
	for _, d := range asList(ex["datasets"]) {
		datasetsByDigest[digest(jcs(d))] = asMap(d)
	}
	groupsOf := func(list []any) map[string]map[string]bool {
		out := map[string]map[string]bool{}
		for _, g := range list {
			gm := asMap(g)
			out[gm["name"].(string)] = map[string]bool{}
			for _, m := range asList(gm["members"]) {
				out[gm["name"].(string)][m.(string)] = true
			}
		}
		return out
	}
	groupMembers := func(list []any) map[string][]string {
		out := map[string][]string{}
		for name, set := range groupsOf(list) {
			for m := range set {
				out[name] = append(out[name], m)
			}
		}
		return out
	}
	// The Snapshot every example evaluation runs against: the example network configuration's groups and
	// the default currency list.
	snap, err := engine.NewSnapshot(ammav07.Configuration{Digest: fmt.Sprint(config["configurationDigest"]),
		MinorUnits: minorUnits, JurisdictionGroups: groupMembers(asList(config["jurisdictionGroups"]))})
	if err != nil {
		fmt.Println(err)
		os.Exit(2)
	}
	jurisdictionGroups := groupsOf(asList(config["jurisdictionGroups"]))

	// referenceData resolves the datasets and jurisdiction groups a definition needs, as the
	// specification orders the checks. It returns "" and the bound dataset values when all resolve,
	// or the obligation verdict and reason code otherwise.
	referenceData := func(p prepared, refs []any, groups map[string]map[string]bool, at time.Time) (map[string]any, string, string) {
		values := map[string]any{}
		names := p.method.Groups()
		if p.appliesWhen != nil {
			names = append(names, p.appliesWhen.Groups()...)
		}
		for _, g := range names {
			if _, ok := groups[g]; !ok {
				return nil, "NOT_MET", "reference-data-missing"
			}
		}
		for _, in := range p.specs {
			if in["source"] != "dataset" {
				continue
			}
			var ref map[string]any
			for _, r := range refs {
				if asMap(r)["datasetKey"] == in["key"] {
					ref = asMap(r)
				}
			}
			if ref == nil {
				return nil, "NOT_MET", "reference-data-missing"
			}
			ds, ok := datasetsByDigest[fmt.Sprint(ref["digest"])]
			if !ok {
				return nil, "UNDETERMINED", "dataset-unavailable"
			}
			from, e1 := time.Parse(time.RFC3339Nano, fmt.Sprint(ds["asOf"]))
			until, e2 := time.Parse(time.RFC3339Nano, fmt.Sprint(ds["validUntil"]))
			if e1 != nil || e2 != nil || at.Before(from) || at.After(until) {
				return nil, "NOT_MET", "evidence-expired"
			}
			if ds["datasetKey"] != in["key"] || ds["valueType"] != in["valueType"] {
				return nil, "UNDETERMINED", "input-invalid"
			}
			values[in["inputName"].(string)] = ds["value"]
		}
		return values, "", ""
	}

	// checkObligationNode checks an obligation node: exactly an evaluation leaf, a provenance leaf and
	// one withheld-caveats leaf per non-public class, with the recorded content.
	checkObligationNode := func(what string, nodes map[string]map[string]any, nodeHash string, leaf map[string]any, withheld map[string][]any, def map[string]any) {
		on := nodes[nodeHash]
		c.ok(on != nil && on["nodeType"] == "obligation", what+": obligation node present")
		if on == nil {
			return
		}
		kinds := map[string]int{}
		for _, ch := range asList(on["childHashes"]) {
			n := nodes[fmt.Sprint(ch)]
			if n == nil {
				c.ok(false, what+": obligation child present", ch)
				continue
			}
			lt := fmt.Sprint(n["leafType"])
			content := asMap(n["content"])
			switch lt {
			case "obligation-evaluation":
				c.ok(reflect.DeepEqual(normalize(content), normalize(leaf)), what+": evaluation leaf content matches cel-go")
			case "provenance":
				c.ok(reflect.DeepEqual(normalize(content), normalize(ammav07.ProvenanceLeaf(def))), what+": provenance leaf carries the definition's provenance",
					def["id"])
			case "withheld-caveats":
				cls := fmt.Sprint(content["disclosureClass"])
				lt += ":" + cls
				salt, err := base64.RawURLEncoding.DecodeString(fmt.Sprint(content["salt"]))
				c.ok(err == nil && len(salt) >= 16, what+": withheld-caveats salt is at least 16 bytes", cls)
				c.ok(n["disclosureClass"] == cls, what+": withheld-caveats leaf has its own disclosure class", cls)
				c.ok(reflect.DeepEqual(normalize(content["caveats"]), normalize(withheld[cls])), what+": withheld caveats match cel-go", cls)
			}
			kinds[lt]++
		}
		c.ok(len(asList(on["childHashes"])) == 5 && kinds["obligation-evaluation"] == 1 && kinds["provenance"] == 1 &&
			kinds["withheld-caveats:restricted"] == 1 && kinds["withheld-caveats:confidential"] == 1 && kinds["withheld-caveats:internal"] == 1,
			what+": obligation node has its five leaves", kinds)
	}
	// checkDecision re-derives every obligation evaluation of a decision from the CEL methods and checks the
	// Decision Artifact, its actionHash and its evidence tree against them.
	checkDecision := func(label string, request, artifact, ahi map[string]any, atts []any, nodeList []any) {
		tx := asMap(request["transactionDescriptor"])
		txMsg, err := snap.BindMessage("TransactionDescriptor", tx)
		c.ok(err == nil, label+": transaction descriptor binds in canonical form", err)
		subject := asMap(artifact["credentialSubject"])
		c.ok(subject["configurationDigest"] == config["configurationDigest"], label+": the Decision Artifact names the network configuration")
		requestedAt, _ := request["requestedAt"].(string)
		reqTime, err := time.Parse(time.RFC3339Nano, requestedAt)
		c.ok(err == nil && subject["requestedAt"] == requestedAt, label+": requestedAt is recorded in the Decision Artifact")
		c.ok(digest(jcs(ahi)) == subject["actionHash"], label+": actionHash recomputed from actionHashInput")
		c.ok(ahi["requestedAt"] == requestedAt, label+": actionHash binds requestedAt")
		for _, k := range []string{"mode", "initiation", "approval", "initiator"} {
			c.ok(reflect.DeepEqual(normalize(ahi[k]), normalize(request[k])), label+": actionHash binds the request's "+k)
		}
		// pickPartyData returns the one item a party-data input binds: from the home operator of the
		// named party, from an attestation bound to this action or, if the input is reusable, from a
		// reusable attestation, valid at requestedAt. Exactly one item may carry the key, and an input
		// that requires customer aggregation needs an item attested with it.
		pickPartyData := func(in map[string]any) (map[string]any, bool) {
			party := asMap(tx[fmt.Sprint(in["party"])])
			reusable, _ := in["reusable"].(bool)
			var found []map[string]any
			for _, a := range atts {
				am := asMap(a)
				cs := asMap(am["credentialSubject"])
				if am["issuer"] != party["homeOperator"] || cs["id"] != party["id"] {
					continue
				}
				if ah, bound := cs["actionHash"]; bound {
					if ah != subject["actionHash"] {
						continue
					}
				} else if !reusable {
					continue
				}
				from, e1 := time.Parse(time.RFC3339Nano, fmt.Sprint(am["validFrom"]))
				until, e2 := time.Parse(time.RFC3339Nano, fmt.Sprint(am["validUntil"]))
				if e1 != nil || e2 != nil || reqTime.Before(from) || reqTime.After(until) {
					continue
				}
				for _, it := range asList(cs["partyData"]) {
					if asMap(it)["key"] == in["key"] {
						found = append(found, asMap(it))
					}
				}
			}
			if len(found) != 1 {
				return nil, false
			}
			if in["aggregation"] == "customer" && found[0]["aggregation"] != "customer" {
				return nil, false
			}
			return found[0], true
		}
		// The published evidence tree, indexed by node hash.
		treeNodes := map[string]map[string]any{}
		for _, n := range nodeList {
			treeNodes[fmt.Sprint(asMap(n)["nodeHash"])] = asMap(n)
		}
		// evaluateObligation binds a definition's inputs for the example action and evaluates its method.
		evaluateObligation := func(id string, p prepared) (string, []any, map[string][]any) {
			dsValues, v, rc := referenceData(p, asList(config["datasets"]), jurisdictionGroups, reqTime)
			c.ok(v == "" && rc == "", label+": reference data resolves", id, v, rc)
			act := map[string]any{}
			for _, in := range p.specs {
				name, vt, key := in["inputName"].(string), in["valueType"].(string), fmt.Sprint(in["key"])
				var w any
				switch in["source"] {
				case "transaction":
					if key == "transaction" {
						w = tx
					} else if v, ok := tx[key]; ok {
						w = v
					} else {
						w = ""
					}
				case "request":
					if v, ok := request[key]; ok {
						w = v
					} else {
						w = "" // an absent request field binds as the empty string
					}
				case "dataset":
					w = dsValues[name]
				case "party-data":
					item, ok := pickPartyData(in)
					c.ok(ok, label+": exactly one party data item for the input", id, name)
					if fmt.Sprint(in["field"]) == "asOf" {
						w = item["asOf"]
					} else {
						c.ok(item["valueType"] == vt, label+": party data supplied with the declared valueType", id, key)
						w = item["value"]
					}
				default:
					c.ok(false, label+": example input source handled", id, in["source"])
				}
				v, err := snap.Bind(vt, normalize(w))
				c.ok(err == nil, label+": example input binds", id, name, err)
				act[name] = v
			}
			out := snap.Evaluate(ctx, p.method, act, p.caveatCodes)
			c.ok(out.Undetermined == "", label+": example method evaluates", id, out.Undetermined)
			if out.Undetermined != "" {
				return "UNDETERMINED", []any{}, nil
			}
			return ammav07.RecordCaveats(p.def, out.Result["verdict"].(string), asList(out.Result["caveats"]))
		}
		recorded := map[string]map[string]any{}
		var order []string
		for _, e := range asList(subject["obligationsEvaluated"]) {
			em := asMap(e)
			recorded[em["definitionDigest"].(string)] = em
			order = append(order, em["obligationType"].(string)+"\x00"+em["definitionDigest"].(string))
		}
		c.ok(sort.StringsAreSorted(order), label+": obligationsEvaluated ordered by obligationType, then definitionDigest")
		type evaluated struct {
			key, verdict string
			caveats      []any
		}
		var evals []evaluated
		for id, p := range defs {
			if !scenario[id] {
				continue
			}
			dd := digest(jcs(p.def))
			if p.appliesWhen != nil {
				applies, failed := snap.AppliesWhen(ctx, p.appliesWhen, txMsg)
				c.ok(failed == nil && applies, label+": appliesWhen is true for the example action", id)
			}
			verdict, public, withheld := evaluateObligation(id, p)
			otype := p.def["obligationType"].(string)
			rec, found := recorded[dd]
			c.ok(found, label+": definitionDigest recorded in the Decision Artifact", id, dd)
			if found {
				c.ok(rec["obligationVerdict"] == verdict, label+": obligationVerdict matches cel-go", id, rec["obligationVerdict"], verdict)
				c.ok(reflect.DeepEqual(normalize(rec["caveats"]), normalize(public)) || (rec["caveats"] == nil && len(public) == 0),
					label+": public caveats match cel-go", id)
				leaf := map[string]any{"obligationType": otype, "definitionDigest": dd,
					"methodDigest": asMap(p.def["method"])["methodDigest"], "obligationVerdict": verdict}
				if len(public) > 0 {
					leaf["caveats"] = public
				}
				if verdict == "NOT_MET" {
					leaf["reasonCodes"] = []any{"obligation-not-met"}
				}
				checkObligationNode(label, treeNodes, fmt.Sprint(rec["nodeHash"]), leaf, withheld, p.def)
			}
			evals = append(evals, evaluated{otype + "\x00" + dd, verdict, public})
		}
		sort.Slice(evals, func(i, j int) bool { return evals[i].key < evals[j].key })
		agg, anyCav := "MET", []any{}
		for _, e := range evals {
			anyCav = append(anyCav, e.caveats...)
		}
		for _, e := range evals {
			if e.verdict == "NOT_MET" {
				agg = "NOT_MET"
			}
		}
		if agg != "NOT_MET" {
			for _, e := range evals {
				if e.verdict == "UNDETERMINED" {
					agg = "UNDETERMINED"
				}
			}
		}
		if agg == "MET" && len(anyCav) > 0 {
			agg = "MET_WITH_CAVEATS"
		}
		c.ok(subject["verdict"] == agg, label+": aggregate verdict matches cel-go", subject["verdict"], agg)
		c.ok(reflect.DeepEqual(normalize(subject["caveats"]), normalize(anyCav)) || (subject["caveats"] == nil && len(anyCav) == 0),
			label+": subject caveats (public only) match cel-go")
		// The inputs branch records the configuration's datasets and the jurisdiction groups used.
		inputLeaves := map[string][]map[string]any{}
		for _, n := range treeNodes {
			if lt, ok := n["leafType"].(string); ok {
				inputLeaves[lt] = append(inputLeaves[lt], asMap(n["content"]))
			}
		}
		for _, r := range asList(config["datasets"]) {
			rm := asMap(r)
			hit := false
			for _, l := range inputLeaves["dataset-input"] {
				hit = hit || (l["datasetKey"] == rm["datasetKey"] && l["digest"] == rm["digest"])
			}
			c.ok(hit, label+": dataset-input leaf for the configuration's dataset", rm["datasetKey"])
		}
		for _, g := range asList(config["jurisdictionGroups"]) {
			hit := false
			for _, l := range inputLeaves["jurisdiction-group-input"] {
				hit = hit || reflect.DeepEqual(normalize(l), normalize(g))
			}
			c.ok(hit, label+": jurisdiction-group-input leaf for the group used", asMap(g)["name"])
		}
		tl := inputLeaves["transaction-input"]
		c.ok(len(tl) == 1 && reflect.DeepEqual(normalize(tl[0]["initiator"]), normalize(request["initiator"])) && tl[0]["approval"] == request["approval"],
			label+": transaction-input leaf records the request-level fields")
	}
	request := asMap(ex["evaluationRequest"])
	subject := asMap(asMap(ex["decisionArtifact"])["credentialSubject"])
	requestedAt, _ := request["requestedAt"].(string)
	reqTime, _ := time.Parse(time.RFC3339Nano, requestedAt)
	atts := asList(ex["partyDataAttestations"])
	checkDecision("example decision", request, asMap(ex["decisionArtifact"]), asMap(ex["actionHashInput"]), atts, asList(ex["evidenceTree"]))
	// The simple MET and NOT_MET decisions: the same checks, for other actions in the batch.
	wantVerdict := map[string]string{"metDecisionExample": "MET", "notMetDecisionExample": "NOT_MET"}
	for _, k := range []string{"metDecisionExample", "notMetDecisionExample"} {
		e := asMap(ex[k])
		c.ok(e != nil, k+": present")
		art := asMap(e["decisionArtifact"])
		checkDecision(k, asMap(e["evaluationRequest"]), art, asMap(e["actionHashInput"]), asList(e["partyDataAttestations"]), asList(e["evidenceTree"]))
		c.ok(asMap(art["credentialSubject"])["verdict"] == wantVerdict[k], k+": verdict", asMap(art["credentialSubject"])["verdict"])
	}

	// Funds library vectors.
	for _, v := range asList(ex["fundsLibraryVectors"]) {
		vm := asMap(v)
		desc, expr, expect := vm["description"], vm["expression"].(string), asMap(vm["expect"])
		x, err := engine.Library(expr)
		if err != nil {
			c.ok(false, "library vector compiles", desc, err)
			continue
		}
		got, kind := snap.Eval(ctx, x)
		isErr := kind != ""
		switch {
		case expect["error"] != nil:
			c.ok(isErr && kind == expect["error"], "library vector errors with its errorKind", desc, kind, expect["error"])
		case expect["bool"] != nil:
			c.ok(!isErr && got.Value() == expect["bool"], "library vector bool", desc, got, expect["bool"])
		case expect["int"] != nil:
			c.ok(!isErr && fmt.Sprint(got.Value()) == expect["int"], "library vector int", desc, got, expect["int"])
		case expect["string"] != nil:
			c.ok(!isErr && got.Value() == expect["string"], "library vector string", desc, got, expect["string"])
		default:
			var res any
			if !isErr {
				res = normalize(ammav07.FundsFromMessage(got.Value().(proto.Message).ProtoReflect()).JSON())
			}
			c.ok(!isErr && reflect.DeepEqual(res, normalize(expect["funds"])), "library vector funds", desc, res, expect["funds"])
		}
	}

	// Method vectors.
	for _, v := range asList(ex["methodVectors"]) {
		vm := asMap(v)
		p := defs[vm["definitionId"].(string)]
		act := map[string]any{}
		var bindErr error
		for _, in := range p.specs {
			name := in["inputName"].(string)
			val, err := snap.Bind(p.inputs[name], normalize(asMap(vm["inputs"])[name]))
			if err != nil && bindErr == nil {
				bindErr = err
			}
			act[name] = val
		}
		var out ammav07.Outcome
		if bindErr != nil {
			out = ammav07.BindFailure(bindErr)
		} else {
			out = snap.Evaluate(ctx, p.method, act, p.caveatCodes)
		}
		c.ok(reflect.DeepEqual(normalize(out), normalize(vm["expect"])), "method vector", vm["description"], normalize(out), normalize(vm["expect"]))
	}

	// Evidence trees: recompute every node hash from the published nodes, check child ordering, and
	// check that each artifact's rootHash, inputsHash and obligationsHash are the tree's.
	decodeDigest := func(d string) []byte {
		b, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(d, "u"))
		return b
	}
	checkTree := func(what string, nodes []any, sub map[string]any) {
		have := map[string]map[string]any{}
		for _, n := range nodes {
			nm := asMap(n)
			var h string
			if lt, isLeaf := nm["leafType"]; isLeaf {
				h = digest(append([]byte{0}, jcs(map[string]any{"leafType": lt, "content": nm["content"]})...))
			} else {
				ch := asList(nm["childHashes"])
				if ch == nil {
					ch = []any{}
				}
				for i := 1; i < len(ch); i++ {
					c.ok(bytes.Compare(decodeDigest(fmt.Sprint(ch[i-1])), decodeDigest(fmt.Sprint(ch[i]))) < 0, what+": childHashes sorted by decoded multihash")
				}
				h = digest(append([]byte{1}, jcs(map[string]any{"nodeType": nm["nodeType"], "label": nm["label"], "childHashes": ch})...))
			}
			c.ok(h == nm["nodeHash"], what+": node hash recomputes", nm["nodeHash"])
			have[h] = nm
		}
		root := have[fmt.Sprint(sub["rootHash"])]
		c.ok(root != nil && root["nodeType"] == "root", what+": rootHash is the tree's root")
		if root != nil {
			ch := asList(root["childHashes"])
			c.ok(len(ch) == 2, what+": the root has exactly two children")
			kinds := map[any]any{}
			for _, x := range ch {
				if n := have[fmt.Sprint(x)]; n != nil {
					kinds[n["nodeType"]] = x
				}
			}
			c.ok(kinds["inputs-branch"] == sub["inputsHash"] && kinds["obligations-branch"] == sub["obligationsHash"],
				what+": inputsHash and obligationsHash are the root's two branches")
		}
	}
	checkTree("example decision", asList(ex["evidenceTree"]), subject)
	for _, k := range []string{"metDecisionExample", "notMetDecisionExample"} {
		e := asMap(ex[k])
		checkTree(k, asList(e["evidenceTree"]), asMap(asMap(e["decisionArtifact"])["credentialSubject"]))
		for _, pe := range asList(e["partyDataEvidence"]) {
			pm := asMap(pe)
			salt, _ := base64.RawURLEncoding.DecodeString(fmt.Sprint(pm["salt"]))
			evidence, _ := base64.RawURLEncoding.DecodeString(fmt.Sprint(pm["evidence"]))
			matched := false
			for _, a := range asList(e["partyDataAttestations"]) {
				if asMap(a)["id"] != pm["attestationId"] {
					continue
				}
				for _, it := range asList(asMap(asMap(a)["credentialSubject"])["partyData"]) {
					if asMap(it)["key"] == pm["key"] {
						matched = asMap(it)["evidenceDigest"] == commit(salt, evidence)
					}
				}
			}
			c.ok(matched, k+": evidenceDigest = digest(salt || evidence)", pm["key"])
		}
	}
	checkTree("malformed request", asList(ex["malformedRequestEvidenceTree"]), asMap(asMap(ex["malformedRequestArtifact"])["credentialSubject"]))

	// An unevaluated request beyond a structural limit: a batch whose total amount is outside int64. Its
	// raw bytes parse, its amount is well formed, and every operator records UNDETERMINED with
	// limit-exceeded; the Quorum Presentation carries that shared deterministic code.
	lim := asMap(ex["limitExceededRequest"])
	rawLimit := []byte(lim["rawRequest"].(string))
	var limReq map[string]any
	c.ok(json.Unmarshal(rawLimit, &limReq) == nil, "limit request: the raw request parses")
	limTx := asMap(limReq["transactionDescriptor"])
	_, limErr := snap.BindMessage("TransactionDescriptor", normalize(limTx))
	limOut := ammav07.BindFailure(limErr)
	c.ok(limErr != nil && limOut.Undetermined == "limit-exceeded" && limOut.ErrorKind == "funds-range",
		"limit request: the batch total is beyond the Funds range (limit-exceeded, funds-range)", limOut)
	deterministic := map[string]bool{"invalid-definition": true, "input-invalid": true, "method-error": true, "limit-exceeded": true}
	shared := ""
	for i, a := range asList(lim["decisionArtifacts"]) {
		sub := asMap(asMap(a)["credentialSubject"])
		c.ok(sub["actionHash"] == digest(rawLimit), "limit request: actionHash is the digest of the raw request bytes")
		c.ok(sub["verdict"] == "UNDETERMINED" && reflect.DeepEqual(normalize(sub["reasonCodes"]), []any{"limit-exceeded"}) && sub["errorKind"] == limOut.ErrorKind,
			"limit request: artifact is UNDETERMINED with limit-exceeded and its errorKind")
		c.ok(sub["transactionDescriptor"] == nil && sub["obligationsEvaluated"] == nil, "limit request: an unevaluated request has no transaction descriptor or obligations")
		checkTree(fmt.Sprintf("limit request %d", i), asList(lim["evidenceTree"]), sub)
		code := fmt.Sprint(asList(sub["reasonCodes"])[0])
		if i == 0 {
			shared = code
		} else if shared != code {
			shared = ""
		}
	}
	lq := asMap(lim["quorumPresentation"])
	want := "quorum-not-met"
	if deterministic[shared] {
		want = shared
	}
	c.ok(lq["overallVerdict"] == "UNDETERMINED" && reflect.DeepEqual(normalize(lq["reasonCodes"]), []any{want}),
		"limit request: the Quorum Presentation carries the shared deterministic reason code", lq["reasonCodes"])

	// Party-data evidence: the salted commitment in each party data item matches the retained raw evidence.
	for _, pe := range asList(ex["partyDataEvidence"]) {
		pm := asMap(pe)
		salt, e1 := base64.RawURLEncoding.DecodeString(fmt.Sprint(pm["salt"]))
		evidence, e2 := base64.RawURLEncoding.DecodeString(fmt.Sprint(pm["evidence"]))
		c.ok(e1 == nil && e2 == nil && len(salt) >= 16, "party-data evidence decodes, salt at least 16 bytes")
		matched := false
		for _, a := range atts {
			am := asMap(a)
			if am["id"] != pm["attestationId"] {
				continue
			}
			for _, it := range asList(asMap(am["credentialSubject"])["partyData"]) {
				im := asMap(it)
				if im["key"] == pm["key"] {
					matched = im["evidenceDigest"] == commit(salt, evidence)
				}
			}
		}
		c.ok(matched, "evidenceDigest = digest(salt || evidence)", pm["key"])
	}

	// The obligation examples: re-evaluate each method in cel-go, then check the recorded obligation
	// evaluation, its evaluation leaf (with errorKind when an evaluation error occurred), its provenance
	// leaf, its withheld-caveats leaves and every node hash.
	for _, key := range []string{"notMetObligationExample", "withheldCaveatExample", "personalRuleExample", "limitExceededObligationExample"} {
		exm := asMap(ex[key])
		p := defs[exm["definitionId"].(string)]
		act := map[string]any{}
		for name, vt := range p.inputs {
			v, err := snap.Bind(vt, normalize(asMap(exm["inputs"])[name]))
			c.ok(err == nil, key+": input binds", name, err)
			act[name] = v
		}
		out := snap.Evaluate(ctx, p.method, act, p.caveatCodes)
		dd := digest(jcs(p.def))
		leaf := map[string]any{"obligationType": p.def["obligationType"], "definitionDigest": dd,
			"methodDigest": asMap(p.def["method"])["methodDigest"]}
		var verdict string
		var public []any
		withheld := map[string][]any{"restricted": {}, "confidential": {}, "internal": {}}
		if out.Undetermined != "" {
			verdict = "UNDETERMINED"
			leaf["reasonCodes"] = []any{out.Undetermined}
			leaf["errorKind"] = out.ErrorKind
		} else {
			verdict, public, withheld = ammav07.RecordCaveats(p.def, out.Result["verdict"].(string), asList(out.Result["caveats"]))
			if len(public) > 0 {
				leaf["caveats"] = public
			}
			if verdict == "NOT_MET" {
				leaf["reasonCodes"] = []any{"obligation-not-met"}
			}
		}
		leaf["obligationVerdict"] = verdict
		ev := asMap(exm["obligationEvaluation"])
		c.ok(ev["obligationVerdict"] == verdict && ev["definitionDigest"] == dd, key+": verdict and definitionDigest recorded", ev["obligationVerdict"], verdict)
		c.ok(reflect.DeepEqual(normalize(ev["caveats"]), normalize(public)) || (ev["caveats"] == nil && len(public) == 0), key+": public caveats match cel-go")
		c.ok(reflect.DeepEqual(normalize(ev["reasonCodes"]), normalize(leaf["reasonCodes"])), key+": reason code")
		c.ok(ev["errorKind"] == leaf["errorKind"], key+": errorKind", ev["errorKind"], leaf["errorKind"])
		c.ok(reflect.DeepEqual(normalize(exm["evaluationLeafContent"]), normalize(leaf)), key+": evaluation leaf content recomputed in cel-go")
		exNodes := map[string]map[string]any{}
		for _, n := range asList(exm["nodes"]) {
			nm := asMap(n)
			var h string
			if lt, isLeaf := nm["leafType"]; isLeaf {
				h = digest(append([]byte{0}, jcs(map[string]any{"leafType": lt, "content": nm["content"]})...))
			} else {
				h = digest(append([]byte{1}, jcs(map[string]any{"nodeType": nm["nodeType"], "label": nm["label"], "childHashes": asList(nm["childHashes"])})...))
			}
			c.ok(h == nm["nodeHash"], key+": node hash recomputes")
			exNodes[h] = nm
		}
		checkObligationNode(key, exNodes, fmt.Sprint(ev["nodeHash"]), leaf, withheld, p.def)
	}

	// Reference data vectors: datasets and jurisdiction groups resolved from a network configuration.
	for _, v := range asList(ex["referenceDataVectors"]) {
		vm := asMap(v)
		p := defs[vm["definitionId"].(string)]
		at, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(vm["requestedAt"]))
		_, verdict, rc := referenceData(p, asList(vm["datasets"]), groupsOf(asList(vm["jurisdictionGroups"])), at)
		expect := asMap(vm["expect"])
		if expect["bound"] == true {
			c.ok(verdict == "", "reference data vector binds", vm["description"], verdict, rc)
		} else {
			c.ok(verdict == expect["obligationVerdict"] && rc == expect["reasonCode"], "reference data vector", vm["description"], verdict, rc)
		}
	}

	// appliesWhen vectors.
	for _, v := range asList(ex["appliesWhenVectors"]) {
		vm := asMap(v)
		p := defs[vm["definitionId"].(string)]
		m, err := snap.BindMessage("TransactionDescriptor", normalize(vm["transaction"]))
		c.ok(err == nil, "appliesWhen vector binds", vm["description"], err)
		got, failed := snap.AppliesWhen(ctx, p.appliesWhen, m)
		c.ok(failed == nil && got == vm["expect"].(bool), "appliesWhen vector", vm["description"], got)
	}

	// Profile vectors.
	for _, v := range asList(ex["profileVectors"]) {
		vm := asMap(v)
		var x *ammav07.Expression
		if vm["environment"] == "appliesWhen" {
			x = engine.AppliesWhen(vm["expression"].(string))
		} else {
			inputs := map[string]string{}
			for k, t := range asMap(vm["inputs"]) {
				inputs[k] = t.(string)
			}
			x = engine.Method(vm["expression"].(string), inputs)
		}
		rules := x.Violations()
		if os.Getenv("AMMA_VERBOSE") != "" {
			fmt.Printf("  %-55v %v\n", vm["description"], rules)
		}
		if vm["valid"] == true {
			c.ok(len(rules) == 0, "profile vector accepted", vm["description"], rules)
		} else {
			hit := false
			for _, r := range rules {
				hit = hit || r == vm["rule"]
			}
			c.ok(hit, "profile vector rejected by its rule", vm["description"], vm["rule"], rules)
		}
	}

	// Binding vectors: the canonical JSON form of every valueType.
	for _, v := range asList(ex["bindingVectors"]) {
		vm := asMap(v)
		_, err := snap.Bind(vm["valueType"].(string), expand(normalize(vm["value"])))
		c.ok((err == nil) == (vm["valid"] == true), "binding vector", vm["description"], err)
		if err != nil {
			got := ammav07.BindFailure(err)
			c.ok(got.Undetermined == vm["reasonCode"] && (got.ErrorKind == "" && vm["errorKind"] == nil || got.ErrorKind == vm["errorKind"]),
				"binding vector reason code and errorKind", vm["description"], got)
		}
	}

	// Interchange vectors: the exact mappings between Funds and decimal strings, ISO 20022 amounts, minor
	// units, binary64 doubles and google.type.Money, implemented here independently of the build script.
	for _, v := range asList(ex["interchangeVectors"]) {
		vm := asMap(v)
		expect := asMap(vm["expect"])
		var got map[string]any
		if from, ok := vm["from"].(string); ok {
			in := asList(normalize(vm["input"]))
			var f ammav07.Funds
			var kind string
			switch from {
			case "decimal":
				f, kind = snap.FromDecimal(in[0].(string), in[1].(string))
			case "iso20022":
				f, kind = snap.FromIso20022(in[0].(string), in[1].(string))
			case "minor-units":
				f, kind = snap.FromMinorUnits(in[0].(string), in[1].(string))
			case "binary64-shortest":
				f, kind = snap.FromBinary64(in[0].(string), in[1].(string))
			case "money":
				f, kind = snap.FromMoney(in[0].(string), int64(in[1].(float64)), in[2].(string))
			}
			if kind != "" {
				got = map[string]any{"error": kind}
			} else {
				got = map[string]any{"funds": f.JSON()}
			}
		} else {
			fv, err := snap.Bind("Funds", normalize(vm["funds"]))
			c.ok(err == nil, "interchange vector Funds binds", vm["description"])
			if err != nil {
				continue
			}
			f := ammav07.FundsFromMessage(fv.(proto.Message).ProtoReflect())
			switch vm["to"] {
			case "decimal":
				got = map[string]any{"value": f.Decimal()}
			case "iso20022":
				text, kind := snap.ToIso20022(f)
				if kind != "" {
					got = map[string]any{"error": kind}
				} else {
					got = map[string]any{"text": text, "ccy": f.Code}
				}
			case "minor-units":
				n, kind := snap.ToMinorUnits(f)
				if kind != "" {
					got = map[string]any{"error": kind}
				} else {
					got = map[string]any{"value": n}
				}
			}
		}
		c.ok(reflect.DeepEqual(normalize(got), normalize(expect)), "interchange vector", vm["description"], got, expect)
	}

	// Long-running operators: the structural limits as published, configuration selection, the replay rule
	// and key validity.
	exn := asMap(normalize(ex)) // numbers as float64
	lim6 := asMap(exn["limits"])
	c.ok(fmt.Sprint(lim6["maxListItems"]) == fmt.Sprint(ammav07.MaxListItems) && fmt.Sprint(lim6["maxStringBytes"]) == fmt.Sprint(ammav07.MaxStringBytes) &&
		fmt.Sprint(lim6["maxComprehensionDepth"]) == fmt.Sprint(ammav07.MaxComprehensionDepth) && fmt.Sprint(lim6["maxSourceBytes"]) == fmt.Sprint(ammav07.MaxSourceBytes) &&
		fmt.Sprint(lim6["maxScale"]) == fmt.Sprint(ammav07.MaxScale), "the published limits are the package's", lim6)
	parseTime := func(s any) time.Time {
		t, err := time.Parse(time.RFC3339Nano, fmt.Sprint(s))
		c.ok(err == nil, "timestamp parses", s)
		return t
	}
	for _, v := range asList(exn["configurationSelectionVectors"]) {
		vm := asMap(v)
		var headers []ammav07.ConfigurationHeader
		for _, cfg := range asList(vm["configurations"]) {
			cm := asMap(cfg)
			headers = append(headers, ammav07.ConfigurationHeader{Version: int64(cm["configurationVersion"].(float64)), EffectiveFrom: parseTime(cm["effectiveFrom"])})
		}
		i, err := ammav07.SelectConfiguration(headers, parseTime(vm["requestedAt"]))
		expect := asMap(vm["expect"])
		switch {
		case expect["invalid"] == true:
			c.ok(err != nil && !errors.Is(err, ammav07.ErrNoConfiguration), "configuration selection rejects the set", vm["description"], err)
		case expect["reasonCode"] != nil:
			c.ok(errors.Is(err, ammav07.ErrNoConfiguration) && expect["reasonCode"] == ammav07.ReasonConfigUnavailable, "configuration selection", vm["description"], err)
		default:
			c.ok(err == nil && float64(headers[i].Version) == expect["configurationVersion"], "configuration selection", vm["description"], i, err)
		}
	}
	// The example network configuration is the one the selection rule picks for the example request.
	cfgn := asMap(exn["networkConfiguration"])
	selHeaders := []ammav07.ConfigurationHeader{{Version: int64(cfgn["configurationVersion"].(float64)), EffectiveFrom: parseTime(cfgn["effectiveFrom"])}}
	_, selErr := ammav07.SelectConfiguration(selHeaders, reqTime)
	c.ok(selErr == nil, "the example network configuration is in force at the example request's requestedAt")
	rv := asMap(exn["replayVectors"])
	tolerance := time.Duration(rv["clockToleranceSeconds"].(float64)) * time.Second
	for _, sq := range asList(rv["sequences"]) {
		sm := asMap(sq)
		guard := ammav07.NewReplayGuard(tolerance)
		if r, ok := sm["resumedAt"]; ok {
			guard = ammav07.NewReplayGuardAfterLoss(tolerance, parseTime(r))
		}
		for _, e := range asList(sm["events"]) {
			em := asMap(e)
			got := guard.Check(parseTime(em["operatorTime"]), em["requesterId"].(string), em["nonce"].(string), em["requestId"].(string),
				em["actionHash"].(string), parseTime(em["requestedAt"]))
			c.ok(got == em["expect"], "replay vector", sm["description"], em["description"], got, em["expect"])
		}
	}
	// Every key in the examples carries its validity, and every signature in them was made while its key was
	// valid; the key validity vectors use the profile's current and retired keys.
	keysByVM := map[string]map[string]any{}
	for opID, k := range asMap(exn["keys"]) {
		keysByVM[opID+"#"+fmt.Sprint(asMap(k)["kid"])] = asMap(k)
	}
	profileKeys := map[string]map[string]any{}
	prof := asMap(exn["operatorProfile"])
	for _, k := range asList(prof["keys"]) {
		profileKeys[fmt.Sprint(asMap(k)["kid"])] = asMap(k)
		keysByVM[fmt.Sprint(prof["operatorId"])+"#"+fmt.Sprint(asMap(k)["kid"])] = asMap(k)
	}
	keyValid := func(k map[string]any, at time.Time) bool {
		var retired *time.Time
		if r, ok := k["retiredAt"]; ok {
			t := parseTime(r)
			retired = &t
		}
		return ammav07.KeyValidAt(parseTime(k["validFrom"]), retired, at)
	}
	for _, v := range asList(exn["keyValidityVectors"]) {
		vm := asMap(v)
		k := profileKeys[fmt.Sprint(vm["kid"])]
		c.ok(k != nil && keyValid(k, parseTime(vm["signedAt"])) == vm["expect"], "key validity vector", vm["description"])
	}
	signatures := 0
	var walkSigs func(v any)
	walkSigs = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if vmID, ok := x["verificationMethod"].(string); ok {
				at := x["created"]
				if at == nil {
					at = x["signedAt"]
				}
				if at != nil {
					k := keysByVM[vmID]
					c.ok(k != nil && keyValid(k, parseTime(at)), "signature made while its key was valid", vmID, at)
					signatures++
				}
			}
			for _, y := range x {
				walkSigs(y)
			}
		case []any:
			for _, y := range x {
				walkSigs(y)
			}
		}
	}
	walkSigs(exn)
	c.ok(signatures > 10, "the examples' signatures were checked against key validity", signatures)

	// JCS vectors: ParseJSON accepts exactly the valid inputs, and JCS gives the published canonical bytes.
	jv := asList(ex["jcsVectors"])
	for _, v := range jv {
		vm := asMap(v)
		raw, err := base64.RawURLEncoding.DecodeString(fmt.Sprint(vm["input"]))
		c.ok(err == nil, "jcs vector input decodes", vm["description"])
		parsed, perr := ammav07.ParseJSON(raw)
		var out []byte
		if perr == nil {
			out, perr = ammav07.JCS(parsed)
		}
		if vm["valid"] != true {
			c.ok(perr != nil, "jcs vector: invalid input rejected", vm["description"])
			continue
		}
		want, _ := base64.RawURLEncoding.DecodeString(fmt.Sprint(vm["canonical"]))
		c.ok(perr == nil && bytes.Equal(out, want) && digest(out) == vm["digest"], "jcs vector: canonical form", vm["description"], string(out))
	}
	c.ok(len(jv) >= 16, "the JCS vectors are present", len(jv))

	fmt.Printf("%d checks passed, %d failed\n", c.pass, c.fail)
	if c.fail > 0 {
		os.Exit(1)
	}
}
