// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammav07

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"
)

// newTestEngine loads the published amma-v0.7.proto from the folder above this package.
func newTestEngine(t *testing.T, opts Options) *Engine {
	t.Helper()
	file, err := LoadProto("../amma-v0.7.proto")
	if err != nil {
		t.Fatal(err)
	}
	typs, err := DynamicTypes(file)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(typs, opts)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

var testMinorUnits = map[string]int{"KES": 2, "USD": 2, "UGX": 0}

const groupMethod = `Result{verdict: amma.inGroup(country, "eac") && amma.ge(payment, amma.funds("100", "KES")) ? "MET" : "NOT_MET"}`

// Two configurations that differ in the members of a group, evaluated concurrently with one shared
// Expression: every evaluation sees exactly its own Snapshot. Run with -race.
func TestConcurrentSnapshots(t *testing.T) {
	e := newTestEngine(t, Options{})
	x := e.Method(groupMethod, map[string]string{"country": "string", "payment": "Funds"})
	if !x.Valid() {
		t.Fatal(x.Violations(), x.Err())
	}
	withKE, err := e.NewSnapshot(Configuration{Digest: "a", MinorUnits: testMinorUnits, JurisdictionGroups: map[string][]string{"eac": {"KE", "UG"}}})
	if err != nil {
		t.Fatal(err)
	}
	withoutKE, err := e.NewSnapshot(Configuration{Digest: "b", MinorUnits: testMinorUnits, JurisdictionGroups: map[string][]string{"eac": {"UG"}}})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		for _, c := range []struct {
			snap *Snapshot
			want string
		}{{withKE, "MET"}, {withoutKE, "NOT_MET"}} {
			wg.Add(1)
			go func(snap *Snapshot, want string) {
				defer wg.Done()
				payment, err := snap.Bind("Funds", map[string]any{"amount": "250", "scale": float64(2), "code": "KES"})
				if err != nil {
					t.Error(err)
					return
				}
				out := snap.Evaluate(context.Background(), x, map[string]any{"country": "KE-01", "payment": payment}, nil)
				if out.Undetermined != "" || out.Result["verdict"] != want {
					t.Errorf("snapshot %s: got %+v, want %s", snap.Digest(), out, want)
				}
			}(c.snap, c.want)
		}
	}
	wg.Wait()
}

// A Snapshot copies its configuration: changing the caller's maps afterwards changes nothing.
func TestSnapshotIsImmutable(t *testing.T) {
	e := newTestEngine(t, Options{})
	groups := map[string][]string{"eac": {"KE"}}
	units := map[string]int{"KES": 2}
	s, err := e.NewSnapshot(Configuration{MinorUnits: units, JurisdictionGroups: groups})
	if err != nil {
		t.Fatal(err)
	}
	groups["eac"] = nil
	delete(units, "KES")
	if !s.HasGroup("eac") {
		t.Fatal("group lost")
	}
	if m, ok := s.MinorUnit("KES"); !ok || m != 2 {
		t.Fatal("currency list changed")
	}
}

// Validation does not depend on the configuration, so the Engine caches it: one Expression per source.
func TestExpressionCache(t *testing.T) {
	e := newTestEngine(t, Options{})
	in := map[string]string{"country": "string", "payment": "Funds"}
	if e.Method(groupMethod, in) != e.Method(groupMethod, map[string]string{"payment": "Funds", "country": "string"}) {
		t.Fatal("the same method and declarations validated twice")
	}
	if e.Method(groupMethod, in) == e.Method(groupMethod, map[string]string{"country": "string", "payment": "Funds", "x": "int"}) {
		t.Fatal("different declarations share an Expression")
	}
}

const heavyMethod = `Result{verdict: tags.exists(t, tags.exists(u, u == t + "x")) ? "MET" : "NOT_MET"}`

func heavyInputs(t *testing.T, s *Snapshot) map[string]any {
	items := make([]any, MaxListItems)
	for i := range items {
		items[i] = "item"
	}
	v, err := s.Bind("list(string)", items)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"tags": v}
}

// The operator's own limits stop an evaluation, as resource-limit: a deadline on the context, or a cost
// limit on the Engine.
func TestResourceLimits(t *testing.T) {
	e := newTestEngine(t, Options{})
	x := e.Method(heavyMethod, map[string]string{"tags": "list(string)"})
	if !x.Valid() {
		t.Fatal(x.Violations())
	}
	s, _ := e.NewSnapshot(Configuration{MinorUnits: testMinorUnits})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if out := s.Evaluate(ctx, x, heavyInputs(t, s), nil); out.Undetermined != ReasonResourceLimit || out.ErrorKind != "" {
		t.Fatalf("deadline: got %+v", out)
	}
	limited := newTestEngine(t, Options{CostLimit: 100000})
	xl := limited.Method(heavyMethod, map[string]string{"tags": "list(string)"})
	sl, _ := limited.NewSnapshot(Configuration{MinorUnits: testMinorUnits})
	if out := sl.Evaluate(context.Background(), xl, heavyInputs(t, sl), nil); out.Undetermined != ReasonResourceLimit {
		t.Fatalf("cost limit: got %+v", out)
	}
}

// Size limits are structural: the same at every operator, recorded as limit-exceeded with size-range.
func TestSizeLimits(t *testing.T) {
	e := newTestEngine(t, Options{})
	s, _ := e.NewSnapshot(Configuration{MinorUnits: testMinorUnits})
	items := make([]any, MaxListItems+1)
	for i := range items {
		items[i] = ""
	}
	_, err := s.Bind("list(string)", items)
	if out := BindFailure(err); out.Undetermined != ReasonLimitExceeded || out.ErrorKind != KindSizeRange {
		t.Fatalf("got %+v", out)
	}
}

// The replay record stays bounded: entries older than the tolerance are dropped.
func TestReplayGuardIsBounded(t *testing.T) {
	g := NewReplayGuard(2 * time.Minute)
	start := time.Date(2026, 10, 12, 14, 0, 0, 0, time.UTC)
	for i := 0; i < 1000; i++ {
		now := start.Add(time.Duration(i) * time.Second)
		if r := g.Check(now, "r", string(rune('a'+i%26))+now.String(), "id", "h", now); r != ReplayAccepted {
			t.Fatal(r)
		}
	}
	if n := g.Len(); n > 121 {
		t.Fatalf("holding %d nonces, more than one tolerance's worth", n)
	}
}

// TestJCS checks the RFC 8785 cases where encoding/json differs: U+2028 and U+2029 are written literally,
// invalid UTF-8 and non-integer numbers are errors, and members sort by UTF-16 code units.
func TestJCS(t *testing.T) {
	for _, c := range []struct {
		in   any
		want string
	}{
		{"a b c", "\"a b c\""},
		{"\x00\x1f\b\t\n\f\r\x7f\u0080", `"\u0000\u001f\b\t\n\f\r` + "\x7f\u0080\""},
		{`"\/<>&`, `"\"\\/<>&"`},
		{map[string]any{"￿": 1, "\U0001F600": 2, "a": json.Number("-0")}, "{\"a\":0,\"\U0001F600\":2,\"￿\":1}"},
	} {
		got, err := JCS(c.in)
		if err != nil || string(got) != c.want {
			t.Errorf("JCS(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	for _, bad := range []any{"\xff", json.Number("1.0"), json.Number("1e2"), float64(1 << 53), 0.5, map[string]any{"\xff": 1}} {
		if _, err := JCS(bad); err == nil {
			t.Errorf("JCS(%#v) succeeded; want an error", bad)
		}
	}
	for _, bad := range []string{`{"a":1,"a":2}`, `"\ud800"`, `"\udc00"`, `"\ud800A"`, "\"\xff\"", `1.5`, `[1] 2`} {
		if _, err := ParseJSON([]byte(bad)); err == nil {
			t.Errorf("ParseJSON(%q) succeeded; want an error", bad)
		}
	}
	if v, err := ParseJSON([]byte(`{"m":"😀 \\u2028"}`)); err != nil || v.(map[string]any)["m"] != "\U0001F600 \\u2028" {
		t.Errorf("ParseJSON of a surrogate pair and an escaped backslash: %v, %v", v, err)
	}
}
