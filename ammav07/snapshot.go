// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammav07

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/interpreter"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Configuration is what an evaluation reads from the effective network configuration.
type Configuration struct {
	// Digest is the configuration's configurationDigest, recorded in every Decision Artifact.
	Digest string
	// MinorUnits is the effective currency list: each code's minor unit.
	MinorUnits map[string]int
	// JurisdictionGroups maps each group name to its member country codes.
	JurisdictionGroups map[string][]string
}

// Snapshot is an immutable view of one network configuration, against which evaluations run. It is safe
// for concurrent use, and caches a program for each expression it evaluates.
type Snapshot struct {
	engine     *Engine
	digest     string
	minorUnits map[string]int
	groups     map[string]map[string]bool
	runtime    *cel.Env
	programs   sync.Map // expression key -> cel.Program
}

// NewSnapshot makes a Snapshot of a configuration. It copies the configuration, so later changes to c do
// not affect it.
func (e *Engine) NewSnapshot(c Configuration) (*Snapshot, error) {
	s := &Snapshot{engine: e, digest: c.Digest, minorUnits: map[string]int{}, groups: map[string]map[string]bool{}}
	for code, m := range c.MinorUnits {
		s.minorUnits[code] = m
	}
	for name, members := range c.JurisdictionGroups {
		set := map[string]bool{}
		for _, m := range members {
			set[m] = true
		}
		s.groups[name] = set
	}
	env, err := e.env(&binder{types: e.types, snap: s}, nil)
	if err != nil {
		return nil, err
	}
	s.runtime = env
	return s, nil
}

// Digest returns the configuration digest of the Snapshot.
func (s *Snapshot) Digest() string { return s.digest }

// HasGroup reports whether the configuration defines a jurisdiction group.
func (s *Snapshot) HasGroup(name string) bool { _, ok := s.groups[name]; return ok }

// MinorUnit returns a currency's minor unit in the effective currency list.
func (s *Snapshot) MinorUnit(code string) (int, bool) { m, ok := s.minorUnits[code]; return m, ok }

func (s *Snapshot) program(x *Expression) (cel.Program, error) {
	if p, ok := s.programs.Load(x.key); ok {
		return p.(cel.Program), nil
	}
	opts := []cel.ProgramOption{cel.InterruptCheckFrequency(s.engine.opts.InterruptCheckFrequency)}
	if s.engine.opts.CostLimit > 0 {
		opts = append(opts, cel.CostLimit(s.engine.opts.CostLimit))
	}
	p, err := s.runtime.Program(x.ast, opts...)
	if err != nil {
		return nil, err
	}
	actual, _ := s.programs.LoadOrStore(x.key, p)
	return actual.(cel.Program), nil
}

// Outcome is what evaluating a method yields: the method's Result in its canonical JSON form, or an
// UNDETERMINED reason code with, for an evaluation error, its errorKind.
type Outcome struct {
	Result       map[string]any `json:"result,omitempty"`
	Undetermined string         `json:"undetermined,omitempty"`
	ErrorKind    string         `json:"errorKind,omitempty"`
}

// Failed is the outcome of an evaluation error of the given kind.
func Failed(kind string) Outcome { return Outcome{Undetermined: ReasonFor(kind), ErrorKind: kind} }

// BindFailure is the outcome of an input that does not bind: limit-exceeded for a well-formed value beyond
// a structural limit, input-invalid for any other.
func BindFailure(err error) Outcome {
	if le, ok := AsLimitError(err); ok {
		return Failed(le.Kind)
	}
	return Outcome{Undetermined: ReasonInputInvalid}
}

// eval runs an expression, mapping the operator's own interruptions to resource-limit.
func (s *Snapshot) eval(ctx context.Context, x *Expression, act map[string]any) (v ref.Val, out *Outcome) {
	if x.ast == nil || x.err != nil || len(x.violations) > 0 {
		return nil, &Outcome{Undetermined: ReasonInvalidDefinition}
	}
	prg, err := s.program(x)
	if err != nil {
		return nil, &Outcome{Undetermined: ReasonInvalidDefinition}
	}
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(interpreter.EvalCancelledError); ok {
				v, out = nil, &Outcome{Undetermined: ReasonResourceLimit}
				return
			}
			panic(r)
		}
	}()
	v, _, err = prg.ContextEval(ctx, act)
	if ctx.Err() != nil || isCancelled(err) || (v != nil && types.IsError(v) && strings.Contains(fmt.Sprint(v), "operation interrupted")) {
		return nil, &Outcome{Undetermined: ReasonResourceLimit}
	}
	if err != nil || types.IsError(v) {
		o := Failed(errorKindOf(v, err))
		return nil, &o
	}
	return v, nil
}

func isCancelled(err error) bool {
	var c interpreter.EvalCancelledError
	return err != nil && (errors.As(err, &c) || strings.Contains(err.Error(), "operation cancelled") || strings.Contains(err.Error(), "operation interrupted"))
}

// Evaluate runs a method against bound inputs and checks its Result: the verdict is MET or NOT_MET, and
// every caveat code is declared (caveatCodes) and has a prefix that allows the verdict. The context and
// the Engine's cost limit bound the evaluation; stopping it gives resource-limit.
func (s *Snapshot) Evaluate(ctx context.Context, x *Expression, inputs map[string]any, caveatCodes map[string]bool) Outcome {
	v, failed := s.eval(ctx, x, inputs)
	if failed != nil {
		return *failed
	}
	m, ok := v.Value().(proto.Message)
	if !ok || string(m.ProtoReflect().Descriptor().FullName()) != Package+".Result" {
		return Failed(KindResultInvalid)
	}
	b, _ := protojson.Marshal(m)
	var res map[string]any
	_ = json.Unmarshal(b, &res)
	verdict, _ := res["verdict"].(string)
	caveats, _ := res["caveats"].([]any)
	if verdict != "MET" && verdict != "NOT_MET" {
		return Failed(KindResultInvalid)
	}
	for _, c := range caveats {
		cm, _ := c.(map[string]any)
		code, _ := cm["code"].(string)
		if code == "" || !caveatCodes[code] || !PrefixAllows(code, verdict) {
			return Failed(KindResultInvalid)
		}
	}
	return Outcome{Result: res}
}

// AppliesWhen evaluates an appliesWhen expression against a bound transaction descriptor. An error is
// reported as an Outcome: the definition is then treated as applying, and the obligation is UNDETERMINED.
func (s *Snapshot) AppliesWhen(ctx context.Context, x *Expression, transaction proto.Message) (bool, *Outcome) {
	v, failed := s.eval(ctx, x, map[string]any{"transaction": transaction})
	if failed != nil {
		return true, failed
	}
	b, ok := v.(types.Bool)
	if !ok {
		o := Failed(KindResultInvalid)
		return true, &o
	}
	return bool(b), nil
}

// Eval evaluates an expression with no variables, such as a Funds library vector, returning the value or
// its error kind.
func (s *Snapshot) Eval(ctx context.Context, x *Expression) (ref.Val, string) {
	prg, err := s.program(x)
	if err != nil {
		return nil, KindCelError
	}
	v, _, err := prg.ContextEval(ctx, map[string]any{})
	if err != nil || types.IsError(v) {
		return nil, errorKindOf(v, err)
	}
	return v, ""
}
