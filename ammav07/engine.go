// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammav07

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/ext"
)

// Options configures an Engine's own resource limits. They are the operator's: an evaluation stopped by
// them is UNDETERMINED with resource-limit, which other operators may not share.
type Options struct {
	// CostLimit, if not zero, stops an evaluation whose cel-go runtime cost exceeds it.
	CostLimit uint64
	// InterruptCheckFrequency is how many comprehension iterations pass between checks of the
	// evaluation's context. Zero means 100.
	InterruptCheckFrequency uint
}

// Engine holds what never changes for AMMA v0.7: its types, the checking environments and a cache of
// validated expressions. It is safe for concurrent use.
type Engine struct {
	types *Types
	opts  Options
	check *binder // the checking environments' binder: no Snapshot
	aw    *cel.Env
	cache sync.Map // expression key -> *Expression
}

// NewEngine makes an Engine for the given types.
func NewEngine(t *Types, opts Options) (*Engine, error) {
	if opts.InterruptCheckFrequency == 0 {
		opts.InterruptCheckFrequency = 100
	}
	e := &Engine{types: t, opts: opts, check: &binder{types: t}}
	aw, err := e.env(e.check, map[string]*cel.Type{"transaction": txT})
	if err != nil {
		return nil, err
	}
	e.aw = aw
	return e, nil
}

// Types returns the Engine's types.
func (e *Engine) Types() *Types { return e.types }

// env builds a CEL environment with the AMMA profile's options, the Funds library bound to b, and the
// given variables. Runtime environments (one per Snapshot) declare no variables: a program planned from a
// checked expression needs only the function bindings.
func (e *Engine) env(b *binder, vars map[string]*cel.Type) (*cel.Env, error) {
	opts := []cel.EnvOption{
		cel.Container(Package),
		cel.TypeDescs(e.types.file),
		cel.CrossTypeNumericComparisons(true),
		ext.Bindings(ext.BindingsVersion(0)), // cel.bind only
	}
	opts = append(opts, b.library()...)
	names := make([]string, 0, len(vars))
	for n := range vars {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		opts = append(opts, cel.Variable(n, vars[n]))
	}
	env, err := cel.NewEnv(opts...)
	if err != nil {
		return nil, err
	}
	b.adapter = env.CELTypeAdapter()
	return env, nil
}

// ValueType maps an input's valueType to its CEL type. The list is closed.
func ValueType(valueType string) (*cel.Type, error) {
	switch valueType {
	case "bool":
		return cel.BoolType, nil
	case "int":
		return cel.IntType, nil
	case "uint":
		return cel.UintType, nil
	case "string":
		return cel.StringType, nil
	case "bytes":
		return cel.BytesType, nil
	case "timestamp":
		return cel.TimestampType, nil
	case "duration":
		return cel.DurationType, nil
	case "Funds", "TransactionDescriptor", "DelegationChain", "MandateReference", "Rate", "Actor":
		return cel.ObjectType(Package + "." + valueType), nil
	case "list(string)":
		return cel.ListType(cel.StringType), nil
	case "list(int)":
		return cel.ListType(cel.IntType), nil
	case "list(Funds)":
		return cel.ListType(fundsT), nil
	}
	return nil, fmt.Errorf("unknown valueType %q", valueType)
}

// Expression is a method or appliesWhen expression, validated against the AMMA CEL profile. It is
// immutable and does not depend on any network configuration, so one Expression serves every Snapshot.
type Expression struct {
	key        string
	source     string
	inputs     map[string]string
	ast        *cel.Ast
	violations []string
	groups     []string
	err        error
}

// Valid reports whether the expression passed static validation.
func (x *Expression) Valid() bool { return x.err == nil && len(x.violations) == 0 }

// Violations returns the static rules the expression breaks, sorted (empty when valid).
func (x *Expression) Violations() []string { return append([]string(nil), x.violations...) }

// Groups returns the jurisdiction groups the expression passes to amma.inGroup.
func (x *Expression) Groups() []string { return append([]string(nil), x.groups...) }

// Err returns an error in the declarations themselves, such as an unknown valueType.
func (x *Expression) Err() error { return x.err }

// Method validates a method source with the given inputs (inputName to valueType). Results are cached by
// the source and declarations.
func (e *Engine) Method(source string, inputs map[string]string) *Expression {
	names := make([]string, 0, len(inputs))
	for n := range inputs {
		names = append(names, n)
	}
	sort.Strings(names)
	var kb strings.Builder
	kb.WriteString("method\x00")
	for _, n := range names {
		kb.WriteString(n + "\x01" + inputs[n] + "\x00")
	}
	key := Digest([]byte(kb.String() + "\x00" + source))
	if x, ok := e.cache.Load(key); ok {
		return x.(*Expression)
	}
	x := &Expression{key: key, source: source, inputs: inputs}
	vars := map[string]*cel.Type{}
	for _, n := range names {
		t, err := ValueType(inputs[n])
		if err != nil {
			x.err = err
			break
		}
		vars[n] = t
	}
	if x.err == nil {
		env, err := e.env(&binder{types: e.types}, vars)
		if err != nil {
			x.err = err
		} else {
			x.violations, x.ast = e.validate(env, source, resultT, vars)
			if x.ast != nil {
				x.groups = groupsUsed(x.ast)
			}
		}
	}
	actual, _ := e.cache.LoadOrStore(key, x)
	return actual.(*Expression)
}

// AppliesWhen validates an appliesWhen source. Results are cached by the source.
func (e *Engine) AppliesWhen(source string) *Expression {
	key := Digest([]byte("appliesWhen\x00\x00" + source))
	if x, ok := e.cache.Load(key); ok {
		return x.(*Expression)
	}
	x := &Expression{key: key, source: source, inputs: map[string]string{"transaction": "TransactionDescriptor"}}
	x.violations, x.ast = e.validate(e.aw, source, cel.BoolType, map[string]*cel.Type{"transaction": txT})
	if x.ast != nil {
		x.groups = groupsUsed(x.ast)
	}
	actual, _ := e.cache.LoadOrStore(key, x)
	return actual.(*Expression)
}

// Library compiles an expression with no variables, such as a Funds library vector, for evaluation with
// Snapshot.Eval. It is not validated against the profile.
func (e *Engine) Library(source string) (*Expression, error) {
	env, err := e.env(&binder{types: e.types}, nil)
	if err != nil {
		return nil, err
	}
	checked, iss := env.Compile(source)
	if iss != nil && iss.Err() != nil {
		return nil, iss.Err()
	}
	return &Expression{key: Digest([]byte("library\x00\x00" + source)), source: source, ast: checked}, nil
}
