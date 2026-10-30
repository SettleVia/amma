// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammav07

import (
	"sort"
	"strings"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/types"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The closed function set: standard operators and functions with no double overloads, plus the Funds
// library. Overloads involving double and time-zone accessors are rejected separately.
var allowedFunctions = map[string]bool{
	"_+_": true, "_-_": true, "_*_": true, "_/_": true, "_%_": true, "-_": true, "!_": true,
	"_&&_": true, "_||_": true, "_?_:_": true, "_==_": true, "_!=_": true,
	"_<_": true, "_<=_": true, "_>_": true, "_>=_": true, "_[_]": true, "@in": true, "@not_strictly_false": true,
	"size": true, "contains": true, "startsWith": true, "endsWith": true,
	"string": true, "int": true, "uint": true, "bytes": true, "bool": true, "timestamp": true, "duration": true,
	"getFullYear": true, "getMonth": true, "getDayOfYear": true, "getDayOfMonth": true, "getDate": true,
	"getDayOfWeek": true, "getHours": true, "getMinutes": true, "getSeconds": true, "getMilliseconds": true,
	"amma.eq": true, "amma.ne": true, "amma.lt": true, "amma.le": true, "amma.gt": true, "amma.ge": true,
	"amma.sameCode": true, "amma.add": true, "amma.sub": true, "amma.mulRatio": true, "amma.rescale": true,
	"amma.convert": true, "amma.country": true, "amma.inGroup": true,
	"amma.funds": true, "amma.rate": true, "amma.decimal": true,
}

// fundsLiteralOK checks the arguments of amma.funds and amma.rate under the static rule funds-literal:
// decimals and currency codes are string literals of the right form, a scale is a uint literal, and the
// value is within its limits, so a bad amount is a definition error and never an evaluation error.
func fundsLiteralOK(name string, args []ast.Expr) bool {
	code := func(e ast.Expr) (string, bool) {
		c, ok := literalString(e)
		return c, ok && codeRe.MatchString(c)
	}
	switch name {
	case "amma.funds":
		s, ok := literalString(args[0])
		if !ok {
			return false
		}
		units, digits, ok := parseDecimal(s, decimalRe)
		if !ok || digits > MaxScale {
			return false
		}
		if _, ok := code(args[1]); !ok {
			return false
		}
		if len(args) == 3 {
			if args[2].Kind() != ast.LiteralKind {
				return false
			}
			scale, ok := args[2].AsLiteral().(types.Uint)
			if !ok || uint64(scale) > MaxScale || digits > int(scale) {
				return false
			}
		}
		_, kind := makeFunds(units, uint32(digits), "XXX")
		return kind == ""
	case "amma.rate":
		b, ok1 := code(args[0])
		q, ok2 := code(args[1])
		if !ok1 || !ok2 || b == q {
			return false
		}
		if len(args) == 3 {
			s, ok := literalString(args[2])
			if !ok {
				return false
			}
			units, digits, ok := parseDecimal(s, rateDecimalRe)
			return ok && units.Sign() > 0 && digits <= 18 && units.Cmp(int64Max) <= 0
		}
	}
	return true
}

// literalString returns the value of e if it is a string literal.
func literalString(e ast.Expr) (string, bool) {
	if e.Kind() == ast.LiteralKind {
		if s, ok := e.AsLiteral().(types.String); ok {
			return string(s), true
		}
	}
	return "", false
}

// groupsUsed returns the jurisdiction group names an expression passes to amma.inGroup.
func groupsUsed(checked *cel.Ast) []string {
	var out []string
	ast.PostOrderVisit(checked.NativeRep().Expr(), ast.NewExprVisitor(func(e ast.Expr) {
		if e.Kind() == ast.CallKind && e.AsCall().FunctionName() == "amma.inGroup" {
			if g, ok := literalString(e.AsCall().Args()[1]); ok {
				out = append(out, g)
			}
		}
	}))
	return out
}

func forbiddenType(t *types.Type) string {
	switch t.Kind() {
	case types.DoubleKind:
		return "no-double"
	case types.DynKind, types.AnyKind:
		return "no-dyn"
	}
	for _, p := range t.Parameters() {
		if r := forbiddenType(p); r != "" {
			return r
		}
	}
	return ""
}

// fundsBearing reports whether t is Funds, a message that contains Funds directly or transitively, or a
// list or map of such types. CEL's == on these compares fields, not values.
func (e *Engine) fundsBearing(t *types.Type) bool {
	if t.Kind() == types.StructKind {
		if md := e.types.Message(strings.TrimPrefix(t.TypeName(), Package+".")); md != nil && containsFunds(md, map[protoreflect.FullName]bool{}) {
			return true
		}
	}
	for _, p := range t.Parameters() {
		if e.fundsBearing(p) {
			return true
		}
	}
	return false
}

func containsFunds(md protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool) bool {
	if md.FullName() == Package+".Funds" {
		return true
	}
	if seen[md.FullName()] {
		return false
	}
	seen[md.FullName()] = true
	fields := md.Fields()
	for i := 0; i < fields.Len(); i++ {
		f := fields.Get(i)
		if f.Message() != nil && containsFunds(f.Message(), seen) {
			return true
		}
	}
	return false
}

// isBind reports whether a comprehension is the expansion of cel.bind: it ranges over an empty list and
// runs once, so it does not count toward comprehension depth.
func isBind(c ast.ComprehensionExpr) bool { return c.IterVar() == "#unused" }

// comprehensionDepth returns how deeply comprehensions nest in e: how many comprehensions iterate around
// the most deeply nested part of the expression. cel.bind does not count.
func comprehensionDepth(e ast.Expr) int {
	deepest := 0
	visit := func(children ...ast.Expr) {
		for _, c := range children {
			if d := comprehensionDepth(c); d > deepest {
				deepest = d
			}
		}
	}
	switch e.Kind() {
	case ast.CallKind:
		call := e.AsCall()
		if call.IsMemberFunction() {
			visit(call.Target())
		}
		visit(call.Args()...)
	case ast.ComprehensionKind:
		// The range, the accumulator's initial value and the result are evaluated once; the loop
		// condition and step once per item, so only they are nested inside the comprehension.
		c := e.AsComprehension()
		visit(c.IterRange(), c.AccuInit(), c.Result())
		inner := 0
		for _, x := range []ast.Expr{c.LoopCondition(), c.LoopStep()} {
			if d := comprehensionDepth(x); d > inner {
				inner = d
			}
		}
		if !isBind(c) {
			inner++
		}
		if inner > deepest {
			deepest = inner
		}
	case ast.ListKind:
		visit(e.AsList().Elements()...)
	case ast.MapKind:
		for _, en := range e.AsMap().Entries() {
			me := en.AsMapEntry()
			visit(me.Key(), me.Value())
		}
	case ast.StructKind:
		for _, f := range e.AsStruct().Fields() {
			visit(f.AsStructField().Value())
		}
	case ast.SelectKind:
		visit(e.AsSelect().Operand())
	}
	return deepest
}

// validate compiles src in env and applies the AMMA CEL profile's static rules. declared is the set of
// variables the environment declares, for the bind-shadowing rule. It returns the names of the rules
// violated (empty when the expression is valid) and the checked AST.
func (e *Engine) validate(env *cel.Env, src string, want *cel.Type, declared map[string]*cel.Type) ([]string, *cel.Ast) {
	if len(src) > MaxSourceBytes {
		return []string{"size"}, nil
	}
	checked, iss := env.Compile(src)
	if iss != nil && iss.Err() != nil {
		return []string{"type-check"}, nil
	}
	found := map[string]bool{}
	if !checked.OutputType().IsExactType(want) {
		found["result-type"] = true
	}
	native := checked.NativeRep()
	if comprehensionDepth(native.Expr()) > MaxComprehensionDepth {
		found["comprehension-depth"] = true
	}
	// cel.bind expands to a comprehension over an empty list literal, whose type is list(dyn); that
	// literal is part of the macro, not of the method, so it is exempt from the no-dyn rule.
	bindRanges := map[int64]bool{}
	ast.PostOrderVisit(native.Expr(), ast.NewExprVisitor(func(x ast.Expr) {
		if x.Kind() == ast.ComprehensionKind && isBind(x.AsComprehension()) {
			bindRanges[x.AsComprehension().IterRange().ID()] = true
		}
	}))
	for id, t := range native.TypeMap() {
		if bindRanges[id] {
			continue
		}
		if r := forbiddenType(t); r != "" {
			found[r] = true
		}
	}
	ast.PostOrderVisit(native.Expr(), ast.NewExprVisitor(func(x ast.Expr) {
		switch x.Kind() {
		case ast.LiteralKind:
			if _, isDouble := x.AsLiteral().(types.Double); isDouble {
				found["no-double"] = true
			}
		case ast.CallKind:
			call := x.AsCall()
			name := call.FunctionName()
			if name == "_==_" || name == "_!=_" || name == "@in" {
				for _, arg := range call.Args() {
					if e.fundsBearing(native.GetType(arg.ID())) {
						found["no-funds-equality"] = true
					}
				}
			}
			if !allowedFunctions[name] {
				found["closed-function-set"] = true
			}
			for _, id := range native.GetOverloadIDs(x.ID()) {
				if strings.Contains(id, "double") {
					found["no-double"] = true
				}
				if strings.Contains(id, "_with_tz") || strings.Contains(id, "_tz") {
					found["no-time-zone"] = true
				}
				if strings.Contains(id, "dyn") {
					found["no-dyn"] = true
				}
			}
			// The rounding mode is always the last argument of amma.mulRatio, amma.rescale and amma.convert.
			if name == "amma.mulRatio" || name == "amma.rescale" || name == "amma.convert" {
				args := call.Args()
				lit, _ := literalString(args[len(args)-1])
				if !roundModes[lit] {
					found["rounding-mode-literal"] = true
				}
			}
			// Funds and Rate values are constructed only by amma.funds and amma.rate, from literals.
			if name == "amma.funds" || name == "amma.rate" {
				if !fundsLiteralOK(name, call.Args()) {
					found["funds-literal"] = true
				}
			}
			// The group of amma.inGroup is a string literal, so the groups a definition needs are known
			// before evaluation.
			if name == "amma.inGroup" {
				if _, ok := literalString(call.Args()[1]); !ok {
					found["group-literal"] = true
				}
			}
		case ast.StructKind:
			// No Funds or Rate message literal: amma.funds and amma.rate are the only constructors.
			if t := native.GetType(x.ID()); t != nil && (t.TypeName() == Package+".Funds" || t.TypeName() == Package+".Rate") {
				found["funds-literal"] = true
			}
		case ast.ComprehensionKind:
			c := x.AsComprehension()
			if _, shadows := declared[c.AccuVar()]; isBind(c) && (shadows || c.AccuVar() == "transaction") {
				found["bind-shadowing"] = true
			}
			if native.GetType(c.IterRange().ID()).Kind() == types.MapKind && native.GetType(x.ID()).Kind() == types.ListKind {
				found["no-map-to-list"] = true
			}
		}
	}))
	rules := make([]string, 0, len(found))
	for r := range found {
		rules = append(rules, r)
	}
	sort.Strings(rules)
	return rules, checked
}
