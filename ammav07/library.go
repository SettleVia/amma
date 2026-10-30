// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammav07

import (
	"fmt"
	"math/big"
	"regexp"
	"strings"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"google.golang.org/protobuf/proto"
)

var (
	fundsT  = cel.ObjectType(Package + ".Funds")
	rateT   = cel.ObjectType(Package + ".Rate")
	txT     = cel.ObjectType(Package + ".TransactionDescriptor")
	resultT = cel.ObjectType(Package + ".Result")
	kindRe  = regexp.MustCompile(`amma\[([a-z-]+)\]`)
)

// kindErr is an evaluation error of the given errorKind.
func kindErr(kind, format string, args ...any) ref.Val {
	return types.NewErr("amma["+kind+"]: "+format, args...)
}

// binder gives the Funds library the types it makes and, at evaluation, the Snapshot it reads. The
// checking environments have no Snapshot: they only type-check, so their functions are never called.
// A binder is complete before its environment evaluates anything and is never changed afterwards.
type binder struct {
	types   *Types
	snap    *Snapshot // nil in checking environments
	adapter types.Adapter
}

func (b *binder) minorUnits() map[string]int {
	if b.snap == nil {
		return nil
	}
	return b.snap.minorUnits
}

func (b *binder) fundsVal(f Funds, kind string) ref.Val {
	if kind != "" {
		return kindErr(kind, "result outside the Funds range")
	}
	return b.adapter.NativeToValue(b.types.FundsMessage(f))
}

func fundsArg(v ref.Val) (Funds, ref.Val) {
	m, ok := v.Value().(proto.Message)
	if !ok || m.ProtoReflect().Descriptor().FullName() != Package+".Funds" {
		return Funds{}, kindErr(KindCelError, "expected %s.Funds", Package)
	}
	f := FundsFromMessage(m.ProtoReflect())
	if err := f.Check(); err != nil {
		return f, kindErr(KindFundsInvalid, "invalid Funds: %v", err)
	}
	return f, nil
}

func twoFunds(a, b ref.Val) (Funds, Funds, ref.Val) {
	fa, e := fundsArg(a)
	if e != nil {
		return fa, fa, e
	}
	fb, e := fundsArg(b)
	if e != nil {
		return fa, fb, e
	}
	if fa.Code != fb.Code {
		return fa, fb, kindErr(KindCurrencyMismatch, "currency codes differ")
	}
	return fa, fb, nil
}

func rateArg(v ref.Val, minorUnits map[string]int) (Rate, ref.Val) {
	m, ok := v.Value().(proto.Message)
	if !ok || m.ProtoReflect().Descriptor().FullName() != Package+".Rate" {
		return Rate{}, kindErr(KindCelError, "expected %s.Rate", Package)
	}
	r := RateFromMessage(m.ProtoReflect())
	if kind, err := r.check(minorUnits); err != nil {
		return r, kindErr(kind, "invalid Rate: %v", err)
	}
	return r, nil
}

func comparator(name string, test func(int) bool) cel.EnvOption {
	return cel.Function("amma."+name, cel.Overload("amma_"+name+"_funds_funds", []*cel.Type{fundsT, fundsT}, cel.BoolType,
		cel.BinaryBinding(func(a, b ref.Val) ref.Val {
			fa, fb, e := twoFunds(a, b)
			if e != nil {
				return e
			}
			return types.Bool(test(fa.cmp(fb)))
		})))
}

// library is the Funds library and the jurisdiction functions, bound to b.
func (b *binder) library() []cel.EnvOption {
	return []cel.EnvOption{
		comparator("eq", func(c int) bool { return c == 0 }),
		comparator("ne", func(c int) bool { return c != 0 }),
		comparator("lt", func(c int) bool { return c < 0 }),
		comparator("le", func(c int) bool { return c <= 0 }),
		comparator("gt", func(c int) bool { return c > 0 }),
		comparator("ge", func(c int) bool { return c >= 0 }),
		cel.Function("amma.sameCode", cel.Overload("amma_sameCode_funds_funds", []*cel.Type{fundsT, fundsT}, cel.BoolType,
			cel.BinaryBinding(func(left, right ref.Val) ref.Val {
				fl, e := fundsArg(left)
				if e != nil {
					return e
				}
				fr, e := fundsArg(right)
				if e != nil {
					return e
				}
				return types.Bool(fl.Code == fr.Code)
			}))),
		cel.Function("amma.add", cel.Overload("amma_add_funds_funds", []*cel.Type{fundsT, fundsT}, fundsT,
			cel.BinaryBinding(func(left, right ref.Val) ref.Val {
				fl, fr, e := twoFunds(left, right)
				if e != nil {
					return e
				}
				scale := maxU(fl.Scale, fr.Scale)
				return b.fundsVal(makeFunds(new(big.Int).Add(fl.units(scale), fr.units(scale)), scale, fl.Code))
			}))),
		cel.Function("amma.sub", cel.Overload("amma_sub_funds_funds", []*cel.Type{fundsT, fundsT}, fundsT,
			cel.BinaryBinding(func(left, right ref.Val) ref.Val {
				fl, fr, e := twoFunds(left, right)
				if e != nil {
					return e
				}
				scale := maxU(fl.Scale, fr.Scale)
				return b.fundsVal(makeFunds(new(big.Int).Sub(fl.units(scale), fr.units(scale)), scale, fl.Code))
			}))),
		cel.Function("amma.mulRatio",
			cel.Overload("amma_mulRatio_funds_int_int_string", []*cel.Type{fundsT, cel.IntType, cel.IntType, cel.StringType}, fundsT,
				cel.FunctionBinding(func(args ...ref.Val) ref.Val {
					value, e := fundsArg(args[0])
					if e != nil {
						return e
					}
					return b.mulRatio(value, int64(args[1].(types.Int)), int64(args[2].(types.Int)), uint64(value.Scale), string(args[3].(types.String)))
				})),
			cel.Overload("amma_mulRatio_funds_int_int_uint_string", []*cel.Type{fundsT, cel.IntType, cel.IntType, cel.UintType, cel.StringType}, fundsT,
				cel.FunctionBinding(func(args ...ref.Val) ref.Val {
					value, e := fundsArg(args[0])
					if e != nil {
						return e
					}
					return b.mulRatio(value, int64(args[1].(types.Int)), int64(args[2].(types.Int)), uint64(args[3].(types.Uint)), string(args[4].(types.String)))
				}))),
		cel.Function("amma.convert",
			cel.Overload("amma_convert_funds_rate_string", []*cel.Type{fundsT, rateT, cel.StringType}, fundsT,
				cel.FunctionBinding(func(args ...ref.Val) ref.Val {
					return b.convert(args[0], args[1], -1, string(args[2].(types.String)))
				})),
			cel.Overload("amma_convert_funds_rate_uint_string", []*cel.Type{fundsT, rateT, cel.UintType, cel.StringType}, fundsT,
				cel.FunctionBinding(func(args ...ref.Val) ref.Val {
					scale := uint64(args[2].(types.Uint))
					if scale > MaxScale {
						scale = MaxScale + 1 // reported as scale-range by convert, after the rate checks
					}
					return b.convert(args[0], args[1], int64(scale), string(args[3].(types.String)))
				}))),
		cel.Function("amma.funds",
			cel.Overload("amma_funds_string_string", []*cel.Type{cel.StringType, cel.StringType}, fundsT,
				cel.BinaryBinding(func(decimal, code ref.Val) ref.Val {
					return b.fundsVal(fundsFromDecimal(string(decimal.(types.String)), string(code.(types.String)), -1, b.minorUnits()))
				})),
			cel.Overload("amma_funds_string_string_uint", []*cel.Type{cel.StringType, cel.StringType, cel.UintType}, fundsT,
				cel.FunctionBinding(func(args ...ref.Val) ref.Val {
					scale := uint64(args[2].(types.Uint))
					if scale > MaxScale {
						return kindErr(KindScaleRange, "scale above 19")
					}
					return b.fundsVal(fundsFromDecimal(string(args[0].(types.String)), string(args[1].(types.String)), int(scale), b.minorUnits()))
				}))),
		cel.Function("amma.rate",
			cel.Overload("amma_rate_string_string_string", []*cel.Type{cel.StringType, cel.StringType, cel.StringType}, rateT,
				cel.FunctionBinding(func(args ...ref.Val) ref.Val {
					units, digits, ok := parseDecimal(string(args[2].(types.String)), rateDecimalRe)
					if !ok || units.Sign() <= 0 || digits > 18 || units.Cmp(int64Max) > 0 {
						return kindErr(KindCelError, "not a positive rate decimal")
					}
					return b.rateVal(Rate{string(args[0].(types.String)), string(args[1].(types.String)), units.Int64(), pow10(digits).Int64()})
				})),
			cel.Overload("amma_rate_string_string_int_int", []*cel.Type{cel.StringType, cel.StringType, cel.IntType, cel.IntType}, rateT,
				cel.FunctionBinding(func(args ...ref.Val) ref.Val {
					return b.rateVal(Rate{string(args[0].(types.String)), string(args[1].(types.String)), int64(args[2].(types.Int)), int64(args[3].(types.Int))})
				}))),
		cel.Function("amma.decimal", cel.Overload("amma_decimal_funds", []*cel.Type{fundsT}, cel.StringType,
			cel.UnaryBinding(func(value ref.Val) ref.Val {
				f, e := fundsArg(value)
				if e != nil {
					return e
				}
				return types.String(f.Decimal())
			}))),
		cel.Function("amma.country", cel.Overload("amma_country_string", []*cel.Type{cel.StringType}, cel.StringType,
			cel.UnaryBinding(func(jurisdiction ref.Val) ref.Val {
				j := string(jurisdiction.(types.String))
				if !jurisdictionRe.MatchString(j) {
					return kindErr(KindJurisdictionInvalid, "not a jurisdiction code")
				}
				return types.String(j[:2])
			}))),
		cel.Function("amma.inGroup", cel.Overload("amma_inGroup_string_string", []*cel.Type{cel.StringType, cel.StringType}, cel.BoolType,
			cel.BinaryBinding(func(jurisdiction, group ref.Val) ref.Val {
				j, g := string(jurisdiction.(types.String)), string(group.(types.String))
				if !jurisdictionRe.MatchString(j) {
					return kindErr(KindJurisdictionInvalid, "not a jurisdiction code")
				}
				if b.snap == nil {
					return kindErr(KindCelError, "no network configuration")
				}
				members, ok := b.snap.groups[g]
				if !ok {
					return kindErr(KindCelError, "undefined jurisdiction group")
				}
				return types.Bool(members[j[:2]])
			}))),
		cel.Function("amma.rescale", cel.Overload("amma_rescale_funds_uint_string", []*cel.Type{fundsT, cel.UintType, cel.StringType}, fundsT,
			cel.FunctionBinding(func(args ...ref.Val) ref.Val {
				value, e := fundsArg(args[0])
				if e != nil {
					return e
				}
				scale, mode := uint64(args[1].(types.Uint)), string(args[2].(types.String))
				if scale > MaxScale {
					return kindErr(KindScaleRange, "target scale above 19")
				}
				if !roundModes[mode] {
					return kindErr(KindCelError, "unknown rounding mode")
				}
				units := value.units(value.Scale)
				if uint32(scale) >= value.Scale {
					return b.fundsVal(makeFunds(units.Mul(units, pow10(int(uint32(scale)-value.Scale))), uint32(scale), value.Code))
				}
				return b.fundsVal(makeFunds(roundDiv(units, pow10(int(value.Scale-uint32(scale))), mode), uint32(scale), value.Code))
			}))),
	}
}

func (b *binder) mulRatio(value Funds, num, den int64, scale uint64, mode string) ref.Val {
	if den <= 0 {
		return kindErr(KindRatioInvalid, "den must be positive")
	}
	if scale > MaxScale {
		return kindErr(KindScaleRange, "target scale above 19")
	}
	if !roundModes[mode] {
		return kindErr(KindCelError, "unknown rounding mode")
	}
	// value × num/den in units of 10^-scale: X(value, value.scale) × num × 10^scale / (den × 10^value.scale)
	numerator := new(big.Int).Mul(value.units(value.Scale), big.NewInt(num))
	numerator.Mul(numerator, pow10(int(scale)))
	denominator := new(big.Int).Mul(big.NewInt(den), pow10(int(value.Scale)))
	return b.fundsVal(makeFunds(roundDiv(numerator, denominator, mode), uint32(scale), value.Code))
}

func (b *binder) convert(valueVal, rateVal ref.Val, scale int64, mode string) ref.Val {
	value, e := fundsArg(valueVal)
	if e != nil {
		return e
	}
	m, ok := rateVal.Value().(proto.Message)
	if !ok || m.ProtoReflect().Descriptor().FullName() != Package+".Rate" {
		return kindErr(KindCelError, "expected %s.Rate", Package)
	}
	f, kind := convert(value, RateFromMessage(m.ProtoReflect()), scale, mode, b.minorUnits())
	if kind != "" {
		return kindErr(kind, "%s", kind)
	}
	return b.fundsVal(f, "")
}

func (b *binder) rateVal(r Rate) ref.Val {
	if kind, err := r.check(b.minorUnits()); err != nil {
		return kindErr(kind, "%v", err)
	}
	return b.adapter.NativeToValue(b.types.RateMessage(r))
}

// errorKindOf classifies an evaluation error. Funds library errors carry their kind; a CEL integer,
// timestamp or duration result out of range is int-range; anything else is cel-error.
func errorKindOf(v ref.Val, err error) string {
	msg := ""
	if err != nil {
		msg = err.Error()
	} else if v != nil {
		msg = fmt.Sprint(v)
	}
	if m := kindRe.FindStringSubmatch(msg); m != nil {
		return m[1]
	}
	if strings.Contains(msg, "overflow") {
		return KindIntRange
	}
	return KindCelError
}
