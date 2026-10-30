// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammav07

import (
	"fmt"
	"math/big"
	"regexp"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Funds is a Funds value: amount + fraction × 10^-scale of the currency code, with the floor convention
// (fraction never negative). The zero value is not valid: Code is required.
type Funds struct {
	Amount   int64
	Fraction uint64
	Scale    uint32
	Code     string
}

var (
	ten            = big.NewInt(10)
	int64Min       = big.NewInt(-1 << 63)
	int64Max       = big.NewInt(1<<63 - 1)
	codeRe         = regexp.MustCompile(`^[A-Z]{3}$`)
	jurisdictionRe = regexp.MustCompile(`^[A-Z]{2}(-[A-Z0-9]{1,3})?$`)
	// The AMMA decimal grammar: ASCII digits, an optional leading '-', no exponent, grouping, leading
	// zero, '5.' or '.5'. A rate is a positive decimal of the same form, with no sign.
	decimalRe     = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)
	rateDecimalRe = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.[0-9]+)?$`)
)

// roundModes are the rounding modes of the specification's section "Rounding modes".
var roundModes = map[string]bool{"DOWN": true, "UP": true, "FLOOR": true, "CEILING": true, "HALF_UP": true, "HALF_DOWN": true, "HALF_EVEN": true}

// IsRoundingMode reports whether mode names one of the rounding modes.
func IsRoundingMode(mode string) bool { return roundModes[mode] }

func pow10(n int) *big.Int { return new(big.Int).Exp(ten, big.NewInt(int64(n)), nil) }

// FundsFromMessage reads a Funds message, generated or dynamic.
func FundsFromMessage(m protoreflect.Message) Funds {
	f := m.Descriptor().Fields()
	return Funds{m.Get(f.ByName("amount")).Int(), m.Get(f.ByName("fraction")).Uint(), uint32(m.Get(f.ByName("scale")).Uint()), m.Get(f.ByName("code")).String()}
}

// Check reports whether f satisfies the Funds constraints.
func (f Funds) Check() error {
	if f.Scale > MaxScale {
		return fmt.Errorf("scale %d outside 0..19", f.Scale)
	}
	if new(big.Int).SetUint64(f.Fraction).Cmp(pow10(int(f.Scale))) >= 0 {
		return fmt.Errorf("fraction %d not below 10^%d", f.Fraction, f.Scale)
	}
	if !codeRe.MatchString(f.Code) {
		return fmt.Errorf("code %q is not an ISO 4217 alphabetic code", f.Code)
	}
	return nil
}

// units returns the exact value of f in units of 10^-scale, for scale >= f.Scale: X(f, scale).
func (f Funds) units(scale uint32) *big.Int {
	v := new(big.Int).Mul(big.NewInt(f.Amount), pow10(int(scale)))
	return v.Add(v, new(big.Int).Mul(new(big.Int).SetUint64(f.Fraction), pow10(int(scale-f.Scale))))
}

// cmp compares two Funds values of the same code exactly.
func (f Funds) cmp(g Funds) int {
	scale := maxU(f.Scale, g.Scale)
	return f.units(scale).Cmp(g.units(scale))
}

// Decimal is the AMMA decimal of f with exactly f.Scale digits after the point: amma.decimal.
func (f Funds) Decimal() string {
	scale := int(f.Scale)
	units := f.units(f.Scale)
	neg := units.Sign() < 0
	digits := new(big.Int).Abs(units).String()
	for len(digits) < scale+1 {
		digits = "0" + digits
	}
	out := digits
	if scale > 0 {
		out = digits[:len(digits)-scale] + "." + digits[len(digits)-scale:]
	}
	if neg {
		out = "-" + out
	}
	return out
}

// JSON is the canonical proto3 JSON form of f, with default members omitted.
func (f Funds) JSON() map[string]any {
	out := map[string]any{"code": f.Code}
	if f.Amount != 0 {
		out["amount"] = fmt.Sprint(f.Amount)
	}
	if f.Fraction != 0 {
		out["fraction"] = fmt.Sprint(f.Fraction)
	}
	if f.Scale != 0 {
		out["scale"] = f.Scale
	}
	return out
}

// makeFunds builds the Funds value make(units, scale, code), with the floor convention, or the kind of
// limit it exceeds.
func makeFunds(units *big.Int, scale uint32, code string) (Funds, string) {
	if scale > MaxScale {
		return Funds{}, KindScaleRange
	}
	q, r := new(big.Int), new(big.Int)
	q.DivMod(units, pow10(int(scale)), r) // Euclidean: r >= 0, so q = floor(units / 10^scale)
	if q.Cmp(int64Min) < 0 || q.Cmp(int64Max) > 0 {
		return Funds{}, KindFundsRange
	}
	return Funds{q.Int64(), r.Uint64(), scale, code}, ""
}

// Message makes the Funds message for f.
func (t *Types) FundsMessage(f Funds) proto.Message {
	m := t.funds.New()
	fl := m.Descriptor().Fields()
	if f.Amount != 0 {
		m.Set(fl.ByName("amount"), protoreflect.ValueOfInt64(f.Amount))
	}
	if f.Fraction != 0 {
		m.Set(fl.ByName("fraction"), protoreflect.ValueOfUint64(f.Fraction))
	}
	if f.Scale != 0 {
		m.Set(fl.ByName("scale"), protoreflect.ValueOfUint32(f.Scale))
	}
	m.Set(fl.ByName("code"), protoreflect.ValueOfString(f.Code))
	return m.Interface()
}

// roundDiv returns numerator / denominator rounded to an integer by mode: round(numerator, denominator,
// mode). denominator > 0.
func roundDiv(numerator, denominator *big.Int, mode string) *big.Int {
	q, r := new(big.Int), new(big.Int)
	q.DivMod(numerator, denominator, r) // floor division for denominator > 0
	if r.Sign() == 0 {
		return q
	}
	up := func() *big.Int { return new(big.Int).Add(q, big.NewInt(1)) }
	pos := numerator.Sign() > 0
	switch mode {
	case "FLOOR":
		return q
	case "CEILING":
		return up()
	case "DOWN":
		if pos {
			return q
		}
		return up()
	case "UP":
		if pos {
			return up()
		}
		return q
	}
	switch new(big.Int).Mul(r, big.NewInt(2)).Cmp(denominator) {
	case -1:
		return q
	case 1:
		return up()
	}
	switch mode {
	case "HALF_UP":
		if pos {
			return up()
		}
		return q
	case "HALF_DOWN":
		if pos {
			return q
		}
		return up()
	default: // HALF_EVEN
		if q.Bit(0) == 0 {
			return q
		}
		return up()
	}
}

func maxU(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

// Rate is an exchange rate: num/den units of Quote per unit of Base.
type Rate struct {
	Base, Quote string
	Num, Den    int64
}

// RateFromMessage reads a Rate message, generated or dynamic.
func RateFromMessage(m protoreflect.Message) Rate {
	f := m.Descriptor().Fields()
	return Rate{m.Get(f.ByName("base")).String(), m.Get(f.ByName("quote")).String(), m.Get(f.ByName("num")).Int(), m.Get(f.ByName("den")).Int()}
}

// check applies the Rate constraints in the order the specification gives them: codes, then num and den,
// then membership of the effective currency list. It returns the error kind.
func (r Rate) check(minorUnits map[string]int) (string, error) {
	if !codeRe.MatchString(r.Base) || !codeRe.MatchString(r.Quote) || r.Base == r.Quote {
		return KindRateInvalid, fmt.Errorf("base and quote must be different ISO 4217 codes")
	}
	if r.Num <= 0 || r.Den <= 0 {
		return KindRateInvalid, fmt.Errorf("num and den must be positive")
	}
	if _, ok := minorUnits[r.Base]; !ok {
		return KindCurrencyNotListed, fmt.Errorf("%s is not in the effective currency list", r.Base)
	}
	if _, ok := minorUnits[r.Quote]; !ok {
		return KindCurrencyNotListed, fmt.Errorf("%s is not in the effective currency list", r.Quote)
	}
	return "", nil
}

// RateMessage makes the Rate message for r.
func (t *Types) RateMessage(r Rate) proto.Message {
	m := t.rate.New()
	fl := m.Descriptor().Fields()
	m.Set(fl.ByName("base"), protoreflect.ValueOfString(r.Base))
	m.Set(fl.ByName("quote"), protoreflect.ValueOfString(r.Quote))
	m.Set(fl.ByName("num"), protoreflect.ValueOfInt64(r.Num))
	m.Set(fl.ByName("den"), protoreflect.ValueOfInt64(r.Den))
	return m.Interface()
}

// parseDecimal reads an AMMA decimal as units × 10^-digits, with digits the number written after the point.
func parseDecimal(s string, re *regexp.Regexp) (*big.Int, int, bool) {
	if !re.MatchString(s) {
		return nil, 0, false
	}
	neg := s[0] == '-'
	if neg {
		s = s[1:]
	}
	whole, frac := s, ""
	for i := range s {
		if s[i] == '.' {
			whole, frac = s[:i], s[i+1:]
			break
		}
	}
	units, _ := new(big.Int).SetString(whole+frac, 10)
	if neg && units.Sign() == 0 {
		return nil, 0, false // negative zero
	}
	if neg {
		units.Neg(units)
	}
	return units, len(frac), true
}

// fundsFromDecimal is amma.funds(decimal, code) and, with scale >= 0, amma.funds(decimal, code, scale).
func fundsFromDecimal(decimal, code string, scale int, minorUnits map[string]int) (Funds, string) {
	units, digits, ok := parseDecimal(decimal, decimalRe)
	if !ok {
		return Funds{}, KindCelError
	}
	if digits > MaxScale {
		return Funds{}, KindScaleRange
	}
	minor, listed := minorUnits[code]
	if !listed {
		return Funds{}, KindCurrencyNotListed
	}
	target := scale
	if scale < 0 {
		target = digits
		if minor > digits {
			target = minor
		}
	} else if scale > MaxScale {
		return Funds{}, KindScaleRange
	} else if digits > scale {
		return Funds{}, KindCelError
	}
	return makeFunds(new(big.Int).Mul(units, pow10(target-digits)), uint32(target), code)
}

// convert is amma.convert: value × num/den in the rate's quote currency, rounded once by mode to scale (or,
// when scale < 0, to the quote currency's minor unit).
func convert(value Funds, rate Rate, scale int64, mode string, minorUnits map[string]int) (Funds, string) {
	if kind, err := rate.check(minorUnits); err != nil {
		return Funds{}, kind
	}
	if value.Code != rate.Base {
		return Funds{}, KindCurrencyMismatch
	}
	if scale < 0 {
		scale = int64(minorUnits[rate.Quote])
	}
	if scale > MaxScale {
		return Funds{}, KindScaleRange
	}
	if !roundModes[mode] {
		return Funds{}, KindCelError
	}
	numerator := new(big.Int).Mul(value.units(value.Scale), big.NewInt(rate.Num))
	numerator.Mul(numerator, pow10(int(scale)))
	denominator := new(big.Int).Mul(big.NewInt(rate.Den), pow10(int(value.Scale)))
	return makeFunds(roundDiv(numerator, denominator, mode), uint32(scale), rate.Quote)
}
