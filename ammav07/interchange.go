// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammav07

import (
	"fmt"
	"math/big"
	"regexp"
	"strings"
)

// Interchange error kinds (specification section "Interchange errors").
const (
	IxFormInvalid       = "form-invalid"
	IxPrecisionExceeded = "precision-exceeded"
	IxTargetRange       = "target-range"
)

var (
	xsDecimalRe     = regexp.MustCompile(`^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)$`)
	binary64Re      = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)
	minorUnitsIntRe = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)
)

// exact maps units × 10^-digits exactly to the currency's minor unit, or reports precision-exceeded.
func (s *Snapshot) exact(units *big.Int, digits int, code string) (Funds, string) {
	minor, ok := s.minorUnits[code]
	if !ok {
		return Funds{}, KindCurrencyNotListed
	}
	if digits > minor {
		q, r := new(big.Int), new(big.Int)
		q.QuoRem(units, pow10(digits-minor), r)
		if r.Sign() != 0 {
			return Funds{}, IxPrecisionExceeded
		}
		units, digits = q, minor
	}
	return makeFunds(new(big.Int).Mul(units, pow10(minor-digits)), uint32(minor), code)
}

// FromDecimal is fromDecimal(decimal, code), which is amma.funds(decimal, code).
func (s *Snapshot) FromDecimal(decimal, code string) (Funds, string) {
	if _, _, ok := parseDecimal(decimal, decimalRe); !ok {
		return Funds{}, IxFormInvalid
	}
	return fundsFromDecimal(decimal, code, -1, s.minorUnits)
}

// xsdDigits writes units × 10^-digits with the fewest digits and digits >= 0, as XML Schema's totalDigits
// and fractionDigits facets measure a decimal's value.
func xsdDigits(units *big.Int, digits int) (*big.Int, int) {
	units = new(big.Int).Set(units)
	r := new(big.Int)
	for digits > 0 {
		q := new(big.Int)
		q.QuoRem(units, ten, r)
		if r.Sign() != 0 {
			break
		}
		units, digits = q, digits-1
	}
	return units, digits
}

// FromIso20022 is fromIso20022(text, ccy): an ISO 20022 ActiveCurrencyAndAmount, in any xs:decimal form, as
// a transaction amount.
func (s *Snapshot) FromIso20022(text, ccy string) (Funds, string) {
	if !codeRe.MatchString(ccy) || !xsDecimalRe.MatchString(text) {
		return Funds{}, IxFormInvalid
	}
	neg := strings.HasPrefix(text, "-")
	whole, frac, _ := strings.Cut(strings.TrimLeft(text, "+-"), ".")
	digits := whole + frac
	if digits == "" {
		digits = "0"
	}
	n, _ := new(big.Int).SetString(digits, 10)
	units, d := xsdDigits(n, len(frac))
	if neg && units.Sign() != 0 {
		return Funds{}, IxFormInvalid
	}
	if d > 5 || len(units.String()) > 18 {
		return Funds{}, IxFormInvalid
	}
	return s.exact(units, d, ccy)
}

// ToIso20022 is toIso20022(value): the decimal text of a transaction amount at its currency's minor unit.
func (s *Snapshot) ToIso20022(value Funds) (string, string) {
	minor, ok := s.minorUnits[value.Code]
	if !ok {
		return "", KindCurrencyNotListed
	}
	scale := value.Scale
	if uint32(minor) > scale {
		scale = uint32(minor)
	}
	units := value.units(scale)
	if value.Scale > uint32(minor) {
		q, r := new(big.Int), new(big.Int)
		q.QuoRem(units, pow10(int(value.Scale)-minor), r)
		if r.Sign() != 0 {
			return "", IxPrecisionExceeded
		}
		units = q
	}
	if units.Sign() < 0 {
		return "", IxTargetRange
	}
	if i, _ := xsdDigits(units, minor); len(i.String()) > 18 {
		return "", IxTargetRange
	}
	f, _ := makeFunds(units, uint32(minor), value.Code)
	return f.Decimal(), ""
}

// FromMinorUnits is fromMinorUnits(minorUnits, code): a decimal integer count of minor units.
func (s *Snapshot) FromMinorUnits(minorUnits, code string) (Funds, string) {
	if !minorUnitsIntRe.MatchString(minorUnits) {
		return Funds{}, IxFormInvalid
	}
	minor, ok := s.minorUnits[code]
	if !ok {
		return Funds{}, KindCurrencyNotListed
	}
	units, _ := new(big.Int).SetString(minorUnits, 10)
	return makeFunds(units, uint32(minor), code)
}

// ToMinorUnits is toMinorUnits(value): the count of minor units, as a decimal integer.
func (s *Snapshot) ToMinorUnits(value Funds) (string, string) {
	minor, ok := s.minorUnits[value.Code]
	if !ok {
		return "", KindCurrencyNotListed
	}
	if value.Scale > uint32(minor) {
		q, r := new(big.Int), new(big.Int)
		q.QuoRem(value.units(value.Scale), pow10(int(value.Scale)-minor), r)
		if r.Sign() != 0 {
			return "", IxPrecisionExceeded
		}
		return q.String(), ""
	}
	return value.units(uint32(minor)).String(), ""
}

// FromBinary64 is fromBinary64(number, code), given the shortest round-trip decimal string of the binary64
// number, as ECMAScript's Number::toString and Python's repr produce it.
func (s *Snapshot) FromBinary64(number, code string) (Funds, string) {
	if !binary64Re.MatchString(number) {
		return Funds{}, IxFormInvalid
	}
	mant, exp, _ := strings.Cut(strings.ToLower(number), "e")
	neg := strings.HasPrefix(mant, "-")
	whole, frac, _ := strings.Cut(strings.TrimPrefix(mant, "-"), ".")
	units, _ := new(big.Int).SetString(whole+frac, 10)
	d := len(frac)
	if exp != "" {
		var e int
		fmt.Sscan(exp, &e)
		d -= e
	}
	if d < 0 {
		units.Mul(units, pow10(-d))
		d = 0
	}
	if neg {
		units.Neg(units)
	}
	return s.exact(units, d, code)
}

// FromMoney is fromMoney(units, nanos, code): a google.type.Money value, exactly, at scale 9.
func (s *Snapshot) FromMoney(units string, nanos int64, code string) (Funds, string) {
	if !minorUnitsIntRe.MatchString(units) {
		return Funds{}, IxFormInvalid
	}
	u, _ := new(big.Int).SetString(units, 10)
	if nanos < -999999999 || nanos > 999999999 || (u.Sign() > 0 && nanos < 0) || (u.Sign() < 0 && nanos > 0) {
		return Funds{}, IxFormInvalid
	}
	if _, ok := s.minorUnits[code]; !ok {
		return Funds{}, KindCurrencyNotListed
	}
	v := new(big.Int).Mul(u, pow10(9))
	v.Add(v, big.NewInt(nanos))
	return makeFunds(v, 9, code)
}
