// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammav07

import "errors"

// Structural limits (specification section "Structural limits").
const (
	// MaxScale is the largest Funds scale: 19 decimal places.
	MaxScale = 19
	// MaxSourceBytes is the largest method or appliesWhen source, in UTF-8 bytes.
	MaxSourceBytes = 16384
	// MaxListItems is the largest number of items in a list, at any depth of a bound value.
	MaxListItems = 10000
	// MaxStringBytes is the largest string (in UTF-8 bytes) or bytes value (decoded), at any depth of a
	// bound value.
	MaxStringBytes = 65536
	// MaxComprehensionDepth is how deeply comprehensions may nest (static rule comprehension-depth).
	MaxComprehensionDepth = 2
)

// Error kinds: the errorKind enumeration. The first four are structural limits, recorded with the reason
// code limit-exceeded; every other kind is recorded with method-error.
const (
	KindFundsRange          = "funds-range"
	KindScaleRange          = "scale-range"
	KindIntRange            = "int-range"
	KindSizeRange           = "size-range"
	KindFundsInvalid        = "funds-invalid"
	KindCurrencyMismatch    = "currency-mismatch"
	KindCurrencyNotListed   = "currency-not-listed"
	KindRateInvalid         = "rate-invalid"
	KindRatioInvalid        = "ratio-invalid"
	KindJurisdictionInvalid = "jurisdiction-invalid"
	KindResultInvalid       = "result-invalid"
	KindCelError            = "cel-error"
)

// Reason codes used by this package.
const (
	ReasonLimitExceeded          = "limit-exceeded"
	ReasonMethodError            = "method-error"
	ReasonInputInvalid           = "input-invalid"
	ReasonInvalidDefinition      = "invalid-definition"
	ReasonResourceLimit          = "resource-limit"
	ReasonMalformedRequest       = "malformed-request"
	ReasonRequestTimeOutOfRange  = "request-time-out-of-range"
	ReasonReplayCheckUnavailable = "replay-check-unavailable"
	ReasonConfigUnavailable      = "configuration-unavailable"
)

// IsLimitKind reports whether an error kind is one of AMMA's structural limits.
func IsLimitKind(kind string) bool {
	switch kind {
	case KindFundsRange, KindScaleRange, KindIntRange, KindSizeRange:
		return true
	}
	return false
}

// ReasonFor is the reason code recorded with an evaluation error of the given kind.
func ReasonFor(kind string) string {
	if IsLimitKind(kind) {
		return ReasonLimitExceeded
	}
	return ReasonMethodError
}

// LimitError is a value in its canonical form that is beyond one of AMMA's structural limits: binding it
// gives limit-exceeded with Kind, not input-invalid.
type LimitError struct{ Kind string }

func (e LimitError) Error() string { return "beyond a structural limit: " + e.Kind }

// AsLimitError reports whether err is, or wraps, a LimitError.
func AsLimitError(err error) (LimitError, bool) {
	var le LimitError
	ok := errors.As(err, &le)
	return le, ok
}
