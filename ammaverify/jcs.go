// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammaverify

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxSafeInteger is the largest integer a JSON number in an AMMA document may hold (2^53 - 1). Larger
// integers, such as int64 and uint64 values, are JSON strings.
const MaxSafeInteger = 1<<53 - 1

// JCS returns the RFC 8785 form of a JSON value: maps with string keys, slices, strings, booleans, nil,
// and numbers (json.Number, float64 or Go integer types) that hold integers within ±MaxSafeInteger.
//
// The serializer is written directly instead of using encoding/json, which escapes U+2028 and U+2029
// even with SetEscapeHTML(false) and silently replaces invalid UTF-8 with U+FFFD. Here:
//
//   - strings escape only what RFC 8785 section 3.2.2.2 requires: " and \, the short forms \b \t \n \f \r,
//     and every other C0 control as \u00xx in lowercase hex; every other code point, including U+2028,
//     U+2029, U+007F and the C1 controls, is written as its UTF-8 bytes;
//   - a string or object key that is not valid UTF-8 is an error;
//   - object members are sorted by the UTF-16 code units of their keys (section 3.2.3);
//   - a number must be an integer within ±MaxSafeInteger written without a fraction or exponent, and is
//     written in its shortest decimal form (-0 as 0), so json.Number("1.0") is an error rather than being
//     passed through unchanged. AMMA documents contain no other numbers.
func JCS(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeJCS(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MustJCS is JCS for values known to be canonicalizable, such as values this package built itself. It
// panics on an error.
func MustJCS(v any) []byte {
	b, err := JCS(v)
	if err != nil {
		panic(err)
	}
	return b
}

func writeJCS(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		return writeJCSString(buf, x)
	case json.Number:
		n, err := strconv.ParseInt(string(x), 10, 64)
		if err != nil || (strconv.FormatInt(n, 10) != string(x) && string(x) != "-0") {
			return fmt.Errorf("jcs: number %q is not an integer in its shortest form", string(x))
		}
		return writeJCSInt(buf, n)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) || math.Abs(x) > MaxSafeInteger {
			return fmt.Errorf("jcs: number %v is not an integer within ±2^53-1", x)
		}
		return writeJCSInt(buf, int64(x))
	case int:
		return writeJCSInt(buf, int64(x))
	case int32:
		return writeJCSInt(buf, int64(x))
	case int64:
		return writeJCSInt(buf, x)
	case uint32:
		return writeJCSInt(buf, int64(x))
	case []any:
		buf.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCS(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []string:
		buf.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSString(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []map[string]any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = e
		}
		return writeJCS(buf, l)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			if !utf8.ValidString(k) {
				return fmt.Errorf("jcs: object key is not valid UTF-8")
			}
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeJCS(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case map[string]string:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = e
		}
		return writeJCS(buf, m)
	default:
		return fmt.Errorf("jcs: unsupported type %T", v)
	}
	return nil
}

func writeJCSInt(buf *bytes.Buffer, n int64) error {
	if n > MaxSafeInteger || n < -MaxSafeInteger {
		return fmt.Errorf("jcs: integer %d is outside ±2^53-1", n)
	}
	buf.WriteString(strconv.FormatInt(n, 10))
	return nil
}

const hexDigits = "0123456789abcdef"

func writeJCSString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("jcs: string is not valid UTF-8")
	}
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if c < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[c>>4])
				buf.WriteByte(hexDigits[c&0xf])
			} else {
				buf.WriteByte(c) // every other byte, including all of a multi-byte UTF-8 sequence
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

// utf16Less orders strings by their UTF-16 code units, as RFC 8785 section 3.2.3 requires. It differs from
// byte (code point) order only when one string has a code point above U+FFFF where the other has one in
// U+E000 to U+FFFF.
func utf16Less(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// Digest is AMMA's multihash digest: "u" + base64url(0x12 0x20 + SHA-256(b)).
func Digest(b []byte) string {
	h := sha256.Sum256(b)
	return "u" + base64.RawURLEncoding.EncodeToString(append([]byte{0x12, 0x20}, h[:]...))
}

// ParseJSON parses the bytes of an AMMA JSON document strictly, as I-JSON (RFC 7493) and therefore RFC
// 8785 require, where encoding/json is lenient: the bytes must be valid UTF-8, no string may escape a lone
// surrogate, no object may repeat a member name, and (AMMA's own rule) every number must be an integer
// within ±MaxSafeInteger written without a fraction or exponent. Numbers are returned as json.Number.
func ParseJSON(b []byte) (any, error) {
	if !utf8.Valid(b) {
		return nil, fmt.Errorf("json: not valid UTF-8")
	}
	if err := checkSurrogateEscapes(b); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	v, err := parseValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err == nil {
		return nil, fmt.Errorf("json: data after the value")
	}
	if _, err := JCS(v); err != nil {
		return nil, err
	}
	return v, nil
}

func parseValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k := kt.(string)
				if _, dup := m[k]; dup {
					return nil, fmt.Errorf("json: duplicate member name %q", k)
				}
				if m[k], err = parseValue(dec); err != nil {
					return nil, err
				}
			}
			_, err := dec.Token()
			return m, err
		case '[':
			l := []any{}
			for dec.More() {
				e, err := parseValue(dec)
				if err != nil {
					return nil, err
				}
				l = append(l, e)
			}
			_, err := dec.Token()
			return l, err
		}
		return nil, fmt.Errorf("json: unexpected %v", t)
	}
	return tok, nil
}

// checkSurrogateEscapes rejects a \uD800-\uDBFF escape not followed by a \uDC00-\uDFFF escape, and a
// \uDC00-\uDFFF escape not preceded by one: encoding/json would silently replace either with U+FFFD.
func checkSurrogateEscapes(b []byte) error {
	inString, pendingHigh := false, false
	hex4 := func(i int) (uint16, bool) {
		if i+4 > len(b) {
			return 0, false
		}
		n, err := strconv.ParseUint(string(b[i:i+4]), 16, 16)
		return uint16(n), err == nil
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '\\' && i+1 < len(b) && b[i+1] == 'u' {
			u, ok := hex4(i + 2)
			if !ok {
				return fmt.Errorf("json: bad \\u escape")
			}
			switch {
			case u >= 0xD800 && u <= 0xDBFF:
				if pendingHigh {
					return fmt.Errorf("json: lone surrogate escape")
				}
				pendingHigh = true
			case u >= 0xDC00 && u <= 0xDFFF:
				if !pendingHigh {
					return fmt.Errorf("json: lone surrogate escape")
				}
				pendingHigh = false
			default:
				if pendingHigh {
					return fmt.Errorf("json: lone surrogate escape")
				}
			}
			i += 5
			continue
		}
		if pendingHigh {
			return fmt.Errorf("json: lone surrogate escape")
		}
		switch c {
		case '\\':
			i++ // skip the escaped character
		case '"':
			inString = false
		}
	}
	if pendingHigh {
		return fmt.Errorf("json: lone surrogate escape")
	}
	return nil
}

// MinSaltBytes is the least salt a salted commitment may use.
const MinSaltBytes = 16

// Commitment is AMMA's salted commitment, Digest(salt || data), used for party-data evidence and review
// records: it binds a record that may have few possible values without revealing it. A salt shorter than
// MinSaltBytes is an error.
func Commitment(salt, data []byte) (string, error) {
	if len(salt) < MinSaltBytes {
		return "", fmt.Errorf("commitment: salt has %d bytes, at least %d are required", len(salt), MinSaltBytes)
	}
	return Digest(append(append(make([]byte, 0, len(salt)+len(data)), salt...), data...)), nil
}
