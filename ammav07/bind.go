// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammav07

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"regexp"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	intRe         = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)
	uintRe        = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	nonZeroIntRe  = regexp.MustCompile(`^-?[1-9][0-9]*$`)
	nonZeroUintRe = regexp.MustCompile(`^[1-9][0-9]*$`)
)

// Bind converts the canonical JSON form of a value of valueType (as decoded by encoding/json, numbers as
// float64) into the value a CEL activation takes. A value not in canonical form is an error that the
// specification records as input-invalid; a value in canonical form but beyond a structural limit is a
// LimitError (limit-exceeded). The form is checked before the limits.
func (s *Snapshot) Bind(valueType string, raw any) (any, error) {
	if strings.HasPrefix(valueType, "list(") {
		items, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("not a list")
		}
		elem := strings.TrimSuffix(strings.TrimPrefix(valueType, "list("), ")")
		out := make([]any, 0, len(items))
		var limit error
		for _, it := range items {
			v, err := s.Bind(elem, it)
			if _, isLimit := AsLimitError(err); err != nil && !isLimit {
				return nil, err
			} else if err != nil && limit == nil {
				limit = err
			}
			out = append(out, v)
		}
		if len(items) > MaxListItems {
			return nil, LimitError{KindSizeRange}
		}
		if limit != nil {
			return nil, limit
		}
		return out, nil
	}
	switch valueType {
	case "bool":
		b, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("not a boolean")
		}
		return b, nil
	case "string":
		str, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("not a string")
		}
		if len(str) > MaxStringBytes {
			return nil, LimitError{KindSizeRange}
		}
		return str, nil
	case "int":
		str, ok := raw.(string)
		if !ok || !intRe.MatchString(str) {
			return nil, fmt.Errorf("int must be a decimal JSON string")
		}
		n, ok := new(big.Int).SetString(str, 10)
		if !ok || n.Cmp(int64Min) < 0 || n.Cmp(int64Max) > 0 {
			return nil, LimitError{KindIntRange}
		}
		return n.Int64(), nil
	case "uint":
		str, ok := raw.(string)
		if !ok || !uintRe.MatchString(str) {
			return nil, fmt.Errorf("uint must be a decimal JSON string")
		}
		n, ok := new(big.Int).SetString(str, 10)
		if !ok || n.BitLen() > 64 {
			return nil, LimitError{KindIntRange}
		}
		return n.Uint64(), nil
	case "bytes":
		str, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("bytes must be a base64 string")
		}
		b, err := base64.StdEncoding.Strict().DecodeString(str)
		if err != nil || base64.StdEncoding.EncodeToString(b) != str {
			return nil, fmt.Errorf("not canonical standard base64")
		}
		if len(b) > MaxStringBytes {
			return nil, LimitError{KindSizeRange}
		}
		return b, nil
	case "timestamp", "duration":
		str, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("%s must be a string", valueType)
		}
		var m proto.Message = &timestamppb.Timestamp{}
		if valueType == "duration" {
			m = &durationpb.Duration{}
		}
		q, _ := json.Marshal(str)
		if err := protojson.Unmarshal(q, m); err != nil {
			return nil, err
		}
		back, _ := protojson.Marshal(m)
		if string(back) != string(q) {
			return nil, fmt.Errorf("not the canonical proto3 JSON form")
		}
		return m, nil
	case "Funds", "TransactionDescriptor", "DelegationChain", "MandateReference":
		return s.BindMessage(valueType, raw)
	case "Rate":
		m, err := s.BindMessage("Rate", raw)
		if err != nil {
			return nil, err
		}
		if _, err := RateFromMessage(m.ProtoReflect()).check(s.minorUnits); err != nil {
			return nil, err
		}
		return m, nil
	case "Actor":
		m, err := s.BindMessage("Actor", raw)
		if err != nil {
			return nil, err
		}
		f := m.ProtoReflect().Descriptor().Fields()
		at := m.ProtoReflect().Get(f.ByName("actorType")).String()
		if m.ProtoReflect().Get(f.ByName("id")).String() == "" || (at != "person" && at != "agent" && at != "system") {
			return nil, fmt.Errorf("an Actor needs an id and an actorType of person, agent or system")
		}
		return m, nil
	}
	return nil, fmt.Errorf("unsupported valueType %s", valueType)
}

// BindMessage parses the canonical JSON form of a message of this package, by its short name, and rejects
// any other form: the value must round-trip through the proto3 JSON mapping unchanged (int64 and uint64 as
// strings, defaults omitted), and every Funds inside it must satisfy the Funds constraints. A well-formed
// Funds amount outside int64 or scale above 19, or Rate num or den outside int64, is a LimitError; so is
// any list or string inside it beyond its size limit, checked after the form.
func (s *Snapshot) BindMessage(name string, raw any) (proto.Message, error) {
	md := s.engine.types.Message(name)
	if md == nil {
		return nil, fmt.Errorf("unknown message %s", name)
	}
	if err := checkLimits(md, raw); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(raw)
	m, err := s.engine.types.New(name)
	if err != nil {
		return nil, err
	}
	if err := protojson.Unmarshal(b, m.Interface()); err != nil {
		return nil, err
	}
	out, err := protojson.Marshal(m.Interface())
	if err != nil {
		return nil, err
	}
	var back, orig any
	_ = json.Unmarshal(out, &back)
	_ = json.Unmarshal(b, &orig)
	if !reflect.DeepEqual(back, orig) {
		return nil, fmt.Errorf("not the canonical proto3 JSON form")
	}
	if err := checkAllFunds(m); err != nil {
		return nil, err
	}
	if err := checkSizes(raw); err != nil {
		return nil, err
	}
	return m.Interface(), nil
}

// checkSizes reports a list of more than MaxListItems items or a string of more than MaxStringBytes bytes,
// at any depth of a JSON value, as size-range.
func checkSizes(raw any) error {
	switch v := raw.(type) {
	case []any:
		if len(v) > MaxListItems {
			return LimitError{KindSizeRange}
		}
		for _, x := range v {
			if err := checkSizes(x); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, x := range v {
			if err := checkSizes(x); err != nil {
				return err
			}
		}
	case string:
		if len(v) > MaxStringBytes {
			return LimitError{KindSizeRange}
		}
	}
	return nil
}

// fundsWellFormed reports whether the JSON form of a Funds value has only well-formed members, whatever
// their range: the form is checked before the limits.
func fundsWellFormed(m map[string]any) bool {
	for k, v := range m {
		switch k {
		case "amount":
			if s, ok := v.(string); !ok || !nonZeroIntRe.MatchString(s) {
				return false
			}
		case "fraction":
			if s, ok := v.(string); !ok || !nonZeroUintRe.MatchString(s) {
				return false
			}
		case "scale":
			if n, ok := v.(float64); !ok || n != math.Trunc(n) || n < 1 {
				return false
			}
		case "code":
			if _, ok := v.(string); !ok {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func outsideInt64(s string) bool {
	n, ok := new(big.Int).SetString(s, 10)
	return ok && (n.Cmp(int64Min) < 0 || n.Cmp(int64Max) > 0)
}

// checkLimits walks the JSON form of a message and reports a well-formed Funds amount outside int64, a
// Funds scale above 19, or a Rate num or den outside int64, as a LimitError.
func checkLimits(md protoreflect.MessageDescriptor, raw any) error {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	switch md.FullName() {
	case Package + ".Funds":
		if !fundsWellFormed(m) {
			return nil
		}
		if a, ok := m["amount"].(string); ok && outsideInt64(a) {
			return LimitError{KindFundsRange}
		}
		if sc, ok := m["scale"].(float64); ok && sc > MaxScale {
			return LimitError{KindScaleRange}
		}
		return nil
	case Package + ".Rate":
		for _, k := range []string{"num", "den"} {
			if a, ok := m[k].(string); ok && nonZeroIntRe.MatchString(a) && outsideInt64(a) {
				return LimitError{KindIntRange}
			}
		}
		return nil
	}
	fields := md.Fields()
	for i := 0; i < fields.Len(); i++ {
		f := fields.Get(i)
		if f.Message() == nil || f.IsMap() {
			continue
		}
		v, ok := m[f.JSONName()]
		if !ok {
			continue
		}
		items := []any{v}
		if f.IsList() {
			items, _ = v.([]any)
		}
		for _, it := range items {
			if err := checkLimits(f.Message(), it); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkAllFunds(m protoreflect.Message) error {
	if m.Descriptor().FullName() == Package+".Funds" {
		return FundsFromMessage(m).Check()
	}
	var err error
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() == protoreflect.MessageKind && !fd.IsList() && !fd.IsMap() {
			err = checkAllFunds(v.Message())
		}
		return err == nil
	})
	return err
}
