// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammaverify

import (
	"encoding/base64"
	"errors"
	"fmt"
)

// DocumentDigest is the digest of a JSON value's JCS form: definitionDigest, attestationDigest, dataset
// and code-list digests, and actionHash when given an ActionHashInput.
func DocumentDigest(v any) (string, error) {
	b, err := JCS(v)
	if err != nil {
		return "", err
	}
	return Digest(b), nil
}

// MethodDigest is the digest of a CEL method's UTF-8 source bytes exactly as published.
func MethodDigest(source string) string { return Digest([]byte(source)) }

// configurationMembers are the members of a NetworkConfiguration that configurationDigest covers.
var configurationMembers = []string{"configurationVersion", "effectiveFrom", "trustList", "denyList", "codeLists",
	"datasets", "jurisdictionGroups"}

// ConfigurationDigest recomputes a NetworkConfiguration's configurationDigest: the digest of the JCS form of
// its configurationVersion, effectiveFrom, trustList, denyList, codeLists, datasets and jurisdictionGroups,
// with absent members omitted.
func ConfigurationDigest(cfg map[string]any) (string, error) {
	core := map[string]any{}
	for _, k := range configurationMembers {
		if v, ok := cfg[k]; ok {
			core[k] = v
		}
	}
	return DocumentDigest(core)
}

// VerifyCommitment checks a salted commitment (evidenceDigest, reviewRecordDigest) against the released
// salt and record, both base64url without padding.
func VerifyCommitment(commitment, saltB64, recordB64 string) error {
	salt, err := base64.RawURLEncoding.DecodeString(saltB64)
	if err != nil {
		return fmt.Errorf("salt: %w", err)
	}
	rec, err := base64.RawURLEncoding.DecodeString(recordB64)
	if err != nil {
		return fmt.Errorf("record: %w", err)
	}
	d, err := Commitment(salt, rec)
	if err != nil {
		return err
	}
	if d != commitment {
		return errors.New("the commitment does not match the released salt and record")
	}
	return nil
}
