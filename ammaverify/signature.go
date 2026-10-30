// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammaverify

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// Key is an operator's Ed25519 public key with the period in which it may sign.
type Key struct {
	Public    ed25519.PublicKey
	ValidFrom time.Time
	RetiredAt *time.Time // nil while the key is current
}

// ValidAt reports whether the key may have signed at t: ValidFrom <= t, and t < RetiredAt if retired.
func (k Key) ValidAt(t time.Time) bool {
	return !t.Before(k.ValidFrom) && (k.RetiredAt == nil || t.Before(*k.RetiredAt))
}

// KeySet maps a verificationMethod (operator id + "#" + kid) to its key.
type KeySet map[string]Key

// AddJWK adds an operator's OKP Ed25519 JWK, with its AMMA validFrom and optional retiredAt members.
func (ks KeySet) AddJWK(operatorID string, jwk map[string]any) error {
	if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" {
		return fmt.Errorf("key %v of %s is not an OKP Ed25519 key", jwk["kid"], operatorID)
	}
	x, err := base64.RawURLEncoding.DecodeString(str(jwk["x"]))
	if err != nil || len(x) != ed25519.PublicKeySize {
		return fmt.Errorf("key %v of %s: bad x", jwk["kid"], operatorID)
	}
	from, err := parseTime(jwk["validFrom"])
	if err != nil {
		return fmt.Errorf("key %v of %s: validFrom: %w", jwk["kid"], operatorID, err)
	}
	k := Key{Public: ed25519.PublicKey(x), ValidFrom: from}
	if r, ok := jwk["retiredAt"]; ok {
		t, err := parseTime(r)
		if err != nil {
			return fmt.Errorf("key %v of %s: retiredAt: %w", jwk["kid"], operatorID, err)
		}
		k.RetiredAt = &t
	}
	ks[operatorID+"#"+str(jwk["kid"])] = k
	return nil
}

func (ks KeySet) verify(vm string, at any, data []byte, sigMultibase any) error {
	k, ok := ks[vm]
	if !ok {
		return fmt.Errorf("unknown verificationMethod %s", vm)
	}
	t, err := parseTime(at)
	if err != nil {
		return err
	}
	if !k.ValidAt(t) {
		return fmt.Errorf("key %s was not valid at %s", vm, t.Format(time.RFC3339))
	}
	sig, err := decodeBase58btc(str(sigMultibase))
	if err != nil {
		return err
	}
	if !ed25519.Verify(k.Public, data, sig) {
		return errors.New("signature does not verify")
	}
	return nil
}

// VerifyProof checks a document's eddsa-jcs-2022 DataIntegrityProof: the signature over
// SHA-256(JCS(proof configuration)) || SHA-256(JCS(document without proof)), where the proof configuration is
// the proof without proofValue plus the document's @context, made while the key was valid at proof.created.
func (ks KeySet) VerifyProof(doc map[string]any) error {
	proof, ok := doc["proof"].(map[string]any)
	if !ok {
		return errors.New("no proof")
	}
	if proof["type"] != "DataIntegrityProof" || proof["cryptosuite"] != "eddsa-jcs-2022" {
		return fmt.Errorf("unsupported proof %v/%v", proof["type"], proof["cryptosuite"])
	}
	cfg := map[string]any{"@context": doc["@context"]}
	for k, v := range proof {
		if k != "proofValue" {
			cfg[k] = v
		}
	}
	data, err := hashPair(cfg, without(doc, "proof"))
	if err != nil {
		return err
	}
	return ks.verify(str(proof["verificationMethod"]), proof["created"], data, proof["proofValue"])
}

// VerifyMessageSignature checks a protocol message's messageSignature: the signature over
// SHA-256(JCS(signature without signatureValue)) || SHA-256(JCS(message without messageSignature)).
func (ks KeySet) VerifyMessageSignature(msg map[string]any) error {
	sig, ok := msg["messageSignature"].(map[string]any)
	if !ok {
		return errors.New("no messageSignature")
	}
	if sig["cryptosuite"] != "eddsa-jcs-2022" {
		return fmt.Errorf("unsupported cryptosuite %v", sig["cryptosuite"])
	}
	data, err := hashPair(without(sig, "signatureValue"), without(msg, "messageSignature"))
	if err != nil {
		return err
	}
	return ks.verify(str(sig["verificationMethod"]), sig["signedAt"], data, sig["signatureValue"])
}

func hashPair(a, b any) ([]byte, error) {
	ja, err := JCS(a)
	if err != nil {
		return nil, err
	}
	jb, err := JCS(b)
	if err != nil {
		return nil, err
	}
	ha, hb := sha256.Sum256(ja), sha256.Sum256(jb)
	return append(ha[:], hb[:]...), nil
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// decodeBase58btc decodes a multibase base58btc ("z") string.
func decodeBase58btc(s string) ([]byte, error) {
	if !strings.HasPrefix(s, "z") {
		return nil, errors.New("not multibase base58btc")
	}
	s = s[1:]
	n := new(big.Int)
	for _, c := range s {
		i := strings.IndexRune(base58Alphabet, c)
		if i < 0 {
			return nil, fmt.Errorf("bad base58 character %q", c)
		}
		n.Mul(n, big.NewInt(58)).Add(n, big.NewInt(int64(i)))
	}
	zeros := len(s) - len(strings.TrimLeft(s, "1"))
	return append(make([]byte, zeros), n.Bytes()...), nil
}

// DecodeDigest returns the multihash bytes of an AMMA digest, checking that it is sha2-256.
func DecodeDigest(d string) ([]byte, error) {
	if !strings.HasPrefix(d, "u") {
		return nil, fmt.Errorf("digest %q is not multibase base64url", d)
	}
	b, err := base64.RawURLEncoding.DecodeString(d[1:])
	if err != nil || len(b) != 34 || b[0] != 0x12 || b[1] != 0x20 {
		return nil, fmt.Errorf("digest %q is not a sha2-256 multihash", d)
	}
	return b, nil
}

func parseTime(v any) (time.Time, error) {
	s, ok := v.(string)
	if !ok || !strings.HasSuffix(s, "Z") {
		return time.Time{}, fmt.Errorf("timestamp %v is not a UTC string", v)
	}
	return time.Parse(time.RFC3339, s)
}

func str(v any) string { s, _ := v.(string); return s }

func without(m map[string]any, key string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if k != key {
			out[k] = v
		}
	}
	return out
}
