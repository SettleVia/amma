// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammaverify

import (
	"bytes"
	"crypto/sha256"
	"errors"
)

func rfcNode(l, r []byte) []byte {
	h := sha256.Sum256(append(append([]byte{0x01}, l...), r...))
	return h[:]
}

// VerifyInclusion checks an RFC 9162 (section 2.1.3.2) inclusion proof of the leaf hash at index in a tree of
// the given size against root. Hashes are raw SHA-256 values.
func VerifyInclusion(leafHash []byte, index, size uint64, proof [][]byte, root []byte) bool {
	if index >= size {
		return false
	}
	fn, sn, r := index, size-1, leafHash
	for _, p := range proof {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = rfcNode(p, r)
			if fn&1 == 0 {
				for {
					fn >>= 1
					sn >>= 1
					if fn&1 == 1 || fn == 0 {
						break
					}
				}
			}
		} else {
			r = rfcNode(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytes.Equal(r, root)
}

// VerifyReceipt checks an operator's log receipt for an artifact: the signed tree head's signature, that the
// receipt and the tree head name the same tree size, and that the inclusion proof places SHA-256(0x00 ||
// JCS(artifact)) at leafIndex under the tree head's logRootHash.
func (ks KeySet) VerifyReceipt(artifact, receipt map[string]any) error {
	sth := asMap(receipt["signedTreeHead"])
	if err := ks.VerifyMessageSignature(sth); err != nil {
		return err
	}
	size, ok1 := uintOf(receipt["treeSize"])
	index, ok2 := uintOf(receipt["leafIndex"])
	sthSize, ok3 := uintOf(sth["treeSize"])
	if !ok1 || !ok2 || !ok3 || size != sthSize {
		return errors.New("the receipt's treeSize, leafIndex or tree head size is invalid")
	}
	b, err := JCS(artifact)
	if err != nil {
		return err
	}
	leaf := sha256.Sum256(append([]byte{0x00}, b...))
	var proof [][]byte
	for _, p := range stringList(receipt["inclusionProof"]) {
		raw, err := DecodeDigest(p)
		if err != nil {
			return err
		}
		proof = append(proof, raw[2:])
	}
	root, err := DecodeDigest(str(sth["logRootHash"]))
	if err != nil {
		return err
	}
	if !VerifyInclusion(leaf[:], index, size, proof, root[2:]) {
		return errors.New("the inclusion proof does not verify")
	}
	return nil
}

func uintOf(v any) (uint64, bool) {
	switch x := v.(type) {
	case float64:
		if x >= 0 && x == float64(uint64(x)) {
			return uint64(x), true
		}
	case int:
		return uint64(x), x >= 0
	case interface{ Int64() (int64, error) }:
		n, err := x.Int64()
		return uint64(n), err == nil && n >= 0
	}
	return 0, false
}
