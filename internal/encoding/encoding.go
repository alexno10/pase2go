// Package encoding implements strict unpadded Base64url encoding/decoding
// and constant-time buffer helpers for PASETO and PASERK.
package encoding

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"

	"github.com/alexno10/pase2go/internal/errs"
)

var rawURLStrict = base64.RawURLEncoding.Strict()

// EncodedLen returns the unpadded Base64url encoded length of n bytes.
func EncodedLen(n int) int {
	return rawURLStrict.EncodedLen(n)
}

// Encode encodes src into unpadded Base64url (RFC 4648 Section 5).
func Encode(src []byte) string {
	return rawURLStrict.EncodeToString(src)
}

// EncodeToBuf encodes src into dst, which must have length at least EncodedLen(len(src)),
// and returns the written sub-slice.
func EncodeToBuf(dst, src []byte) []byte {
	n := rawURLStrict.EncodedLen(len(src))
	rawURLStrict.Encode(dst[:n], src)
	return dst[:n]
}

// Decode strictly decodes unpadded Base64url input, rejecting padding,
// non-canonical trailing bits, whitespace (including CR/LF), and invalid characters.
func Decode(src string) ([]byte, error) {
	for i := 0; i < len(src); i++ {
		if src[i] == '\r' || src[i] == '\n' {
			return nil, fmt.Errorf("%w: whitespace not allowed", errs.ErrInvalidEncoding)
		}
	}
	out, err := rawURLStrict.DecodeString(src)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64url", errs.ErrInvalidEncoding)
	}
	return out, nil
}

// ZeroBytes overwrites b with zero bytes.
func ZeroBytes(b []byte) {
	clear(b)
}

// ConstantTimeEqual reports whether a and b have equal lengths and contents
// in constant time with respect to byte values.
func ConstantTimeEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
