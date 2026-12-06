// Package paserk implements PASERK (Platform-Agnostic Serialized Keys) v4 (k4)
// operations for PASETO v4 keys.
package paserk

import (
	"fmt"
	"strings"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
)

// PASERK v4 plaintext serialization headers.
const (
	LocalHeader  = "k4.local."
	PublicHeader = "k4.public."
	SecretHeader = "k4.secret."
)

// EncodeLocal serializes a v4 symmetric key as a "k4.local." PASERK string.
func EncodeLocal(key v4.SymmetricKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != v4.SymmetricKeySize {
		return "", fmt.Errorf("%w: symmetric key must be %d bytes", errs.ErrInvalidKey, v4.SymmetricKeySize)
	}
	defer encoding.ZeroBytes(raw)
	return LocalHeader + encoding.Encode(raw), nil
}

// DecodeLocal deserializes a "k4.local." PASERK string into a v4.SymmetricKey.
func DecodeLocal(s string) (v4.SymmetricKey, error) {
	raw, err := decodeWithHeader(s, LocalHeader, v4.SymmetricKeySize)
	if err != nil {
		return v4.SymmetricKey{}, err
	}
	defer encoding.ZeroBytes(raw)
	return v4.SymmetricKeyFromBytes(raw)
}

// EncodePublic serializes a v4 Ed25519 public key as a "k4.public." PASERK string.
func EncodePublic(key v4.PublicKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != v4.PublicKeySize {
		return "", fmt.Errorf("%w: public key must be %d bytes", errs.ErrInvalidKey, v4.PublicKeySize)
	}
	return PublicHeader + encoding.Encode(raw), nil
}

// DecodePublic deserializes a "k4.public." PASERK string into a v4.PublicKey.
func DecodePublic(s string) (v4.PublicKey, error) {
	raw, err := decodeWithHeader(s, PublicHeader, v4.PublicKeySize)
	if err != nil {
		return v4.PublicKey{}, err
	}
	return v4.PublicKeyFromBytes(raw)
}

// EncodeSecret serializes a v4 Ed25519 secret key as a "k4.secret." PASERK string.
func EncodeSecret(key v4.SecretKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != v4.SecretKeySize {
		return "", fmt.Errorf("%w: secret key must be %d bytes", errs.ErrInvalidKey, v4.SecretKeySize)
	}
	defer encoding.ZeroBytes(raw)
	return SecretHeader + encoding.Encode(raw), nil
}

// DecodeSecret deserializes a "k4.secret." PASERK string into a v4.SecretKey.
func DecodeSecret(s string) (v4.SecretKey, error) {
	raw, err := decodeWithHeader(s, SecretHeader, v4.SecretKeySize)
	if err != nil {
		return v4.SecretKey{}, err
	}
	defer encoding.ZeroBytes(raw)
	return v4.SecretKeyFromBytes(raw)
}

func decodeWithHeader(s, expectedHeader string, expectedLen int) ([]byte, error) {
	if !strings.HasPrefix(s, expectedHeader) {
		return nil, errs.ErrInvalidHeader
	}
	payload := s[len(expectedHeader):]
	if payload == "" || strings.IndexByte(payload, '.') >= 0 {
		return nil, errs.ErrInvalidToken
	}
	raw, err := encoding.Decode(payload)
	if err != nil {
		return nil, err
	}
	if len(raw) != expectedLen {
		encoding.ZeroBytes(raw)
		return nil, fmt.Errorf("%w: unexpected decoded key length", errs.ErrInvalidKey)
	}
	return raw, nil
}
