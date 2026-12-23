package paserk

import (
	"fmt"
	"strings"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
	"golang.org/x/crypto/blake2b"
)

// PASERK v4 key identifier headers.
const (
	LIDHeader = "k4.lid."
	PIDHeader = "k4.pid."
	SIDHeader = "k4.sid."
)

const idDigestSize = 33 // 264 bits -> 44 base64url chars

// LocalID computes the k4.lid identifier for key without allocating an immutable
// heap string containing the plaintext secret key.
func LocalID(key v4.SymmetricKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != v4.SymmetricKeySize {
		return "", fmt.Errorf("%w: symmetric key must be %d bytes", errs.ErrInvalidKey, v4.SymmetricKeySize)
	}
	defer encoding.ZeroBytes(raw)

	var encBuf [43]byte // EncodedLen(32) == 43
	defer encoding.ZeroBytes(encBuf[:])
	enc := encoding.EncodeToBuf(encBuf[:], raw)
	return computeIDParts(LIDHeader, []byte(LocalHeader), enc)
}

// PublicID computes the k4.pid identifier for key.
func PublicID(key v4.PublicKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != v4.PublicKeySize {
		return "", fmt.Errorf("%w: public key must be %d bytes", errs.ErrInvalidKey, v4.PublicKeySize)
	}
	var encBuf [43]byte
	enc := encoding.EncodeToBuf(encBuf[:], raw)
	return computeIDParts(PIDHeader, []byte(PublicHeader), enc)
}

// SecretID computes the k4.sid identifier for key without allocating an immutable
// heap string containing the plaintext secret key.
func SecretID(key v4.SecretKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != v4.SecretKeySize {
		return "", fmt.Errorf("%w: secret key must be %d bytes", errs.ErrInvalidKey, v4.SecretKeySize)
	}
	defer encoding.ZeroBytes(raw)

	var encBuf [86]byte // EncodedLen(64) == 86
	defer encoding.ZeroBytes(encBuf[:])
	enc := encoding.EncodeToBuf(encBuf[:], raw)
	return computeIDParts(SIDHeader, []byte(SecretHeader), enc)
}

// LocalIDFromPASERK computes the k4.lid identifier for an encoded local-purpose
// PASERK string (k4.local, k4.local-wrap.*, k4.local-pw, or k4.seal).
func LocalIDFromPASERK(s string) (string, error) {
	switch {
	case strings.HasPrefix(s, LocalHeader):
		if err := validateEncodedLen(s, LocalHeader, v4.SymmetricKeySize); err != nil {
			return "", err
		}
	case strings.HasPrefix(s, LocalWrapPIEHeader):
		if err := validateEncodedLen(s, LocalWrapPIEHeader, pieOverhead+v4.SymmetricKeySize); err != nil {
			return "", err
		}
	case strings.HasPrefix(s, LocalWrapPrefix):
		if _, _, err := parseCustomWrapString(s, LocalWrapPrefix); err != nil {
			return "", err
		}
	case strings.HasPrefix(s, LocalPWHeader):
		if err := validateEncodedLen(s, LocalPWHeader, pwOverhead+v4.SymmetricKeySize); err != nil {
			return "", err
		}
	case strings.HasPrefix(s, SealHeader):
		if err := validateEncodedLen(s, SealHeader, sealPayloadSize); err != nil {
			return "", err
		}
	default:
		return "", errs.ErrInvalidHeader
	}
	return computeID(LIDHeader, s)
}

// PublicIDFromPASERK computes the k4.pid identifier for an encoded k4.public string.
func PublicIDFromPASERK(s string) (string, error) {
	if !strings.HasPrefix(s, PublicHeader) {
		return "", errs.ErrInvalidHeader
	}
	if err := validateEncodedLen(s, PublicHeader, v4.PublicKeySize); err != nil {
		return "", err
	}
	return computeID(PIDHeader, s)
}

// SecretIDFromPASERK computes the k4.sid identifier for an encoded secret-purpose
// PASERK string (k4.secret, k4.secret-wrap.*, or k4.secret-pw).
func SecretIDFromPASERK(s string) (string, error) {
	switch {
	case strings.HasPrefix(s, SecretHeader):
		if err := validateEncodedLen(s, SecretHeader, v4.SecretKeySize); err != nil {
			return "", err
		}
	case strings.HasPrefix(s, SecretWrapPIEHeader):
		if err := validateEncodedLen(s, SecretWrapPIEHeader, pieOverhead+v4.SecretKeySize); err != nil {
			return "", err
		}
	case strings.HasPrefix(s, SecretWrapPrefix):
		if _, _, err := parseCustomWrapString(s, SecretWrapPrefix); err != nil {
			return "", err
		}
	case strings.HasPrefix(s, SecretPWHeader):
		if err := validateEncodedLen(s, SecretPWHeader, pwOverhead+v4.SecretKeySize); err != nil {
			return "", err
		}
	default:
		return "", errs.ErrInvalidHeader
	}
	return computeID(SIDHeader, s)
}

func validateEncodedLen(s, header string, wantLen int) error {
	raw, err := decodeWithHeader(s, header, wantLen)
	if err != nil {
		return err
	}
	encoding.ZeroBytes(raw)
	return nil
}

func computeID(idHeader, paserkString string) (string, error) {
	return computeIDParts(idHeader, []byte(paserkString))
}

func computeIDParts(idHeader string, parts ...[]byte) (string, error) {
	h, err := blake2b.New(idDigestSize, nil)
	if err != nil {
		return "", fmt.Errorf("paserk: blake2b init: %w", err)
	}
	_, _ = h.Write([]byte(idHeader))
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	var digest [idDigestSize]byte
	h.Sum(digest[:0])
	return idHeader + encoding.Encode(digest[:]), nil
}
