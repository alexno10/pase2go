//go:build go1.27

// Package v5 is EXPERIMENTAL - DO NOT USE IN PRODUCTION.
//
// It implements the draft PASETO Version 5 specification (NIST PQC family):
//   - v5.local:  AES-256-CTR + HMAC-SHA384 + HKDF-SHA384
//   - v5.public: Pure ML-DSA-87 (FIPS 204) with public-key-bound PAE
package v5

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"strings"
	"unsafe"

	"github.com/alexno10/pase2go"
	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
)

const (
	// SymmetricKeySize is the required length in bytes of a v5.local key.
	SymmetricKeySize = 32
	// SeedSize is the length in bytes of an ML-DSA-87 private key seed.
	SeedSize = mldsa.PrivateKeySize // 32
	// PublicKeySize is the byte length of an ML-DSA-87 public key.
	PublicKeySize = 2592
	// SignatureSize is the byte length of an ML-DSA-87 signature.
	SignatureSize = 4627
)

// Experimental PASERK-style key headers for draft v5 (prefixed with "xk5."
// to avoid colliding with any future finalized PASERK v5 specification).
const (
	LocalKeyHeader  = "xk5.local."
	PublicKeyHeader = "xk5.public."
	SecretKeyHeader = "xk5.secret."
	LIDHeader       = "xk5.lid."
	PIDHeader       = "xk5.pid."
	SIDHeader       = "xk5.sid."
)

const idDigestSize = 33 // 264 bits -> 44 Base64url chars

var (
	_ pase2go.LocalEncryptor = SymmetricKey{}
	_ pase2go.LocalDecryptor = SymmetricKey{}
	_ pase2go.PublicSigner   = SecretKey{}
	_ pase2go.PublicVerifier = PublicKey{}
)

// SymmetricKey represents a 256-bit key intended strictly for v5.local tokens.
type SymmetricKey struct {
	material []byte
}

// NewSymmetricKey generates a cryptographically random 32-byte v5.local key.
func NewSymmetricKey() SymmetricKey {
	b := make([]byte, SymmetricKeySize)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("v5: rand.Read failed: %v", err))
	}
	return SymmetricKey{material: b}
}

// SymmetricKeyFromBytes constructs a SymmetricKey from a 32-byte slice.
func SymmetricKeyFromBytes(b []byte) (SymmetricKey, error) {
	if len(b) != SymmetricKeySize {
		return SymmetricKey{}, fmt.Errorf("%w: symmetric key must be %d bytes", errs.ErrInvalidKey, SymmetricKeySize)
	}
	return SymmetricKey{material: bytes.Clone(b)}, nil
}

// ExportBytes returns a defensive copy of the 32-byte key material, or nil if uninitialized/cleared.
func (k SymmetricKey) ExportBytes() []byte {
	if len(k.material) != SymmetricKeySize {
		return nil
	}
	return bytes.Clone(k.material)
}

// Equal compares two SymmetricKeys in constant time.
func (k SymmetricKey) Equal(other SymmetricKey) bool {
	if len(k.material) != SymmetricKeySize || len(other.material) != SymmetricKeySize {
		return false
	}
	return encoding.ConstantTimeEqual(k.material, other.material)
}

// Clear overwrites the underlying key material with zero bytes.
func (k *SymmetricKey) Clear() {
	if k == nil {
		return
	}
	encoding.ZeroBytes(k.material)
	k.material = nil
}

// Encrypt encrypts payload with optional footer and implicit assertion into a v5.local token.
func (k SymmetricKey) Encrypt(payload, footer, implicit []byte) (string, error) {
	return Encrypt(k, payload, footer, implicit)
}

// Decrypt authenticates and decrypts a v5.local token using k.
func (k SymmetricKey) Decrypt(token string, implicit []byte) (payload, footer []byte, err error) {
	return Decrypt(k, token, implicit)
}

// SecretKey represents an ML-DSA-87 signing key intended strictly for v5.public tokens.
type SecretKey struct {
	sk      *mldsa.PrivateKey
	seed    []byte
	pkBytes []byte
}

// NewAsymmetricSecretKey generates a cryptographically random ML-DSA-87 keypair.
func NewAsymmetricSecretKey() (SecretKey, error) {
	seed := make([]byte, SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return SecretKey{}, fmt.Errorf("v5: generate seed: %w", err)
	}
	sk, err := SecretKeyFromSeed(seed)
	encoding.ZeroBytes(seed)
	return sk, err
}

// SecretKeyFromSeed derives an ML-DSA-87 SecretKey from a 32-byte seed.
func SecretKeyFromSeed(seed []byte) (SecretKey, error) {
	if len(seed) != SeedSize {
		return SecretKey{}, fmt.Errorf("%w: secret key seed must be %d bytes", errs.ErrInvalidKey, SeedSize)
	}
	seedCopy := bytes.Clone(seed)
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seedCopy)
	if err != nil {
		encoding.ZeroBytes(seedCopy)
		return SecretKey{}, fmt.Errorf("%w: ML-DSA-87 seed: %v", errs.ErrInvalidKey, err)
	}
	pkBytes := sk.PublicKey().Bytes()
	if len(pkBytes) != PublicKeySize {
		encoding.ZeroBytes(seedCopy)
		return SecretKey{}, fmt.Errorf("%w: unexpected ML-DSA-87 public key size", errs.ErrInvalidKey)
	}
	return SecretKey{
		sk:      sk,
		seed:    seedCopy,
		pkBytes: pkBytes,
	}, nil
}

// Public returns the corresponding ML-DSA-87 PublicKey, or a zero PublicKey if uninitialized.
func (k SecretKey) Public() PublicKey {
	if k.sk == nil || len(k.pkBytes) != PublicKeySize {
		return PublicKey{}
	}
	return PublicKey{
		pk:  k.sk.PublicKey(),
		raw: bytes.Clone(k.pkBytes),
	}
}

// Seed returns a defensive copy of the 32-byte ML-DSA-87 seed, or nil if uninitialized.
func (k SecretKey) Seed() []byte {
	if k.sk == nil || len(k.seed) != SeedSize {
		return nil
	}
	return bytes.Clone(k.seed)
}

// Equal compares two SecretKeys in constant time.
func (k SecretKey) Equal(other SecretKey) bool {
	if k.sk == nil || other.sk == nil || len(k.seed) != SeedSize || len(other.seed) != SeedSize {
		return false
	}
	return encoding.ConstantTimeEqual(k.seed, other.seed)
}

// Clear wipes the seed buffer and clears the key reference.
func (k *SecretKey) Clear() {
	if k == nil {
		return
	}
	encoding.ZeroBytes(k.seed)
	encoding.ZeroBytes(k.pkBytes)
	k.seed = nil
	k.pkBytes = nil
	k.sk = nil
}

// Sign signs payload with optional footer and implicit assertion into a v5.public token.
func (k SecretKey) Sign(payload, footer, implicit []byte) (string, error) {
	return Sign(k, payload, footer, implicit)
}

// PublicKey represents an ML-DSA-87 public key intended strictly for v5.public tokens.
type PublicKey struct {
	pk  *mldsa.PublicKey
	raw []byte
}

// PublicKeyFromBytes decodes a 2592-byte ML-DSA-87 public key.
func PublicKeyFromBytes(b []byte) (PublicKey, error) {
	if len(b) != PublicKeySize {
		return PublicKey{}, fmt.Errorf("%w: public key must be %d bytes", errs.ErrInvalidKey, PublicKeySize)
	}
	raw := bytes.Clone(b)
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: ML-DSA-87 public key: %v", errs.ErrInvalidKey, err)
	}
	return PublicKey{
		pk:  pk,
		raw: raw,
	}, nil
}

// ExportBytes returns a defensive copy of the 2592-byte public key, or nil if uninitialized.
func (k PublicKey) ExportBytes() []byte {
	if k.pk == nil || len(k.raw) != PublicKeySize {
		return nil
	}
	return bytes.Clone(k.raw)
}

// Equal compares two PublicKeys in constant time.
func (k PublicKey) Equal(other PublicKey) bool {
	if k.pk == nil || other.pk == nil || len(k.raw) != PublicKeySize || len(other.raw) != PublicKeySize {
		return false
	}
	return encoding.ConstantTimeEqual(k.raw, other.raw)
}

// Verify verifies a v5.public token using k.
func (k PublicKey) Verify(token string, implicit []byte) (payload, footer []byte, err error) {
	return Verify(k, token, implicit)
}

// EncodeLocal serializes a v5.local SymmetricKey with prefix "xk5.local.".
func EncodeLocal(key SymmetricKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != SymmetricKeySize {
		return "", fmt.Errorf("%w: uninitialized symmetric key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(raw)
	return LocalKeyHeader + encoding.Encode(raw), nil
}

// DecodeLocal deserializes an "xk5.local." key string into a SymmetricKey.
func DecodeLocal(s string) (SymmetricKey, error) {
	raw, err := decodeKeyPayload(s, LocalKeyHeader, SymmetricKeySize)
	if err != nil {
		return SymmetricKey{}, err
	}
	defer encoding.ZeroBytes(raw)
	return SymmetricKeyFromBytes(raw)
}

// EncodePublic serializes an ML-DSA-87 PublicKey with prefix "xk5.public.".
func EncodePublic(key PublicKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != PublicKeySize {
		return "", fmt.Errorf("%w: uninitialized public key", errs.ErrInvalidKey)
	}
	return PublicKeyHeader + encoding.Encode(raw), nil
}

// DecodePublic deserializes an "xk5.public." key string into a PublicKey.
func DecodePublic(s string) (PublicKey, error) {
	raw, err := decodeKeyPayload(s, PublicKeyHeader, PublicKeySize)
	if err != nil {
		return PublicKey{}, err
	}
	return PublicKeyFromBytes(raw)
}

// EncodeSecret serializes an ML-DSA-87 SecretKey seed with prefix "xk5.secret.".
func EncodeSecret(key SecretKey) (string, error) {
	seed := key.Seed()
	if len(seed) != SeedSize {
		return "", fmt.Errorf("%w: uninitialized secret key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(seed)
	return SecretKeyHeader + encoding.Encode(seed), nil
}

// DecodeSecret deserializes an "xk5.secret." seed string into a SecretKey.
func DecodeSecret(s string) (SecretKey, error) {
	raw, err := decodeKeyPayload(s, SecretKeyHeader, SeedSize)
	if err != nil {
		return SecretKey{}, err
	}
	defer encoding.ZeroBytes(raw)
	return SecretKeyFromSeed(raw)
}

// LocalID computes the experimental "xk5.lid." identifier for key using SHA-384(idHeader || serialized)[0:33].
func LocalID(key SymmetricKey) (string, error) {
	ser, err := EncodeLocal(key)
	if err != nil {
		return "", err
	}
	return computeSHA384ID(LIDHeader, ser), nil
}

// PublicID computes the experimental "xk5.pid." identifier for key using SHA-384(idHeader || serialized)[0:33].
func PublicID(key PublicKey) (string, error) {
	ser, err := EncodePublic(key)
	if err != nil {
		return "", err
	}
	return computeSHA384ID(PIDHeader, ser), nil
}

// SecretID computes the experimental "xk5.sid." identifier for key using SHA-384(idHeader || serialized)[0:33].
func SecretID(key SecretKey) (string, error) {
	ser, err := EncodeSecret(key)
	if err != nil {
		return "", err
	}
	return computeSHA384ID(SIDHeader, ser), nil
}

func computeSHA384ID(idHeader, serialized string) string {
	h := sha512.New384()
	_, _ = h.Write([]byte(idHeader))
	_, _ = h.Write([]byte(serialized))
	var sum [sha512.Size384]byte
	h.Sum(sum[:0])
	return idHeader + encoding.Encode(sum[:idDigestSize])
}

func decodeKeyPayload(s, header string, wantLen int) ([]byte, error) {
	if !strings.HasPrefix(s, header) {
		return nil, errs.ErrInvalidHeader
	}
	rest := s[len(header):]
	if rest == "" || strings.IndexByte(rest, '.') >= 0 {
		return nil, errs.ErrInvalidToken
	}
	raw, err := encoding.Decode(rest)
	if err != nil {
		return nil, err
	}
	if len(raw) != wantLen {
		encoding.ZeroBytes(raw)
		return nil, fmt.Errorf("%w: unexpected decoded key length", errs.ErrInvalidKey)
	}
	return raw, nil
}

func splitToken(token, expectedHeader string) (body, footer []byte, err error) {
	if !strings.HasPrefix(token, expectedHeader) {
		return nil, nil, errs.ErrInvalidHeader
	}
	rest := token[len(expectedHeader):]
	var encBody, encFooter string
	if idx := strings.IndexByte(rest, '.'); idx >= 0 {
		encBody = rest[:idx]
		encFooter = rest[idx+1:]
		if encFooter == "" || strings.IndexByte(encFooter, '.') >= 0 {
			return nil, nil, errs.ErrInvalidToken
		}
	} else {
		encBody = rest
	}
	if encBody == "" {
		return nil, nil, errs.ErrInvalidToken
	}

	body, err = encoding.Decode(encBody)
	if err != nil {
		return nil, nil, err
	}
	if encFooter != "" {
		footer, err = encoding.Decode(encFooter)
		if err != nil {
			return nil, nil, err
		}
		if len(footer) == 0 {
			return nil, nil, errs.ErrInvalidToken
		}
	}
	return body, footer, nil
}

func formatToken(header string, body, footer []byte) string {
	bodyEncLen := encoding.EncodedLen(len(body))
	total := len(header) + bodyEncLen
	var footerEncLen int
	if len(footer) > 0 {
		footerEncLen = encoding.EncodedLen(len(footer))
		total += 1 + footerEncLen
	}

	out := make([]byte, total)
	n := copy(out, header)
	encoding.EncodeToBuf(out[n:n+bodyEncLen], body)
	n += bodyEncLen
	if len(footer) > 0 {
		out[n] = '.'
		n++
		encoding.EncodeToBuf(out[n:n+footerEncLen], footer)
	}
	return unsafe.String(unsafe.SliceData(out), len(out))
}
