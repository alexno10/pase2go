//go:build go1.27

// Package v6 is EXPERIMENTAL - DO NOT USE IN PRODUCTION.
//
// It implements the draft PASETO Version 6 specification (Sodium PQC family):
//   - v6.local:  XChaCha20 + BLAKE2b-MAC
//   - v6.public: Pure ML-DSA-44 (FIPS 204) with public-key-bound PAE
package v6

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"sync"

	"github.com/alexno10/pase2go"
	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	"github.com/alexno10/pase2go/internal/tokenfmt"
	"golang.org/x/crypto/blake2b"
)

const (
	// SymmetricKeySize is the required length in bytes of a v6.local key.
	SymmetricKeySize = 32
	// SeedSize is the length in bytes of an ML-DSA-44 private key seed.
	SeedSize = mldsa.PrivateKeySize // 32
	// PublicKeySize is the byte length of an ML-DSA-44 public key.
	PublicKeySize = 1312
	// SignatureSize is the byte length of an ML-DSA-44 signature.
	SignatureSize = 2420
)

// Experimental PASERK-style key headers for draft v6 (prefixed with "xk6."
// to avoid colliding with any future finalized PASERK v6 specification).
const (
	LocalKeyHeader      = "xk6.local."
	PublicKeyHeader     = "xk6.public."
	SecretKeyHeader     = "xk6.secret."
	LIDHeader           = "xk6.lid."
	PIDHeader           = "xk6.pid."
	SIDHeader           = "xk6.sid."
	LocalWrapPIEHeader  = "xk6.local-wrap.pie."
	SecretWrapPIEHeader = "xk6.secret-wrap.pie."
)

const idDigestSize = 33 // 264 bits -> 44 Base64url chars

var (
	_ pase2go.LocalEncryptor = SymmetricKey{}
	_ pase2go.LocalDecryptor = SymmetricKey{}
	_ pase2go.PublicSigner   = SecretKey{}
	_ pase2go.PublicVerifier = PublicKey{}
)

type symKeyState struct {
	mu       sync.RWMutex
	cleared  bool
	material [SymmetricKeySize]byte
}

// SymmetricKey represents a 256-bit key intended strictly for v6.local tokens.
// Value copies share the same lifecycle: calling Clear invalidates all copies atomically.
type SymmetricKey struct {
	state *symKeyState
}

// NewSymmetricKey generates a cryptographically random 32-byte v6.local key.
func NewSymmetricKey() SymmetricKey {
	st := &symKeyState{}
	if _, err := rand.Read(st.material[:]); err != nil {
		panic(fmt.Sprintf("v6: rand.Read failed: %v", err))
	}
	return SymmetricKey{state: st}
}

// SymmetricKeyFromBytes constructs a SymmetricKey from a 32-byte slice.
func SymmetricKeyFromBytes(b []byte) (SymmetricKey, error) {
	if len(b) != SymmetricKeySize {
		return SymmetricKey{}, fmt.Errorf("%w: symmetric key must be %d bytes", errs.ErrInvalidKey, SymmetricKeySize)
	}
	st := &symKeyState{}
	copy(st.material[:], b)
	return SymmetricKey{state: st}, nil
}

func (k SymmetricKey) copyBytes(dst *[SymmetricKeySize]byte) bool {
	if k.state == nil {
		return false
	}
	k.state.mu.RLock()
	if k.state.cleared {
		k.state.mu.RUnlock()
		return false
	}
	*dst = k.state.material
	k.state.mu.RUnlock()
	return true
}

// ExportBytes returns a defensive copy of the 32-byte key material, or nil if uninitialized/cleared.
func (k SymmetricKey) ExportBytes() []byte {
	var buf [SymmetricKeySize]byte
	if !k.copyBytes(&buf) {
		return nil
	}
	out := make([]byte, SymmetricKeySize)
	copy(out, buf[:])
	encoding.ZeroBytes(buf[:])
	return out
}

// Equal compares two SymmetricKeys in constant time.
func (k SymmetricKey) Equal(other SymmetricKey) bool {
	var a, b [SymmetricKeySize]byte
	defer encoding.ZeroBytes(a[:])
	defer encoding.ZeroBytes(b[:])
	if !k.copyBytes(&a) || !other.copyBytes(&b) {
		return false
	}
	return encoding.ConstantTimeEqual(a[:], b[:])
}

// Clear overwrites the underlying key material with zero bytes and invalidates all copies.
func (k *SymmetricKey) Clear() {
	if k == nil || k.state == nil {
		return
	}
	k.state.mu.Lock()
	encoding.ZeroBytes(k.state.material[:])
	k.state.cleared = true
	k.state.mu.Unlock()
}

// String returns a redacted placeholder to prevent accidental secret logging.
func (k SymmetricKey) String() string { return "[REDACTED x/pqc/v6.SymmetricKey]" }

// GoString returns a redacted placeholder to prevent accidental secret logging with %#v.
func (k SymmetricKey) GoString() string { return "[REDACTED x/pqc/v6.SymmetricKey]" }

// Encrypt encrypts payload with optional footer and implicit assertion into a v6.local token.
func (k SymmetricKey) Encrypt(payload, footer, implicit []byte) (string, error) {
	return Encrypt(k, payload, footer, implicit)
}

// Decrypt authenticates and decrypts a v6.local token using k.
func (k SymmetricKey) Decrypt(token string, implicit []byte) (payload, footer []byte, err error) {
	return Decrypt(k, token, implicit)
}

type secretKeyState struct {
	mu      sync.RWMutex
	cleared bool
	sk      *mldsa.PrivateKey
	seed    [SeedSize]byte
	pkBytes []byte
}

// SecretKey represents an ML-DSA-44 signing key intended strictly for v6.public tokens.
// Value copies share the same lifecycle: calling Clear invalidates all copies atomically.
type SecretKey struct {
	state *secretKeyState
}

// NewAsymmetricSecretKey generates a cryptographically random ML-DSA-44 keypair.
func NewAsymmetricSecretKey() (SecretKey, error) {
	var seed [SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return SecretKey{}, fmt.Errorf("v6: generate seed: %w", err)
	}
	defer encoding.ZeroBytes(seed[:])
	return SecretKeyFromSeed(seed[:])
}

// SecretKeyFromSeed derives an ML-DSA-44 SecretKey from a 32-byte seed.
func SecretKeyFromSeed(seed []byte) (SecretKey, error) {
	if len(seed) != SeedSize {
		return SecretKey{}, fmt.Errorf("%w: secret key seed must be %d bytes", errs.ErrInvalidKey, SeedSize)
	}
	st := &secretKeyState{}
	copy(st.seed[:], seed)
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), st.seed[:])
	if err != nil {
		encoding.ZeroBytes(st.seed[:])
		return SecretKey{}, fmt.Errorf("%w: ML-DSA-44 seed: %v", errs.ErrInvalidKey, err)
	}
	pkBytes := sk.PublicKey().Bytes()
	if len(pkBytes) != PublicKeySize {
		encoding.ZeroBytes(st.seed[:])
		return SecretKey{}, fmt.Errorf("%w: unexpected ML-DSA-44 public key size", errs.ErrInvalidKey)
	}
	st.sk = sk
	st.pkBytes = pkBytes
	return SecretKey{state: st}, nil
}

func (k SecretKey) snapshot() (*mldsa.PrivateKey, []byte, bool) {
	if k.state == nil {
		return nil, nil, false
	}
	k.state.mu.RLock()
	if k.state.cleared || k.state.sk == nil || len(k.state.pkBytes) != PublicKeySize {
		k.state.mu.RUnlock()
		return nil, nil, false
	}
	sk := k.state.sk
	pkBytes := bytes.Clone(k.state.pkBytes)
	k.state.mu.RUnlock()
	return sk, pkBytes, true
}

func (k SecretKey) copySeed(dst *[SeedSize]byte) bool {
	if k.state == nil {
		return false
	}
	k.state.mu.RLock()
	if k.state.cleared || k.state.sk == nil {
		k.state.mu.RUnlock()
		return false
	}
	*dst = k.state.seed
	k.state.mu.RUnlock()
	return true
}

// Public returns the corresponding ML-DSA-44 PublicKey, or a zero PublicKey if uninitialized or cleared.
func (k SecretKey) Public() PublicKey {
	sk, pkBytes, ok := k.snapshot()
	if !ok {
		return PublicKey{}
	}
	return PublicKey{
		pk:  sk.PublicKey(),
		raw: pkBytes,
	}
}

// Seed returns a defensive copy of the 32-byte ML-DSA-44 seed, or nil if uninitialized or cleared.
func (k SecretKey) Seed() []byte {
	var buf [SeedSize]byte
	if !k.copySeed(&buf) {
		return nil
	}
	out := make([]byte, SeedSize)
	copy(out, buf[:])
	encoding.ZeroBytes(buf[:])
	return out
}

// Equal compares two SecretKeys in constant time.
func (k SecretKey) Equal(other SecretKey) bool {
	var a, b [SeedSize]byte
	defer encoding.ZeroBytes(a[:])
	defer encoding.ZeroBytes(b[:])
	if !k.copySeed(&a) || !other.copySeed(&b) {
		return false
	}
	return encoding.ConstantTimeEqual(a[:], b[:])
}

// Clear wipes the seed buffer and invalidates the key and all copies atomically.
func (k *SecretKey) Clear() {
	if k == nil || k.state == nil {
		return
	}
	k.state.mu.Lock()
	encoding.ZeroBytes(k.state.seed[:])
	encoding.ZeroBytes(k.state.pkBytes)
	k.state.pkBytes = nil
	k.state.sk = nil
	k.state.cleared = true
	k.state.mu.Unlock()
}

// String returns a redacted placeholder to prevent accidental secret logging.
func (k SecretKey) String() string { return "[REDACTED x/pqc/v6.SecretKey]" }

// GoString returns a redacted placeholder to prevent accidental secret logging with %#v.
func (k SecretKey) GoString() string { return "[REDACTED x/pqc/v6.SecretKey]" }

// Sign signs payload with optional footer and implicit assertion into a v6.public token.
func (k SecretKey) Sign(payload, footer, implicit []byte) (string, error) {
	return Sign(k, payload, footer, implicit)
}

// PublicKey represents an ML-DSA-44 public key intended strictly for v6.public tokens.
type PublicKey struct {
	pk  *mldsa.PublicKey
	raw []byte
}

// PublicKeyFromBytes decodes a 1312-byte ML-DSA-44 public key.
func PublicKeyFromBytes(b []byte) (PublicKey, error) {
	if len(b) != PublicKeySize {
		return PublicKey{}, fmt.Errorf("%w: public key must be %d bytes", errs.ErrInvalidKey, PublicKeySize)
	}
	raw := bytes.Clone(b)
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), raw)
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: ML-DSA-44 public key: %v", errs.ErrInvalidKey, err)
	}
	return PublicKey{
		pk:  pk,
		raw: raw,
	}, nil
}

// ExportBytes returns a defensive copy of the 1312-byte public key, or nil if uninitialized.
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

// Verify verifies a v6.public token using k.
func (k PublicKey) Verify(token string, implicit []byte) (payload, footer []byte, err error) {
	return Verify(k, token, implicit)
}

// EncodeLocal serializes a v6.local SymmetricKey with prefix "xk6.local.".
func EncodeLocal(key SymmetricKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != SymmetricKeySize {
		return "", fmt.Errorf("%w: uninitialized symmetric key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(raw)
	return LocalKeyHeader + encoding.Encode(raw), nil
}

// DecodeLocal deserializes an "xk6.local." key string into a SymmetricKey.
func DecodeLocal(s string) (SymmetricKey, error) {
	raw, err := tokenfmt.DecodeKeyPayload(s, LocalKeyHeader, SymmetricKeySize)
	if err != nil {
		return SymmetricKey{}, err
	}
	defer encoding.ZeroBytes(raw)
	return SymmetricKeyFromBytes(raw)
}

// EncodePublic serializes an ML-DSA-44 PublicKey with prefix "xk6.public.".
func EncodePublic(key PublicKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != PublicKeySize {
		return "", fmt.Errorf("%w: uninitialized public key", errs.ErrInvalidKey)
	}
	return PublicKeyHeader + encoding.Encode(raw), nil
}

// DecodePublic deserializes an "xk6.public." key string into a PublicKey.
func DecodePublic(s string) (PublicKey, error) {
	raw, err := tokenfmt.DecodeKeyPayload(s, PublicKeyHeader, PublicKeySize)
	if err != nil {
		return PublicKey{}, err
	}
	return PublicKeyFromBytes(raw)
}

// EncodeSecret serializes an ML-DSA-44 SecretKey seed with prefix "xk6.secret.".
func EncodeSecret(key SecretKey) (string, error) {
	seed := key.Seed()
	if len(seed) != SeedSize {
		return "", fmt.Errorf("%w: uninitialized secret key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(seed)
	return SecretKeyHeader + encoding.Encode(seed), nil
}

// DecodeSecret deserializes an "xk6.secret." seed string into a SecretKey.
func DecodeSecret(s string) (SecretKey, error) {
	raw, err := tokenfmt.DecodeKeyPayload(s, SecretKeyHeader, SeedSize)
	if err != nil {
		return SecretKey{}, err
	}
	defer encoding.ZeroBytes(raw)
	return SecretKeyFromSeed(raw)
}

// LocalID computes the experimental "xk6.lid." identifier using BLAKE2b-264
// without allocating an immutable heap string containing the plaintext key.
func LocalID(key SymmetricKey) (string, error) {
	var raw [SymmetricKeySize]byte
	if !key.copyBytes(&raw) {
		return "", fmt.Errorf("%w: uninitialized symmetric key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(raw[:])
	var encBuf [43]byte
	defer encoding.ZeroBytes(encBuf[:])
	enc := encoding.EncodeToBuf(encBuf[:], raw[:])
	return computeBLAKE2bIDParts(LIDHeader, []byte(LocalKeyHeader), enc)
}

// PublicID computes the experimental "xk6.pid." identifier using BLAKE2b-264.
func PublicID(key PublicKey) (string, error) {
	ser, err := EncodePublic(key)
	if err != nil {
		return "", err
	}
	return computeBLAKE2bIDParts(PIDHeader, []byte(ser))
}

// SecretID computes the experimental "xk6.sid." identifier using BLAKE2b-264
// without allocating an immutable heap string containing the secret seed.
func SecretID(key SecretKey) (string, error) {
	var seed [SeedSize]byte
	if !key.copySeed(&seed) {
		return "", fmt.Errorf("%w: uninitialized secret key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(seed[:])
	var encBuf [43]byte
	defer encoding.ZeroBytes(encBuf[:])
	enc := encoding.EncodeToBuf(encBuf[:], seed[:])
	return computeBLAKE2bIDParts(SIDHeader, []byte(SecretKeyHeader), enc)
}

func computeBLAKE2bIDParts(idHeader string, parts ...[]byte) (string, error) {
	h, err := blake2b.New(idDigestSize, nil)
	if err != nil {
		return "", fmt.Errorf("v6: blake2b init: %w", err)
	}
	_, _ = h.Write([]byte(idHeader))
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	var digest [idDigestSize]byte
	h.Sum(digest[:0])
	return idHeader + encoding.Encode(digest[:]), nil
}
