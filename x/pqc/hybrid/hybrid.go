//go:build go1.27

// Package hybrid is EXPERIMENTAL - DO NOT USE IN PRODUCTION.
//
// It implements hybrid Ed25519 + ML-DSA-65 asymmetric token signing and
// verification (composite defense-in-depth: verification requires BOTH
// signatures to validate against a PAE message binding both public keys).
package hybrid

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"sync"

	"github.com/alexno10/pase2go"
	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	"github.com/alexno10/pase2go/internal/pae"
	"github.com/alexno10/pase2go/internal/tokenfmt"
	"golang.org/x/crypto/blake2b"
)

// Experimental hybrid token and key serialization headers.
const (
	Header          = "xpqc.ed25519-mldsa65.public."
	PublicKeyHeader = "xpqc.ed25519-mldsa65.public-key."
	SecretKeyHeader = "xpqc.ed25519-mldsa65.secret-key."
	PIDHeader       = "xpqc.ed25519-mldsa65.pid."
	SIDHeader       = "xpqc.ed25519-mldsa65.sid."
)

const (
	edSeedSize    = ed25519.SeedSize        // 32
	edPubSize     = ed25519.PublicKeySize   // 32
	edSigSize     = ed25519.SignatureSize   // 64
	mlSeedSize    = mldsa.PrivateKeySize    // 32
	mlPubSize     = 1952                    // ML-DSA-65 public key size
	mlSigSize     = 3309                    // ML-DSA-65 signature size
	idDigestSize  = 33                      // 264 bits -> 44 Base64url chars
	SeedSize      = edSeedSize + mlSeedSize // 64
	PublicKeySize = edPubSize + mlPubSize   // 1984
	SignatureSize = edSigSize + mlSigSize   // 3373
)

var (
	headerBytes = []byte(Header)

	_ pase2go.PublicSigner   = (*SecretKey)(nil)
	_ pase2go.PublicVerifier = (*PublicKey)(nil)
)

// SecretKey holds a composite Ed25519 + ML-DSA-65 signing keypair.
type SecretKey struct {
	mu      sync.RWMutex
	edSK    ed25519.PrivateKey
	mlSK    *mldsa.PrivateKey
	mlSeed  []byte
	edPK    []byte
	mlPKRaw []byte
}

// PublicKey holds a composite Ed25519 + ML-DSA-65 verification key.
type PublicKey struct {
	edPK    ed25519.PublicKey
	mlPK    *mldsa.PublicKey
	mlPKRaw []byte
}

// GenerateKey generates a fresh random composite Ed25519 + ML-DSA-65 keypair.
func GenerateKey() (*SecretKey, error) {
	seed := make([]byte, SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("hybrid: generate seed: %w", err)
	}
	defer encoding.ZeroBytes(seed)
	return SecretKeyFromSeed(seed)
}

// SecretKeyFromSeed derives a composite SecretKey from a 64-byte seed
// (32-byte Ed25519 seed || 32-byte ML-DSA-65 seed).
func SecretKeyFromSeed(seed []byte) (*SecretKey, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("%w: hybrid seed must be %d bytes", errs.ErrInvalidKey, SeedSize)
	}
	edSK := ed25519.NewKeyFromSeed(seed[:edSeedSize])
	mlSeed := bytes.Clone(seed[edSeedSize:])
	mlSK, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		encoding.ZeroBytes(edSK)
		encoding.ZeroBytes(mlSeed)
		return nil, fmt.Errorf("%w: ML-DSA-65 seed: %v", errs.ErrInvalidKey, err)
	}
	mlPKRaw := mlSK.PublicKey().Bytes()
	if len(mlPKRaw) != mlPubSize {
		encoding.ZeroBytes(edSK)
		encoding.ZeroBytes(mlSeed)
		return nil, fmt.Errorf("%w: unexpected ML-DSA-65 public key size", errs.ErrInvalidKey)
	}
	edPK := bytes.Clone(edSK[edSeedSize:])
	return &SecretKey{
		edSK:    edSK,
		mlSK:    mlSK,
		mlSeed:  mlSeed,
		edPK:    edPK,
		mlPKRaw: mlPKRaw,
	}, nil
}

// PublicKeyFromBytes decodes a 1984-byte composite PublicKey
// (32-byte Ed25519 public key || 1952-byte ML-DSA-65 public key).
func PublicKeyFromBytes(raw []byte) (*PublicKey, error) {
	if len(raw) != PublicKeySize {
		return nil, fmt.Errorf("%w: hybrid public key must be %d bytes", errs.ErrInvalidKey, PublicKeySize)
	}
	edPK := bytes.Clone(raw[:edPubSize])
	mlPKRaw := bytes.Clone(raw[edPubSize:])
	mlPK, err := mldsa.NewPublicKey(mldsa.MLDSA65(), mlPKRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-DSA-65 public key: %v", errs.ErrInvalidKey, err)
	}
	return &PublicKey{
		edPK:    ed25519.PublicKey(edPK),
		mlPK:    mlPK,
		mlPKRaw: mlPKRaw,
	}, nil
}

// Public returns the corresponding composite PublicKey, or nil if k is uninitialized or cleared.
func (k *SecretKey) Public() *PublicKey {
	if k == nil {
		return nil
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if len(k.edSK) != ed25519.PrivateKeySize || k.mlSK == nil || len(k.edPK) != edPubSize || len(k.mlPKRaw) != mlPubSize {
		return nil
	}
	return &PublicKey{
		edPK:    ed25519.PublicKey(bytes.Clone(k.edPK)),
		mlPK:    k.mlSK.PublicKey(),
		mlPKRaw: bytes.Clone(k.mlPKRaw),
	}
}

// Seed returns a defensive copy of the 64-byte composite seed, or nil if uninitialized or cleared.
func (k *SecretKey) Seed() []byte {
	if k == nil {
		return nil
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if len(k.edSK) != ed25519.PrivateKeySize || k.mlSK == nil || len(k.mlSeed) != mlSeedSize {
		return nil
	}
	out := make([]byte, SeedSize)
	copy(out[:edSeedSize], k.edSK[:edSeedSize])
	copy(out[edSeedSize:], k.mlSeed)
	return out
}

// Equal compares two SecretKeys in constant time.
func (k *SecretKey) Equal(other *SecretKey) bool {
	if k == nil || other == nil {
		return false
	}
	s1 := k.Seed()
	s2 := other.Seed()
	defer encoding.ZeroBytes(s1)
	defer encoding.ZeroBytes(s2)
	if len(s1) != SeedSize || len(s2) != SeedSize {
		return false
	}
	return encoding.ConstantTimeEqual(s1, s2)
}

// Clear wipes sensitive seed and private key buffers and invalidates the key.
func (k *SecretKey) Clear() {
	if k == nil {
		return
	}
	k.mu.Lock()
	encoding.ZeroBytes(k.edSK)
	encoding.ZeroBytes(k.mlSeed)
	encoding.ZeroBytes(k.edPK)
	encoding.ZeroBytes(k.mlPKRaw)
	k.edSK = nil
	k.mlSK = nil
	k.mlSeed = nil
	k.edPK = nil
	k.mlPKRaw = nil
	k.mu.Unlock()
}

// String returns a redacted placeholder to prevent accidental secret logging.
func (k *SecretKey) String() string {
	return "[REDACTED x/pqc/hybrid.SecretKey]"
}

// GoString returns a redacted placeholder to prevent accidental secret logging with %#v.
func (k *SecretKey) GoString() string {
	return "[REDACTED x/pqc/hybrid.SecretKey]"
}

// ExportBytes returns a defensive copy of the 1984-byte composite public key, or nil if uninitialized.
func (k *PublicKey) ExportBytes() []byte {
	if k == nil || len(k.edPK) != edPubSize || k.mlPK == nil || len(k.mlPKRaw) != mlPubSize {
		return nil
	}
	out := make([]byte, PublicKeySize)
	copy(out[:edPubSize], k.edPK)
	copy(out[edPubSize:], k.mlPKRaw)
	return out
}

// Equal compares two PublicKeys in constant time.
func (k *PublicKey) Equal(other *PublicKey) bool {
	if k == nil || other == nil {
		return false
	}
	b1 := k.ExportBytes()
	b2 := other.ExportBytes()
	if len(b1) != PublicKeySize || len(b2) != PublicKeySize {
		return false
	}
	return encoding.ConstantTimeEqual(b1, b2)
}

// ID computes the experimental key identifier "xpqc.ed25519-mldsa65.pid." using BLAKE2b-264.
func (k *PublicKey) ID() (string, error) {
	return PublicID(k)
}

// PublicID computes the experimental "xpqc.ed25519-mldsa65.pid." identifier using BLAKE2b-264.
func PublicID(key *PublicKey) (string, error) {
	ser, err := EncodePublic(key)
	if err != nil {
		return "", err
	}
	return computeBLAKE2bID(PIDHeader, []byte(ser))
}

// SecretID computes the experimental "xpqc.ed25519-mldsa65.sid." identifier using BLAKE2b-264
// without allocating an immutable heap string containing the secret seed.
func SecretID(key *SecretKey) (string, error) {
	seed := key.Seed()
	if len(seed) != SeedSize {
		return "", fmt.Errorf("%w: uninitialized hybrid secret key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(seed)
	var encBuf [86]byte // EncodedLen(64) == 86
	defer encoding.ZeroBytes(encBuf[:])
	enc := encoding.EncodeToBuf(encBuf[:], seed)
	return computeBLAKE2bID(SIDHeader, []byte(SecretKeyHeader), enc)
}

func computeBLAKE2bID(idHeader string, parts ...[]byte) (string, error) {
	h, err := blake2b.New(idDigestSize, nil)
	if err != nil {
		return "", fmt.Errorf("hybrid: blake2b init: %w", err)
	}
	_, _ = h.Write([]byte(idHeader))
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	var digest [idDigestSize]byte
	h.Sum(digest[:0])
	return idHeader + encoding.Encode(digest[:]), nil
}

// EncodePublic serializes a composite PublicKey.
func EncodePublic(key *PublicKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != PublicKeySize {
		return "", fmt.Errorf("%w: uninitialized hybrid public key", errs.ErrInvalidKey)
	}
	return PublicKeyHeader + encoding.Encode(raw), nil
}

// DecodePublic deserializes a composite PublicKey string.
func DecodePublic(s string) (*PublicKey, error) {
	raw, err := tokenfmt.DecodeKeyPayload(s, PublicKeyHeader, PublicKeySize)
	if err != nil {
		return nil, err
	}
	return PublicKeyFromBytes(raw)
}

// EncodeSecret serializes a composite SecretKey seed.
func EncodeSecret(key *SecretKey) (string, error) {
	seed := key.Seed()
	if len(seed) != SeedSize {
		return "", fmt.Errorf("%w: uninitialized hybrid secret key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(seed)
	return SecretKeyHeader + encoding.Encode(seed), nil
}

// DecodeSecret deserializes a composite SecretKey seed string.
func DecodeSecret(s string) (*SecretKey, error) {
	raw, err := tokenfmt.DecodeKeyPayload(s, SecretKeyHeader, SeedSize)
	if err != nil {
		return nil, err
	}
	defer encoding.ZeroBytes(raw)
	return SecretKeyFromSeed(raw)
}

// Sign signs payload with both Ed25519 and ML-DSA-65 over PAE(edPK, mldsaPK, Header, payload, footer, implicit).
func (k *SecretKey) Sign(payload, footer, implicit []byte) (string, error) {
	if k == nil {
		return "", fmt.Errorf("%w: uninitialized hybrid secret key", errs.ErrInvalidKey)
	}
	k.mu.RLock()
	if len(k.edSK) != ed25519.PrivateKeySize || k.mlSK == nil || len(k.edPK) != edPubSize || len(k.mlPKRaw) != mlPubSize {
		k.mu.RUnlock()
		return "", fmt.Errorf("%w: uninitialized hybrid secret key", errs.ErrInvalidKey)
	}
	var edSKCopy [ed25519.PrivateKeySize]byte
	copy(edSKCopy[:], k.edSK)
	mlSK := k.mlSK
	edPK := bytes.Clone(k.edPK)
	mlPKRaw := bytes.Clone(k.mlPKRaw)
	k.mu.RUnlock()
	defer encoding.ZeroBytes(edSKCopy[:])

	m2 := pae.Encode(edPK, mlPKRaw, headerBytes, payload, footer, implicit)
	sigEd := ed25519.Sign(ed25519.PrivateKey(edSKCopy[:]), m2)
	sigML, err := mlSK.Sign(rand.Reader, m2, nil)
	if err != nil {
		return "", fmt.Errorf("hybrid: ML-DSA-65 sign: %w", err)
	}
	if len(sigML) != mlSigSize {
		return "", fmt.Errorf("hybrid: unexpected ML-DSA-65 signature length %d", len(sigML))
	}

	body := make([]byte, len(payload)+SignatureSize)
	copy(body, payload)
	copy(body[len(payload):len(payload)+edSigSize], sigEd)
	copy(body[len(payload)+edSigSize:], sigML)

	return tokenfmt.Format(Header, body, footer), nil
}

// Verify verifies a hybrid Ed25519 + ML-DSA-65 token, succeeding only if BOTH signatures verify.
func (k *PublicKey) Verify(token string, implicit []byte) (payload, footer []byte, err error) {
	return k.verifyInternal(token, nil, false, implicit)
}

// VerifyWithExpectedFooter verifies a hybrid Ed25519 + ML-DSA-65 token while
// enforcing a constant-time equality check against expectedFooter.
func (k *PublicKey) VerifyWithExpectedFooter(token string, expectedFooter, implicit []byte) (payload, footer []byte, err error) {
	return k.verifyInternal(token, expectedFooter, true, implicit)
}

func (k *PublicKey) verifyInternal(token string, expectedFooter []byte, checkFooter bool, implicit []byte) (payload, footer []byte, err error) {
	if k == nil || len(k.edPK) != edPubSize || k.mlPK == nil || len(k.mlPKRaw) != mlPubSize {
		return nil, nil, fmt.Errorf("%w: uninitialized hybrid public key", errs.ErrInvalidKey)
	}

	body, footer, err := tokenfmt.Split(token, Header)
	if err != nil {
		return nil, nil, err
	}
	if checkFooter && !encoding.ConstantTimeEqual(footer, expectedFooter) {
		return nil, nil, fmt.Errorf("%w: footer mismatch", errs.ErrInvalidToken)
	}
	if len(body) < SignatureSize {
		return nil, nil, fmt.Errorf("%w: hybrid token payload too short", errs.ErrInvalidToken)
	}

	msg := body[:len(body)-SignatureSize]
	sigEd := body[len(body)-SignatureSize : len(body)-mlSigSize]
	sigML := body[len(body)-mlSigSize:]

	m2 := pae.Encode(k.edPK, k.mlPKRaw, headerBytes, msg, footer, implicit)
	edOK := ed25519.Verify(k.edPK, m2, sigEd)
	mlErr := mldsa.Verify(k.mlPK, m2, sigML, nil)
	if !edOK || mlErr != nil {
		return nil, nil, errs.ErrInvalidSignature
	}
	return msg[:len(msg):len(msg)], footer, nil
}
