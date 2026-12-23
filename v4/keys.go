// Package v4 implements PASETO Version 4 symmetric (v4.local) and asymmetric
// (v4.public) cryptographic token operations.
package v4

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"sync"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
)

const (
	// SymmetricKeySize is the required length in bytes of a v4.local key.
	SymmetricKeySize = 32
	// SecretKeySize is the length in bytes of an Ed25519 private key (seed || public).
	SecretKeySize = ed25519.PrivateKeySize // 64
	// SeedSize is the length in bytes of an Ed25519 private key seed.
	SeedSize = ed25519.SeedSize // 32
	// PublicKeySize is the length in bytes of an Ed25519 public key.
	PublicKeySize = ed25519.PublicKeySize // 32
)

type symKeyState struct {
	mu       sync.RWMutex
	cleared  bool
	material [SymmetricKeySize]byte
}

// SymmetricKey represents a 256-bit secret key intended strictly for v4.local tokens.
// Value copies share the same underlying lifecycle: calling Clear invalidates the key
// and all copies atomically and wipes the backing bytes.
type SymmetricKey struct {
	state *symKeyState
}

// NewSymmetricKey generates a new cryptographically random 32-byte v4.local key.
func NewSymmetricKey() SymmetricKey {
	st := &symKeyState{}
	if _, err := rand.Read(st.material[:]); err != nil {
		panic(fmt.Sprintf("v4: rand.Read failed: %v", err))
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

// ExportBytes returns a defensive copy of the raw 32-byte key material,
// or nil if the key is uninitialized or cleared.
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
// Uninitialized or cleared keys are never equal to any key.
func (k SymmetricKey) Equal(other SymmetricKey) bool {
	var a, b [SymmetricKeySize]byte
	defer encoding.ZeroBytes(a[:])
	defer encoding.ZeroBytes(b[:])
	if !k.copyBytes(&a) || !other.copyBytes(&b) {
		return false
	}
	return encoding.ConstantTimeEqual(a[:], b[:])
}

// Clear overwrites the underlying key material with zero bytes and permanently
// invalidates the key (and any copies sharing its state) for future operations.
func (k SymmetricKey) Clear() {
	if k.state == nil {
		return
	}
	k.state.mu.Lock()
	encoding.ZeroBytes(k.state.material[:])
	k.state.cleared = true
	k.state.mu.Unlock()
}

// String returns a redacted placeholder to prevent accidental secret logging.
func (k SymmetricKey) String() string {
	return "[REDACTED v4.SymmetricKey]"
}

// GoString returns a redacted placeholder to prevent accidental secret logging with %#v.
func (k SymmetricKey) GoString() string {
	return "[REDACTED v4.SymmetricKey]"
}

// Encrypt encrypts payload with optional footer and implicit assertion into a v4.local token.
func (k SymmetricKey) Encrypt(payload, footer, implicit []byte) (string, error) {
	return Encrypt(k, payload, footer, implicit)
}

// Decrypt authenticates and decrypts a v4.local token using k.
func (k SymmetricKey) Decrypt(token string, implicit []byte) (payload, footer []byte, err error) {
	return Decrypt(k, token, implicit)
}

type secretKeyState struct {
	mu       sync.RWMutex
	cleared  bool
	material [SecretKeySize]byte
}

// SecretKey represents an Ed25519 signing key intended strictly for v4.public tokens.
// Value copies share the same underlying lifecycle: calling Clear invalidates the key
// and all copies atomically and wipes the backing bytes.
type SecretKey struct {
	state *secretKeyState
}

// NewAsymmetricSecretKey generates a new cryptographically random Ed25519 keypair.
func NewAsymmetricSecretKey() SecretKey {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("v4: ed25519.GenerateKey failed: %v", err))
	}
	defer encoding.ZeroBytes(priv)
	st := &secretKeyState{}
	copy(st.material[:], priv)
	return SecretKey{state: st}
}

// SecretKeyFromSeed derives a SecretKey from a 32-byte Ed25519 seed.
func SecretKeyFromSeed(seed []byte) (SecretKey, error) {
	if len(seed) != SeedSize {
		return SecretKey{}, fmt.Errorf("%w: secret key seed must be %d bytes", errs.ErrInvalidKey, SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	defer encoding.ZeroBytes(priv)
	st := &secretKeyState{}
	copy(st.material[:], priv)
	return SecretKey{state: st}, nil
}

// SecretKeyFromBytes constructs a SecretKey from a 64-byte Ed25519 private key (seed || public),
// verifying that the embedded public half matches the seed.
func SecretKeyFromBytes(b []byte) (SecretKey, error) {
	if len(b) != SecretKeySize {
		return SecretKey{}, fmt.Errorf("%w: secret key must be %d bytes", errs.ErrInvalidKey, SecretKeySize)
	}
	derived := ed25519.NewKeyFromSeed(b[:SeedSize])
	defer encoding.ZeroBytes(derived)
	if !encoding.ConstantTimeEqual(derived[SeedSize:], b[SeedSize:]) {
		return SecretKey{}, fmt.Errorf("%w: secret key public half does not match seed", errs.ErrInvalidKey)
	}
	st := &secretKeyState{}
	copy(st.material[:], b)
	return SecretKey{state: st}, nil
}

func (k SecretKey) copyBytes(dst *[SecretKeySize]byte) bool {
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

// Public returns the corresponding Ed25519 PublicKey, or a zero PublicKey if uninitialized or cleared.
func (k SecretKey) Public() PublicKey {
	var buf [SecretKeySize]byte
	if !k.copyBytes(&buf) {
		return PublicKey{}
	}
	pub := make([]byte, PublicKeySize)
	copy(pub, buf[SeedSize:])
	encoding.ZeroBytes(buf[:])
	return PublicKey{material: pub}
}

// Seed returns a defensive copy of the 32-byte Ed25519 seed, or nil if uninitialized or cleared.
func (k SecretKey) Seed() []byte {
	var buf [SecretKeySize]byte
	if !k.copyBytes(&buf) {
		return nil
	}
	out := make([]byte, SeedSize)
	copy(out, buf[:SeedSize])
	encoding.ZeroBytes(buf[:])
	return out
}

// ExportBytes returns a defensive copy of the 64-byte Ed25519 private key,
// or nil if uninitialized or cleared.
func (k SecretKey) ExportBytes() []byte {
	var buf [SecretKeySize]byte
	if !k.copyBytes(&buf) {
		return nil
	}
	out := make([]byte, SecretKeySize)
	copy(out, buf[:])
	encoding.ZeroBytes(buf[:])
	return out
}

// Equal compares two SecretKeys in constant time.
// Uninitialized or cleared keys are never equal to any key.
func (k SecretKey) Equal(other SecretKey) bool {
	var a, b [SecretKeySize]byte
	defer encoding.ZeroBytes(a[:])
	defer encoding.ZeroBytes(b[:])
	if !k.copyBytes(&a) || !other.copyBytes(&b) {
		return false
	}
	return encoding.ConstantTimeEqual(a[:], b[:])
}

// Clear overwrites the underlying secret key material with zero bytes and permanently
// invalidates the key (and any copies sharing its state) for future operations.
func (k SecretKey) Clear() {
	if k.state == nil {
		return
	}
	k.state.mu.Lock()
	encoding.ZeroBytes(k.state.material[:])
	k.state.cleared = true
	k.state.mu.Unlock()
}

// String returns a redacted placeholder to prevent accidental secret logging.
func (k SecretKey) String() string {
	return "[REDACTED v4.SecretKey]"
}

// GoString returns a redacted placeholder to prevent accidental secret logging with %#v.
func (k SecretKey) GoString() string {
	return "[REDACTED v4.SecretKey]"
}

// Sign signs payload with optional footer and implicit assertion into a v4.public token.
func (k SecretKey) Sign(payload, footer, implicit []byte) (string, error) {
	return Sign(k, payload, footer, implicit)
}

// ExportPEM encodes the SecretKey in PKCS#8 PEM format ("PRIVATE KEY").
func (k SecretKey) ExportPEM() ([]byte, error) {
	var buf [SecretKeySize]byte
	if !k.copyBytes(&buf) {
		return nil, fmt.Errorf("%w: uninitialized secret key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(buf[:])

	der, err := x509.MarshalPKCS8PrivateKey(ed25519.PrivateKey(buf[:]))
	if err != nil {
		return nil, fmt.Errorf("%w: marshal PKCS8 private key: %v", errs.ErrInvalidKey, err)
	}
	defer encoding.ZeroBytes(der)
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

// SecretKeyFromPEM decodes a PKCS#8 PEM-encoded Ed25519 private key.
func SecretKeyFromPEM(pemBytes []byte) (SecretKey, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || len(bytes.TrimSpace(rest)) > 0 {
		if block != nil {
			encoding.ZeroBytes(block.Bytes)
		}
		return SecretKey{}, fmt.Errorf("%w: invalid PEM block", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(block.Bytes)
	if block.Type != "PRIVATE KEY" {
		return SecretKey{}, fmt.Errorf("%w: unexpected PEM block type %q", errs.ErrInvalidKey, block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return SecretKey{}, fmt.Errorf("%w: parse PKCS8 private key", errs.ErrInvalidKey)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(priv) != SecretKeySize {
		return SecretKey{}, fmt.Errorf("%w: PEM key is not Ed25519", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(priv)
	st := &secretKeyState{}
	copy(st.material[:], priv)
	return SecretKey{state: st}, nil
}

// PublicKey represents an Ed25519 public key intended strictly for v4.public tokens.
type PublicKey struct {
	material []byte
}

// PublicKeyFromBytes constructs a PublicKey from a 32-byte Ed25519 public key.
func PublicKeyFromBytes(b []byte) (PublicKey, error) {
	if len(b) != PublicKeySize {
		return PublicKey{}, fmt.Errorf("%w: public key must be %d bytes", errs.ErrInvalidKey, PublicKeySize)
	}
	return PublicKey{material: bytes.Clone(b)}, nil
}

// ExportBytes returns a defensive copy of the 32-byte Ed25519 public key, or nil if uninitialized.
func (k PublicKey) ExportBytes() []byte {
	if len(k.material) != PublicKeySize {
		return nil
	}
	return bytes.Clone(k.material)
}

// Equal compares two PublicKeys in constant time.
func (k PublicKey) Equal(other PublicKey) bool {
	if len(k.material) != PublicKeySize || len(other.material) != PublicKeySize {
		return false
	}
	return encoding.ConstantTimeEqual(k.material, other.material)
}

// Verify verifies a v4.public token using k.
func (k PublicKey) Verify(token string, implicit []byte) (payload, footer []byte, err error) {
	return Verify(k, token, implicit)
}

// ExportPEM encodes the PublicKey in PKIX PEM format ("PUBLIC KEY").
func (k PublicKey) ExportPEM() ([]byte, error) {
	if len(k.material) != PublicKeySize {
		return nil, fmt.Errorf("%w: uninitialized public key", errs.ErrInvalidKey)
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(k.material))
	if err != nil {
		return nil, fmt.Errorf("%w: marshal PKIX public key: %v", errs.ErrInvalidKey, err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}), nil
}

// PublicKeyFromPEM decodes a PKIX PEM-encoded Ed25519 public key.
func PublicKeyFromPEM(pemBytes []byte) (PublicKey, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || len(bytes.TrimSpace(rest)) > 0 {
		return PublicKey{}, fmt.Errorf("%w: invalid PEM block", errs.ErrInvalidKey)
	}
	if block.Type != "PUBLIC KEY" {
		return PublicKey{}, fmt.Errorf("%w: unexpected PEM block type %q", errs.ErrInvalidKey, block.Type)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: parse PKIX public key", errs.ErrInvalidKey)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok || len(pub) != PublicKeySize {
		return PublicKey{}, fmt.Errorf("%w: PEM key is not Ed25519", errs.ErrInvalidKey)
	}
	return PublicKey{material: bytes.Clone(pub)}, nil
}
