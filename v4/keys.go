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
	"strings"
	"unsafe"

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

// SymmetricKey represents a 256-bit secret key intended strictly for v4.local tokens.
type SymmetricKey struct {
	material []byte
}

// NewSymmetricKey generates a new cryptographically random 32-byte v4.local key.
func NewSymmetricKey() SymmetricKey {
	b := make([]byte, SymmetricKeySize)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("v4: rand.Read failed: %v", err))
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

// ExportBytes returns a defensive copy of the raw 32-byte key material,
// or nil if the key is uninitialized or cleared.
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
func (k SymmetricKey) Clear() {
	encoding.ZeroBytes(k.material)
}

// Encrypt encrypts payload with optional footer and implicit assertion into a v4.local token.
func (k SymmetricKey) Encrypt(payload, footer, implicit []byte) (string, error) {
	return Encrypt(k, payload, footer, implicit)
}

// Decrypt authenticates and decrypts a v4.local token using k.
func (k SymmetricKey) Decrypt(token string, implicit []byte) (payload, footer []byte, err error) {
	return Decrypt(k, token, implicit)
}

// SecretKey represents an Ed25519 signing key intended strictly for v4.public tokens.
type SecretKey struct {
	material []byte
}

// NewAsymmetricSecretKey generates a new cryptographically random Ed25519 keypair.
func NewAsymmetricSecretKey() SecretKey {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("v4: ed25519.GenerateKey failed: %v", err))
	}
	return SecretKey{material: priv}
}

// SecretKeyFromSeed derives a SecretKey from a 32-byte Ed25519 seed.
func SecretKeyFromSeed(seed []byte) (SecretKey, error) {
	if len(seed) != SeedSize {
		return SecretKey{}, fmt.Errorf("%w: secret key seed must be %d bytes", errs.ErrInvalidKey, SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return SecretKey{material: priv}, nil
}

// SecretKeyFromBytes constructs a SecretKey from a 64-byte Ed25519 private key (seed || public),
// verifying that the embedded public half matches the seed.
func SecretKeyFromBytes(b []byte) (SecretKey, error) {
	if len(b) != SecretKeySize {
		return SecretKey{}, fmt.Errorf("%w: secret key must be %d bytes", errs.ErrInvalidKey, SecretKeySize)
	}
	derived := ed25519.NewKeyFromSeed(b[:SeedSize])
	defer encoding.ZeroBytes(derived[:SeedSize])
	if !encoding.ConstantTimeEqual(derived[SeedSize:], b[SeedSize:]) {
		return SecretKey{}, fmt.Errorf("%w: secret key public half does not match seed", errs.ErrInvalidKey)
	}
	return SecretKey{material: bytes.Clone(b)}, nil
}

// Public returns the corresponding Ed25519 PublicKey, or a zero PublicKey if uninitialized.
func (k SecretKey) Public() PublicKey {
	if len(k.material) != SecretKeySize {
		return PublicKey{}
	}
	return PublicKey{material: bytes.Clone(k.material[SeedSize:])}
}

// Seed returns a defensive copy of the 32-byte Ed25519 seed, or nil if uninitialized.
func (k SecretKey) Seed() []byte {
	if len(k.material) != SecretKeySize {
		return nil
	}
	return bytes.Clone(k.material[:SeedSize])
}

// ExportBytes returns a defensive copy of the 64-byte Ed25519 private key, or nil if uninitialized.
func (k SecretKey) ExportBytes() []byte {
	if len(k.material) != SecretKeySize {
		return nil
	}
	return bytes.Clone(k.material)
}

// Equal compares two SecretKeys in constant time.
func (k SecretKey) Equal(other SecretKey) bool {
	if len(k.material) != SecretKeySize || len(other.material) != SecretKeySize {
		return false
	}
	return encoding.ConstantTimeEqual(k.material, other.material)
}

// Clear overwrites the underlying secret key material with zero bytes.
func (k SecretKey) Clear() {
	encoding.ZeroBytes(k.material)
}

// Sign signs payload with optional footer and implicit assertion into a v4.public token.
func (k SecretKey) Sign(payload, footer, implicit []byte) (string, error) {
	return Sign(k, payload, footer, implicit)
}

// ExportPEM encodes the SecretKey in PKCS#8 PEM format ("PRIVATE KEY").
func (k SecretKey) ExportPEM() ([]byte, error) {
	if len(k.material) != SecretKeySize {
		return nil, fmt.Errorf("%w: uninitialized secret key", errs.ErrInvalidKey)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ed25519.PrivateKey(k.material))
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
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return SecretKey{}, fmt.Errorf("%w: invalid PEM block", errs.ErrInvalidKey)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return SecretKey{}, fmt.Errorf("%w: parse PKCS8 private key", errs.ErrInvalidKey)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(priv) != SecretKeySize {
		return SecretKey{}, fmt.Errorf("%w: PEM key is not Ed25519", errs.ErrInvalidKey)
	}
	return SecretKey{material: bytes.Clone(priv)}, nil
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
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return PublicKey{}, fmt.Errorf("%w: invalid PEM block", errs.ErrInvalidKey)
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
