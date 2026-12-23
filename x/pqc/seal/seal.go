//go:build go1.27

// Package seal is EXPERIMENTAL - DO NOT USE IN PRODUCTION.
//
// It implements post-quantum and hybrid symmetric key sealing (analogous to
// PASERK k4.seal) backed by Go's stdlib crypto/hpke (RFC 9180) using:
//   - SuiteX25519MLKEM768: ML-KEM-768 + X25519 hybrid KEM, SHAKE256, ChaCha20-Poly1305
//   - SuiteMLKEM1024:       ML-KEM-1024 pure PQ KEM, SHAKE256, AES-256-GCM
//
// Versioned sealing functions (SealV4/SealV5/SealV6) use distinct wire headers
// and HPKE info parameters to enforce strict cross-version key separation.
package seal

import (
	"bytes"
	"crypto/hpke"
	"fmt"
	"strings"
	"sync"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	"github.com/alexno10/pase2go/internal/tokenfmt"
	v4 "github.com/alexno10/pase2go/v4"
	v5 "github.com/alexno10/pase2go/x/pqc/v5"
	v6 "github.com/alexno10/pase2go/x/pqc/v6"
	"golang.org/x/crypto/blake2b"
)

// SymmetricKeySize is the required length in bytes of sealed symmetric keys.
const SymmetricKeySize = 32

const idDigestSize = 33 // 264 bits -> 44 Base64url chars

// Suite identifies the HPKE KEM/KDF/AEAD parameter suite used for sealing.
type Suite uint8

const (
	// SuiteX25519MLKEM768 seals keys using hybrid ML-KEM-768 + X25519, SHAKE256, and ChaCha20-Poly1305.
	SuiteX25519MLKEM768 Suite = 1
	// SuiteMLKEM1024 seals keys using pure PQ ML-KEM-1024, SHAKE256, and AES-256-GCM.
	SuiteMLKEM1024 Suite = 2
)

// Experimental seal and key serialization headers.
const (
	X25519MLKEM768SealHeader   = "xpqc.seal.x25519-mlkem768."
	X25519MLKEM768SealV4Header = "xpqc.seal.v4.x25519-mlkem768."
	X25519MLKEM768SealV5Header = "xpqc.seal.v5.x25519-mlkem768."
	X25519MLKEM768SealV6Header = "xpqc.seal.v6.x25519-mlkem768."
	X25519MLKEM768PKHeader     = "xpqc.seal-pk.x25519-mlkem768."
	X25519MLKEM768SKHeader     = "xpqc.seal-sk.x25519-mlkem768."
	X25519MLKEM768PIDHeader    = "xpqc.seal-pid.x25519-mlkem768."

	MLKEM1024SealHeader   = "xpqc.seal.mlkem1024."
	MLKEM1024SealV4Header = "xpqc.seal.v4.mlkem1024."
	MLKEM1024SealV5Header = "xpqc.seal.v5.mlkem1024."
	MLKEM1024SealV6Header = "xpqc.seal.v6.mlkem1024."
	MLKEM1024PKHeader     = "xpqc.seal-pk.mlkem1024."
	MLKEM1024SKHeader     = "xpqc.seal-sk.mlkem1024."
	MLKEM1024PIDHeader    = "xpqc.seal-pid.mlkem1024."
)

type suiteSpec struct {
	kem          hpke.KEM
	kdf          hpke.KDF
	aead         hpke.AEAD
	sealHeader   string
	sealV4Header string
	sealV5Header string
	sealV6Header string
	pkHeader     string
	skHeader     string
	pidHeader    string
}

func lookupSuite(suite Suite) (suiteSpec, error) {
	switch suite {
	case SuiteX25519MLKEM768:
		return suiteSpec{
			kem:          hpke.MLKEM768X25519(),
			kdf:          hpke.SHAKE256(),
			aead:         hpke.ChaCha20Poly1305(),
			sealHeader:   X25519MLKEM768SealHeader,
			sealV4Header: X25519MLKEM768SealV4Header,
			sealV5Header: X25519MLKEM768SealV5Header,
			sealV6Header: X25519MLKEM768SealV6Header,
			pkHeader:     X25519MLKEM768PKHeader,
			skHeader:     X25519MLKEM768SKHeader,
			pidHeader:    X25519MLKEM768PIDHeader,
		}, nil
	case SuiteMLKEM1024:
		return suiteSpec{
			kem:          hpke.MLKEM1024(),
			kdf:          hpke.SHAKE256(),
			aead:         hpke.AES256GCM(),
			sealHeader:   MLKEM1024SealHeader,
			sealV4Header: MLKEM1024SealV4Header,
			sealV5Header: MLKEM1024SealV5Header,
			sealV6Header: MLKEM1024SealV6Header,
			pkHeader:     MLKEM1024PKHeader,
			skHeader:     MLKEM1024SKHeader,
			pidHeader:    MLKEM1024PIDHeader,
		}, nil
	default:
		return suiteSpec{}, fmt.Errorf("%w: unsupported seal suite %d", errs.ErrInvalidKey, suite)
	}
}

// SecretKey holds an HPKE decapsulation private key bound to a specific Suite.
type SecretKey struct {
	mu    sync.RWMutex
	sk    hpke.PrivateKey
	suite Suite
}

// PublicKey holds an HPKE encapsulation public key bound to a specific Suite.
type PublicKey struct {
	pk    hpke.PublicKey
	suite Suite
}

// GenerateKey generates a new HPKE keypair for suite.
func GenerateKey(suite Suite) (*SecretKey, error) {
	spec, err := lookupSuite(suite)
	if err != nil {
		return nil, err
	}
	sk, err := spec.kem.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("seal: generate key: %w", err)
	}
	return &SecretKey{sk: sk, suite: suite}, nil
}

// SecretKeyFromBytes deserializes a private key for suite.
func SecretKeyFromBytes(suite Suite, raw []byte) (*SecretKey, error) {
	spec, err := lookupSuite(suite)
	if err != nil {
		return nil, err
	}
	sk, err := spec.kem.NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: deserialize seal private key", errs.ErrInvalidKey)
	}
	return &SecretKey{sk: sk, suite: suite}, nil
}

// PublicKeyFromBytes deserializes a public key for suite.
func PublicKeyFromBytes(suite Suite, raw []byte) (*PublicKey, error) {
	spec, err := lookupSuite(suite)
	if err != nil {
		return nil, err
	}
	pk, err := spec.kem.NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: deserialize seal public key", errs.ErrInvalidKey)
	}
	return &PublicKey{pk: pk, suite: suite}, nil
}

// Suite returns the SecretKey's configured Suite.
func (k *SecretKey) Suite() Suite {
	if k == nil {
		return 0
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.suite
}

// Public returns the corresponding PublicKey, or nil if uninitialized or cleared.
func (k *SecretKey) Public() *PublicKey {
	if k == nil {
		return nil
	}
	k.mu.RLock()
	sk, suite := k.sk, k.suite
	k.mu.RUnlock()
	if sk == nil {
		return nil
	}
	return &PublicKey{pk: sk.PublicKey(), suite: suite}
}

// ExportBytes returns a defensive copy of the serialized private key bytes.
func (k *SecretKey) ExportBytes() ([]byte, error) {
	if k == nil {
		return nil, fmt.Errorf("%w: uninitialized seal secret key", errs.ErrInvalidKey)
	}
	k.mu.RLock()
	sk := k.sk
	k.mu.RUnlock()
	if sk == nil {
		return nil, fmt.Errorf("%w: uninitialized seal secret key", errs.ErrInvalidKey)
	}
	raw, err := sk.Bytes()
	if err != nil {
		return nil, err
	}
	// Clone because Go's hybridPrivateKey.Bytes() returns its internal seed slice directly.
	return bytes.Clone(raw), nil
}

// Equal compares two SecretKeys in constant time.
func (k *SecretKey) Equal(other *SecretKey) bool {
	if k == nil || other == nil {
		return false
	}
	if k.Suite() == 0 || k.Suite() != other.Suite() {
		return false
	}
	b1, err1 := k.ExportBytes()
	b2, err2 := other.ExportBytes()
	defer encoding.ZeroBytes(b1)
	defer encoding.ZeroBytes(b2)
	if err1 != nil || err2 != nil || len(b1) == 0 || len(b2) == 0 {
		return false
	}
	return encoding.ConstantTimeEqual(b1, b2)
}

// Clear wipes exposed key material where possible and clears the secret key reference.
func (k *SecretKey) Clear() {
	if k == nil {
		return
	}
	k.mu.Lock()
	if k.sk != nil {
		// Best-effort wipe: for hybridPrivateKey, Bytes() aliases the internal seed slice.
		if raw, err := k.sk.Bytes(); err == nil {
			encoding.ZeroBytes(raw)
		}
	}
	k.sk = nil
	k.suite = 0
	k.mu.Unlock()
}

// String returns a redacted placeholder to prevent accidental secret logging.
func (k *SecretKey) String() string {
	return "[REDACTED x/pqc/seal.SecretKey]"
}

// GoString returns a redacted placeholder to prevent accidental secret logging with %#v.
func (k *SecretKey) GoString() string {
	return "[REDACTED x/pqc/seal.SecretKey]"
}

// Suite returns the PublicKey's configured Suite.
func (k *PublicKey) Suite() Suite {
	if k == nil {
		return 0
	}
	return k.suite
}

// ExportBytes returns a defensive copy of the serialized public key bytes, or nil if uninitialized.
func (k *PublicKey) ExportBytes() []byte {
	if k == nil || k.pk == nil {
		return nil
	}
	return bytes.Clone(k.pk.Bytes())
}

// Equal compares two PublicKeys in constant time.
func (k *PublicKey) Equal(other *PublicKey) bool {
	if k == nil || other == nil || k.pk == nil || other.pk == nil {
		return false
	}
	if k.suite == 0 || k.suite != other.suite {
		return false
	}
	return encoding.ConstantTimeEqual(k.pk.Bytes(), other.pk.Bytes())
}

// EncodePublic serializes a PublicKey with its suite-specific experimental prefix.
func EncodePublic(key *PublicKey) (string, error) {
	if key == nil || key.pk == nil {
		return "", fmt.Errorf("%w: uninitialized seal public key", errs.ErrInvalidKey)
	}
	spec, err := lookupSuite(key.suite)
	if err != nil {
		return "", err
	}
	return spec.pkHeader + encoding.Encode(key.pk.Bytes()), nil
}

// DecodePublic deserializes a suite-prefixed PublicKey string.
func DecodePublic(s string) (*PublicKey, error) {
	for _, suite := range []Suite{SuiteX25519MLKEM768, SuiteMLKEM1024} {
		spec, _ := lookupSuite(suite)
		if strings.HasPrefix(s, spec.pkHeader) {
			raw, err := decodePayload(s, spec.pkHeader)
			if err != nil {
				return nil, err
			}
			return PublicKeyFromBytes(suite, raw)
		}
	}
	return nil, errs.ErrInvalidHeader
}

// EncodeSecret serializes a SecretKey with its suite-specific experimental prefix.
func EncodeSecret(key *SecretKey) (string, error) {
	if key == nil {
		return "", fmt.Errorf("%w: uninitialized seal secret key", errs.ErrInvalidKey)
	}
	suite := key.Suite()
	spec, err := lookupSuite(suite)
	if err != nil {
		return "", err
	}
	raw, err := key.ExportBytes()
	if err != nil {
		return "", fmt.Errorf("%w: export seal secret key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(raw)
	return spec.skHeader + encoding.Encode(raw), nil
}

// DecodeSecret deserializes a suite-prefixed SecretKey string.
func DecodeSecret(s string) (*SecretKey, error) {
	for _, suite := range []Suite{SuiteX25519MLKEM768, SuiteMLKEM1024} {
		spec, _ := lookupSuite(suite)
		if strings.HasPrefix(s, spec.skHeader) {
			raw, err := decodePayload(s, spec.skHeader)
			if err != nil {
				return nil, err
			}
			defer encoding.ZeroBytes(raw)
			return SecretKeyFromBytes(suite, raw)
		}
	}
	return nil, errs.ErrInvalidHeader
}

// PublicID computes a suite-specific BLAKE2b-264 identifier for key.
func PublicID(key *PublicKey) (string, error) {
	ser, err := EncodePublic(key)
	if err != nil {
		return "", err
	}
	spec, err := lookupSuite(key.suite)
	if err != nil {
		return "", err
	}
	h, err := blake2b.New(idDigestSize, nil)
	if err != nil {
		return "", fmt.Errorf("seal: blake2b init: %w", err)
	}
	_, _ = h.Write([]byte(spec.pidHeader))
	_, _ = h.Write([]byte(ser))
	var digest [idDigestSize]byte
	h.Sum(digest[:0])
	return spec.pidHeader + encoding.Encode(digest[:]), nil
}

func sealWithHeader(rawKey []byte, pk *PublicKey, pickHeader func(suiteSpec) string) (string, error) {
	if len(rawKey) != SymmetricKeySize {
		return "", fmt.Errorf("%w: symmetric key must be %d bytes", errs.ErrInvalidKey, SymmetricKeySize)
	}
	if pk == nil || pk.pk == nil {
		return "", fmt.Errorf("%w: uninitialized seal public key", errs.ErrInvalidKey)
	}
	spec, err := lookupSuite(pk.suite)
	if err != nil {
		return "", err
	}
	header := pickHeader(spec)
	ct, err := hpke.Seal(pk.pk, spec.kdf, spec.aead, []byte(header), rawKey)
	if err != nil {
		return "", fmt.Errorf("seal: hpke seal: %w", err)
	}
	return header + encoding.Encode(ct), nil
}

func unsealWithHeader(s string, sk *SecretKey, pickHeader func(suiteSpec) string) ([]byte, error) {
	if sk == nil {
		return nil, fmt.Errorf("%w: uninitialized seal secret key", errs.ErrInvalidKey)
	}
	sk.mu.RLock()
	hpkeSK, suite := sk.sk, sk.suite
	sk.mu.RUnlock()
	if hpkeSK == nil {
		return nil, fmt.Errorf("%w: uninitialized seal secret key", errs.ErrInvalidKey)
	}
	spec, err := lookupSuite(suite)
	if err != nil {
		return nil, err
	}
	header := pickHeader(spec)
	ct, err := decodePayload(s, header)
	if err != nil {
		return nil, err
	}
	pt, err := hpke.Open(hpkeSK, spec.kdf, spec.aead, []byte(header), ct)
	if err != nil {
		return nil, errs.ErrInvalidMAC
	}
	if len(pt) != SymmetricKeySize {
		encoding.ZeroBytes(pt)
		return nil, fmt.Errorf("%w: unsealed key must be %d bytes", errs.ErrInvalidKey, SymmetricKeySize)
	}
	return pt, nil
}

// SealKeyBytes seals a raw untyped 32-byte symmetric key under recipient pk using HPKE.
// Its wire header is distinct from SealV4/SealV5/SealV6 to prevent key-version confusion.
func SealKeyBytes(rawKey []byte, pk *PublicKey) (string, error) {
	return sealWithHeader(rawKey, pk, func(sp suiteSpec) string { return sp.sealHeader })
}

// UnsealKeyBytes unseals and authenticates a raw untyped 32-byte symmetric key using sk.
func UnsealKeyBytes(s string, sk *SecretKey) ([]byte, error) {
	return unsealWithHeader(s, sk, func(sp suiteSpec) string { return sp.sealHeader })
}

// SealV4 seals a PASETO v4 SymmetricKey under pk with v4 version binding.
func SealV4(key v4.SymmetricKey, pk *PublicKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != SymmetricKeySize {
		return "", fmt.Errorf("%w: uninitialized v4 symmetric key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(raw)
	return sealWithHeader(raw, pk, func(sp suiteSpec) string { return sp.sealV4Header })
}

// UnsealV4 unseals a v4-bound sealed PASETO v4 SymmetricKey using sk.
func UnsealV4(s string, sk *SecretKey) (v4.SymmetricKey, error) {
	raw, err := unsealWithHeader(s, sk, func(sp suiteSpec) string { return sp.sealV4Header })
	if err != nil {
		return v4.SymmetricKey{}, err
	}
	defer encoding.ZeroBytes(raw)
	return v4.SymmetricKeyFromBytes(raw)
}

// SealV5 seals a PASETO v5 SymmetricKey under pk with v5 version binding.
func SealV5(key v5.SymmetricKey, pk *PublicKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != SymmetricKeySize {
		return "", fmt.Errorf("%w: uninitialized v5 symmetric key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(raw)
	return sealWithHeader(raw, pk, func(sp suiteSpec) string { return sp.sealV5Header })
}

// UnsealV5 unseals a v5-bound sealed PASETO v5 SymmetricKey using sk.
func UnsealV5(s string, sk *SecretKey) (v5.SymmetricKey, error) {
	raw, err := unsealWithHeader(s, sk, func(sp suiteSpec) string { return sp.sealV5Header })
	if err != nil {
		return v5.SymmetricKey{}, err
	}
	defer encoding.ZeroBytes(raw)
	return v5.SymmetricKeyFromBytes(raw)
}

// SealV6 seals a PASETO v6 SymmetricKey under pk with v6 version binding.
func SealV6(key v6.SymmetricKey, pk *PublicKey) (string, error) {
	raw := key.ExportBytes()
	if len(raw) != SymmetricKeySize {
		return "", fmt.Errorf("%w: uninitialized v6 symmetric key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(raw)
	return sealWithHeader(raw, pk, func(sp suiteSpec) string { return sp.sealV6Header })
}

// UnsealV6 unseals a v6-bound sealed PASETO v6 SymmetricKey using sk.
func UnsealV6(s string, sk *SecretKey) (v6.SymmetricKey, error) {
	raw, err := unsealWithHeader(s, sk, func(sp suiteSpec) string { return sp.sealV6Header })
	if err != nil {
		return v6.SymmetricKey{}, err
	}
	defer encoding.ZeroBytes(raw)
	return v6.SymmetricKeyFromBytes(raw)
}

func decodePayload(s, expectedHeader string) ([]byte, error) {
	return tokenfmt.DecodeKeyPayload(s, expectedHeader, -1)
}
