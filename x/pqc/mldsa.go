//go:build go1.27

// Package pqc is EXPERIMENTAL - DO NOT USE IN PRODUCTION.
//
// It demonstrates that github.com/alexno10/paseto's root Token and Parser
// abstractions extend cleanly to FIPS 204 post-quantum signatures (crypto/mldsa)
// without altering stable v1/v4 APIs. Token headers ("xpqc.mldsa*.public.") are
// non-standard prototypes and have no cross-implementation wire compatibility.
package pqc

import (
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"strings"

	"github.com/alexno10/paseto"
	"github.com/alexno10/paseto/internal/encoding"
	"github.com/alexno10/paseto/internal/errs"
	"github.com/alexno10/paseto/internal/pae"
)

// Experimental PQC token headers enforcing strict algorithm lucidity.
const (
	MLDSA44Header = "xpqc.mldsa44.public."
	MLDSA65Header = "xpqc.mldsa65.public."
	MLDSA87Header = "xpqc.mldsa87.public."
)

var (
	_ paseto.PublicSigner   = (*SecretKey)(nil)
	_ paseto.PublicVerifier = (*PublicKey)(nil)
)

// SecretKey is an experimental FIPS 204 ML-DSA signing key implementing paseto.PublicSigner.
type SecretKey struct {
	sk     *mldsa.PrivateKey
	params mldsa.Parameters
	header string
}

// PublicKey is an experimental FIPS 204 ML-DSA verification key implementing paseto.PublicVerifier.
type PublicKey struct {
	pk     *mldsa.PublicKey
	params mldsa.Parameters
	header string
}

func headerForParams(params mldsa.Parameters) (string, error) {
	switch params {
	case mldsa.MLDSA44():
		return MLDSA44Header, nil
	case mldsa.MLDSA65():
		return MLDSA65Header, nil
	case mldsa.MLDSA87():
		return MLDSA87Header, nil
	default:
		return "", fmt.Errorf("%w: unsupported ML-DSA parameters", errs.ErrInvalidKey)
	}
}

// GenerateKey generates a new ML-DSA keypair for the specified FIPS 204 parameter set.
func GenerateKey(params mldsa.Parameters) (*SecretKey, error) {
	hdr, err := headerForParams(params)
	if err != nil {
		return nil, err
	}
	sk, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, fmt.Errorf("%w: generate ML-DSA key: %v", errs.ErrInvalidKey, err)
	}
	return &SecretKey{
		sk:     sk,
		params: params,
		header: hdr,
	}, nil
}

// SecretKeyFromSeed derives an ML-DSA SecretKey from a 32-byte seed.
func SecretKeyFromSeed(params mldsa.Parameters, seed []byte) (*SecretKey, error) {
	hdr, err := headerForParams(params)
	if err != nil {
		return nil, err
	}
	sk, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-DSA seed: %v", errs.ErrInvalidKey, err)
	}
	return &SecretKey{
		sk:     sk,
		params: params,
		header: hdr,
	}, nil
}

// PublicKeyFromBytes decodes an ML-DSA PublicKey from its canonical FIPS 204 byte encoding.
func PublicKeyFromBytes(params mldsa.Parameters, raw []byte) (*PublicKey, error) {
	hdr, err := headerForParams(params)
	if err != nil {
		return nil, err
	}
	pk, err := mldsa.NewPublicKey(params, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-DSA public key: %v", errs.ErrInvalidKey, err)
	}
	return &PublicKey{
		pk:     pk,
		params: params,
		header: hdr,
	}, nil
}

// Public returns the corresponding ML-DSA PublicKey, or nil if k is uninitialized.
func (k *SecretKey) Public() *PublicKey {
	if k == nil || k.sk == nil {
		return nil
	}
	return &PublicKey{
		pk:     k.sk.PublicKey(),
		params: k.params,
		header: k.header,
	}
}

// Seed returns the 32-byte private key seed, or nil if k is uninitialized.
func (k *SecretKey) Seed() []byte {
	if k == nil || k.sk == nil {
		return nil
	}
	return k.sk.Bytes()
}

// ExportBytes returns the canonical FIPS 204 public key bytes, or nil if k is uninitialized.
func (k *PublicKey) ExportBytes() []byte {
	if k == nil || k.pk == nil {
		return nil
	}
	return k.pk.Bytes()
}

// Sign signs payload with optional footer and implicit assertion into an experimental
// ML-DSA public token string.
func (k *SecretKey) Sign(payload, footer, implicit []byte) (string, error) {
	if k == nil || k.sk == nil || k.header == "" {
		return "", fmt.Errorf("%w: uninitialized ML-DSA secret key", errs.ErrInvalidKey)
	}

	m2 := pae.Encode([]byte(k.header), payload, footer, implicit)
	sig, err := k.sk.Sign(rand.Reader, m2, nil)
	if err != nil {
		return "", fmt.Errorf("pqc: ML-DSA sign: %w", err)
	}

	body := make([]byte, len(payload)+len(sig))
	copy(body, payload)
	copy(body[len(payload):], sig)

	out := k.header + encoding.Encode(body)
	if len(footer) > 0 {
		out += "." + encoding.Encode(footer)
	}
	return out, nil
}

// Verify verifies an experimental ML-DSA public token and returns its payload and footer.
func (k *PublicKey) Verify(token string, implicit []byte) (payload, footer []byte, err error) {
	if k == nil || k.pk == nil || k.header == "" {
		return nil, nil, fmt.Errorf("%w: uninitialized ML-DSA public key", errs.ErrInvalidKey)
	}
	if !strings.HasPrefix(token, k.header) {
		return nil, nil, errs.ErrInvalidHeader
	}

	rest := token[len(k.header):]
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

	body, err := encoding.Decode(encBody)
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

	sigSize := k.params.SignatureSize()
	if len(body) < sigSize {
		return nil, nil, fmt.Errorf("%w: ML-DSA token payload too short", errs.ErrInvalidToken)
	}
	msg := body[:len(body)-sigSize]
	sig := body[len(body)-sigSize:]

	m2 := pae.Encode([]byte(k.header), msg, footer, implicit)
	if err := mldsa.Verify(k.pk, m2, sig, nil); err != nil {
		return nil, nil, errs.ErrInvalidSignature
	}
	return msg, footer, nil
}
