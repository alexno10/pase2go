package v4

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"

	"github.com/alexno10/pase2go/internal/errs"
	"github.com/alexno10/pase2go/internal/pae"
	"github.com/alexno10/pase2go/internal/tokenfmt"
)

// Signer adapts any Ed25519-backed crypto.Signer (such as a Cloud KMS, HSM,
// TPM, or PKCS#11 provider) for signing PASETO v4.public tokens without exposing
// raw private key material in process memory.
type Signer struct {
	signer crypto.Signer
	pub    PublicKey
}

// NewSigner validates that s is backed by an Ed25519 key and wraps it for v4.public signing.
func NewSigner(s crypto.Signer) (*Signer, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil crypto.Signer", errs.ErrInvalidKey)
	}
	pub, ok := s.Public().(ed25519.PublicKey)
	if !ok || len(pub) != PublicKeySize {
		return nil, fmt.Errorf("%w: crypto.Signer public key is not Ed25519", errs.ErrInvalidKey)
	}
	return &Signer{
		signer: s,
		pub:    PublicKey{material: bytes.Clone(pub)},
	}, nil
}

// Public returns the Ed25519 PublicKey corresponding to this Signer.
func (s *Signer) Public() PublicKey {
	if s == nil {
		return PublicKey{}
	}
	return PublicKey{material: bytes.Clone(s.pub.material)}
}

// Sign signs payload with optional footer and implicit assertion into a v4.public token string.
func (s *Signer) Sign(payload, footer, implicit []byte) (string, error) {
	if s == nil || s.signer == nil {
		return "", fmt.Errorf("%w: uninitialized signer", errs.ErrInvalidKey)
	}
	var stackPAE [512]byte
	m2 := pae.AppendEncode(stackPAE[:0], publicHeaderBytes, payload, footer, implicit)

	sig, err := s.signer.Sign(rand.Reader, m2, crypto.Hash(0))
	if err != nil {
		return "", fmt.Errorf("v4: external ed25519 sign: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("%w: external signer returned %d-byte signature, want %d", errs.ErrInvalidSignature, len(sig), ed25519.SignatureSize)
	}

	bodyLen := len(payload) + ed25519.SignatureSize
	var stackBody [512]byte
	var body []byte
	if bodyLen <= len(stackBody) {
		body = stackBody[:bodyLen]
	} else {
		body = make([]byte, bodyLen)
	}
	copy(body, payload)
	copy(body[len(payload):], sig)

	return tokenfmt.Format(PublicHeader, body, footer), nil
}
