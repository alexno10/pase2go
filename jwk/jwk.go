// Package jwk provides Pure Go RFC 8037 OKP (Ed25519) JSON Web Key (JWK) and
// JSON Web Key Set (JWKS) interoperability for PASETO v4 keys and pase2go.Keyring.
package jwk

import (
	"encoding/json"
	"fmt"

	"github.com/alexno10/pase2go"
	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	paserk "github.com/alexno10/pase2go/paserk/v4"
	v4 "github.com/alexno10/pase2go/v4"
)

// Key represents an RFC 7517 / RFC 8037 JSON Web Key (specifically OKP / Ed25519
// for PASETO v4.public interoperability).
type Key struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	D   string `json:"d,omitempty"`
	Kid string `json:"kid,omitempty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
}

// Set represents an RFC 7517 JSON Web Key Set (JWKS).
type Set struct {
	Keys []Key `json:"keys"`
}

// String redacts private key material ("d") when present to prevent accidental log leaks.
func (k Key) String() string {
	if k.D != "" {
		return fmt.Sprintf("jwk.Key{Kty:%q, Crv:%q, Kid:%q, D:[REDACTED]}", k.Kty, k.Crv, k.Kid)
	}
	return fmt.Sprintf("jwk.Key{Kty:%q, Crv:%q, Kid:%q}", k.Kty, k.Crv, k.Kid)
}

// GoString redacts private key material ("d") when formatted with %#v.
func (k Key) GoString() string {
	return k.String()
}

// FromPublicKey converts a v4.PublicKey into an RFC 8037 OKP Ed25519 public JWK.
// If kid is empty, the key's PASERK k4.pid identifier is populated automatically.
func FromPublicKey(pk v4.PublicKey, kid string) (Key, error) {
	raw := pk.ExportBytes()
	if len(raw) != v4.PublicKeySize {
		return Key{}, fmt.Errorf("%w: uninitialized v4 public key", errs.ErrInvalidKey)
	}
	if kid == "" {
		var err error
		kid, err = paserk.PublicID(pk)
		if err != nil {
			return Key{}, err
		}
	}
	return Key{
		Kty: "OKP",
		Crv: "Ed25519",
		X:   encoding.Encode(raw),
		Kid: kid,
		Use: "sig",
		Alg: "EdDSA",
	}, nil
}

// FromSecretKey converts a v4.SecretKey into an RFC 8037 OKP Ed25519 private JWK.
// If kid is empty, the public key's PASERK k4.pid identifier is populated automatically.
func FromSecretKey(sk v4.SecretKey, kid string) (Key, error) {
	seed := sk.Seed()
	if len(seed) != v4.SeedSize {
		return Key{}, fmt.Errorf("%w: uninitialized v4 secret key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(seed)

	pk := sk.Public()
	k, err := FromPublicKey(pk, kid)
	if err != nil {
		return Key{}, err
	}
	k.D = encoding.Encode(seed)
	return k, nil
}

// PublicKey decodes an OKP Ed25519 JWK into a v4.PublicKey.
func (k Key) PublicKey() (v4.PublicKey, error) {
	if k.Kty != "OKP" || k.Crv != "Ed25519" {
		return v4.PublicKey{}, fmt.Errorf("%w: JWK must have kty=OKP and crv=Ed25519", errs.ErrInvalidKey)
	}
	if k.X == "" {
		return v4.PublicKey{}, fmt.Errorf("%w: JWK missing x coordinate", errs.ErrInvalidKey)
	}
	raw, err := encoding.Decode(k.X)
	if err != nil {
		return v4.PublicKey{}, fmt.Errorf("%w: decode JWK x: %w", errs.ErrInvalidKey, err)
	}
	return v4.PublicKeyFromBytes(raw)
}

// SecretKey decodes an OKP Ed25519 private JWK into a v4.SecretKey.
// When the public parameter "x" is also present, it is verified against the derived key.
func (k Key) SecretKey() (v4.SecretKey, error) {
	if k.Kty != "OKP" || k.Crv != "Ed25519" {
		return v4.SecretKey{}, fmt.Errorf("%w: JWK must have kty=OKP and crv=Ed25519", errs.ErrInvalidKey)
	}
	if k.D == "" {
		return v4.SecretKey{}, fmt.Errorf("%w: JWK missing private seed d", errs.ErrInvalidKey)
	}
	seed, err := encoding.Decode(k.D)
	if err != nil {
		return v4.SecretKey{}, fmt.Errorf("%w: decode JWK d: %w", errs.ErrInvalidKey, err)
	}
	defer encoding.ZeroBytes(seed)

	sk, err := v4.SecretKeyFromSeed(seed)
	if err != nil {
		return v4.SecretKey{}, err
	}
	if k.X != "" {
		pk, err := k.PublicKey()
		if err != nil {
			sk.Clear()
			return v4.SecretKey{}, err
		}
		if !sk.Public().Equal(pk) {
			sk.Clear()
			return v4.SecretKey{}, fmt.Errorf("%w: JWK public x does not match private seed d", errs.ErrInvalidKey)
		}
	}
	return sk, nil
}

// ParseKey decodes a JSON-encoded JWK.
func ParseKey(data []byte) (Key, error) {
	var k Key
	if err := json.Unmarshal(data, &k); err != nil {
		return Key{}, fmt.Errorf("%w: parse JWK: %w", errs.ErrInvalidKey, err)
	}
	return k, nil
}

// ParseSet decodes a JSON-encoded JWKS document.
func ParseSet(data []byte) (Set, error) {
	var s Set
	if err := json.Unmarshal(data, &s); err != nil {
		return Set{}, fmt.Errorf("%w: parse JWKS: %w", errs.ErrInvalidKey, err)
	}
	return s, nil
}

// KeyByID returns the first JWK in the Set matching kid.
func (s Set) KeyByID(kid string) (Key, bool) {
	if kid == "" {
		return Key{}, false
	}
	for _, k := range s.Keys {
		if k.Kid == kid {
			return k, true
		}
	}
	return Key{}, false
}

// PublicKeyByID finds the Ed25519 JWK matching kid and decodes it to a v4.PublicKey.
func (s Set) PublicKeyByID(kid string) (v4.PublicKey, error) {
	k, ok := s.KeyByID(kid)
	if !ok {
		return v4.PublicKey{}, fmt.Errorf("%w: JWK kid %q", errs.ErrKeyNotFound, kid)
	}
	return k.PublicKey()
}

// ToKeyring builds a pase2go.Keyring populated with every OKP/Ed25519 key in
// the Set that carries a non-empty kid. Non-Ed25519 keys in mixed JWKS documents
// are skipped; malformed Ed25519 keys return an error.
func (s Set) ToKeyring() (*pase2go.Keyring, error) {
	ring := pase2go.NewKeyring()
	for _, k := range s.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" {
			continue
		}
		pk, err := k.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("jwk kid %q: %w", k.Kid, err)
		}
		ring.AddPublic(k.Kid, pk)
	}
	return ring, nil
}
