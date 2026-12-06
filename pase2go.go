// Package pase2go provides a modern, pure-Go, version-agnostic implementation
// of Platform-Agnostic Security Tokens (PASETO).
package pase2go

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"time"

	v4 "github.com/alexno10/pase2go/v4"
)

// Registered claim keys defined by the PASETO specification.
const (
	ClaimIssuer     = "iss"
	ClaimSubject    = "sub"
	ClaimAudience   = "aud"
	ClaimExpiration = "exp"
	ClaimNotBefore  = "nbf"
	ClaimIssuedAt   = "iat"
	ClaimJTI        = "jti"
)

// Codec serializes and deserializes token payload claims.
type Codec interface {
	Marshal(v any) ([]byte, error)
	Unmarshal(data []byte, v any) error
}

// JSONCodec is the default Codec backed by encoding/json.
type JSONCodec struct{}

// Marshal encodes v as JSON.
func (JSONCodec) Marshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

// Unmarshal decodes JSON data into v.
func (JSONCodec) Unmarshal(data []byte, v any) error {
	return json.Unmarshal(data, v)
}

// LocalEncryptor encrypts a token payload, optional footer, and optional
// implicit assertion into a serialized local PASETO token.
type LocalEncryptor interface {
	Encrypt(payload, footer, implicit []byte) (string, error)
}

// LocalDecryptor decrypts and authenticates a serialized local PASETO token.
type LocalDecryptor interface {
	Decrypt(token string, implicit []byte) (payload, footer []byte, err error)
}

// PublicSigner signs a token payload, optional footer, and optional implicit
// assertion into a serialized public PASETO token.
type PublicSigner interface {
	Sign(payload, footer, implicit []byte) (string, error)
}

// PublicVerifier verifies a serialized public PASETO token.
type PublicVerifier interface {
	Verify(token string, implicit []byte) (payload, footer []byte, err error)
}

// TokenOption configures a Token created with NewToken or NewTokenFromBytes.
type TokenOption func(*tokenConfig)

type tokenConfig struct {
	codec Codec
}

// WithTokenCodec sets the Codec used by a Token for claim serialization.
func WithTokenCodec(c Codec) TokenOption {
	return func(cfg *tokenConfig) {
		if c != nil {
			cfg.codec = c
		}
	}
}

// Token represents a PASETO claims payload and optional unencrypted footer.
type Token struct {
	claims     map[string]any
	rawPayload []byte
	footer     []byte
	codec      Codec
	dirty      bool
}

// NewToken creates an empty Token configured with opts (defaulting to JSONCodec).
func NewToken(opts ...TokenOption) Token {
	cfg := tokenConfig{codec: JSONCodec{}}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return Token{
		claims: make(map[string]any),
		codec:  cfg.codec,
		dirty:  true,
	}
}

// NewTokenFromBytes decodes raw payload and footer bytes into a Token.
func NewTokenFromBytes(payload, footer []byte, opts ...TokenOption) (*Token, error) {
	cfg := tokenConfig{codec: JSONCodec{}}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if len(payload) == 0 {
		return nil, &TokenError{Op: "decode payload", Err: ErrInvalidToken}
	}

	var claims map[string]any
	if err := cfg.codec.Unmarshal(payload, &claims); err != nil {
		return nil, &TokenError{Op: "decode payload", Err: fmt.Errorf("%w: %w", ErrInvalidToken, err)}
	}
	if claims == nil {
		return nil, &TokenError{Op: "decode payload", Err: ErrInvalidToken}
	}

	return &Token{
		claims:     claims,
		rawPayload: bytes.Clone(payload),
		footer:     bytes.Clone(footer),
		codec:      cfg.codec,
		dirty:      false,
	}, nil
}

func (t Token) activeCodec() Codec {
	if t.codec != nil {
		return t.codec
	}
	return JSONCodec{}
}

// Footer returns a defensive copy of the token footer, or nil if empty.
func (t Token) Footer() []byte {
	if len(t.footer) == 0 {
		return nil
	}
	return bytes.Clone(t.footer)
}

// SetFooter replaces the token footer with a defensive copy of footer.
func (t *Token) SetFooter(footer []byte) {
	if len(footer) == 0 {
		t.footer = nil
		return
	}
	t.footer = bytes.Clone(footer)
}

// RawPayload returns the serialized payload bytes for the token.
func (t Token) RawPayload() ([]byte, error) {
	if !t.dirty && t.rawPayload != nil {
		return bytes.Clone(t.rawPayload), nil
	}
	claims := t.claims
	if claims == nil {
		claims = map[string]any{}
	}
	raw, err := t.activeCodec().Marshal(claims)
	if err != nil {
		return nil, &TokenError{Op: "encode payload", Err: err}
	}
	return raw, nil
}

// Claims returns a shallow copy of the token's claims map.
func (t Token) Claims() map[string]any {
	if len(t.claims) == 0 {
		return map[string]any{}
	}
	return maps.Clone(t.claims)
}

// Set stores a custom or registered claim on the token.
func (t *Token) Set(key string, val any) {
	if t.claims == nil {
		t.claims = make(map[string]any)
	}
	t.claims[key] = val
	t.dirty = true
}

// Get decodes the claim stored under key into dst (which must be a non-nil pointer).
func (t Token) Get(key string, dst any) error {
	if dst == nil {
		return errors.New("pase2go: dst must be a non-nil pointer")
	}
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return errors.New("pase2go: dst must be a non-nil pointer")
	}
	if t.claims == nil {
		return fmt.Errorf("pase2go: claim %q not found", key)
	}
	val, ok := t.claims[key]
	if !ok {
		return fmt.Errorf("pase2go: claim %q not found", key)
	}
	if val != nil && reflect.TypeOf(val).AssignableTo(rv.Elem().Type()) {
		rv.Elem().Set(reflect.ValueOf(val))
		return nil
	}

	codec := t.activeCodec()
	raw, err := codec.Marshal(val)
	if err != nil {
		return fmt.Errorf("pase2go: marshal claim %q: %w", key, err)
	}
	if err := codec.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("pase2go: decode claim %q: %w", key, err)
	}
	return nil
}

// SetString stores a string claim.
func (t *Token) SetString(key, val string) {
	t.Set(key, val)
}

// GetString retrieves a string claim.
func (t Token) GetString(key string) (string, error) {
	if t.claims == nil {
		return "", fmt.Errorf("pase2go: claim %q not found", key)
	}
	val, ok := t.claims[key]
	if !ok {
		return "", fmt.Errorf("pase2go: claim %q not found", key)
	}
	s, ok := val.(string)
	if !ok {
		return "", fmt.Errorf("pase2go: claim %q is not a string", key)
	}
	return s, nil
}

// SetTime stores an RFC 3339 formatted timestamp claim.
func (t *Token) SetTime(key string, val time.Time) {
	t.Set(key, val.Format(time.RFC3339))
}

// GetTime parses an RFC 3339 timestamp claim (supporting optional fractional seconds).
func (t Token) GetTime(key string) (time.Time, error) {
	if t.claims == nil {
		return time.Time{}, fmt.Errorf("pase2go: claim %q not found", key)
	}
	val, ok := t.claims[key]
	if !ok {
		return time.Time{}, fmt.Errorf("pase2go: claim %q not found", key)
	}
	if tm, isTime := val.(time.Time); isTime {
		return tm, nil
	}
	s, ok := val.(string)
	if !ok {
		return time.Time{}, fmt.Errorf("pase2go: claim %q is not an RFC3339 string", key)
	}
	tm, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("pase2go: invalid RFC3339 time for claim %q: %w", key, err)
	}
	return tm, nil
}

// SetIssuer sets the "iss" registered claim.
func (t *Token) SetIssuer(iss string) { t.SetString(ClaimIssuer, iss) }

// GetIssuer returns the "iss" registered claim.
func (t Token) GetIssuer() (string, error) { return t.GetString(ClaimIssuer) }

// SetSubject sets the "sub" registered claim.
func (t *Token) SetSubject(sub string) { t.SetString(ClaimSubject, sub) }

// GetSubject returns the "sub" registered claim.
func (t Token) GetSubject() (string, error) { return t.GetString(ClaimSubject) }

// SetAudience sets the "aud" registered claim.
func (t *Token) SetAudience(aud string) { t.SetString(ClaimAudience, aud) }

// GetAudience returns the "aud" registered claim.
func (t Token) GetAudience() (string, error) { return t.GetString(ClaimAudience) }

// SetExpiration sets the "exp" registered claim.
func (t *Token) SetExpiration(exp time.Time) { t.SetTime(ClaimExpiration, exp) }

// GetExpiration returns the "exp" registered claim.
func (t Token) GetExpiration() (time.Time, error) { return t.GetTime(ClaimExpiration) }

// SetNotBefore sets the "nbf" registered claim.
func (t *Token) SetNotBefore(nbf time.Time) { t.SetTime(ClaimNotBefore, nbf) }

// GetNotBefore returns the "nbf" registered claim.
func (t Token) GetNotBefore() (time.Time, error) { return t.GetTime(ClaimNotBefore) }

// SetIssuedAt sets the "iat" registered claim.
func (t *Token) SetIssuedAt(iat time.Time) { t.SetTime(ClaimIssuedAt, iat) }

// GetIssuedAt returns the "iat" registered claim.
func (t Token) GetIssuedAt() (time.Time, error) { return t.GetTime(ClaimIssuedAt) }

// SetJti sets the "jti" registered claim.
func (t *Token) SetJti(jti string) { t.SetString(ClaimJTI, jti) }

// GetJti returns the "jti" registered claim.
func (t Token) GetJti() (string, error) { return t.GetString(ClaimJTI) }

// EncryptWith serializes the token payload and delegates symmetric encryption
// to enc (allowing any PASETO version or PQC implementation of LocalEncryptor).
func (t Token) EncryptWith(enc LocalEncryptor, implicit []byte) (string, error) {
	if enc == nil {
		return "", &TokenError{Op: "encrypt", Err: ErrInvalidKey}
	}
	payload, err := t.RawPayload()
	if err != nil {
		return "", err
	}
	return enc.Encrypt(payload, t.footer, implicit)
}

// SignWith serializes the token payload and delegates asymmetric signing to
// signer (allowing any PASETO version or PQC implementation of PublicSigner).
func (t Token) SignWith(signer PublicSigner, implicit []byte) (string, error) {
	if signer == nil {
		return "", &TokenError{Op: "sign", Err: ErrInvalidKey}
	}
	payload, err := t.RawPayload()
	if err != nil {
		return "", err
	}
	return signer.Sign(payload, t.footer, implicit)
}

// V4Encrypt encrypts the token into a PASETO v4.local token string using key
// and an optional implicit assertion.
func (t Token) V4Encrypt(key v4.SymmetricKey, implicit []byte) (string, error) {
	return t.EncryptWith(key, implicit)
}

// V4Sign signs the token into a PASETO v4.public token string using key
// and an optional implicit assertion.
func (t Token) V4Sign(key v4.SecretKey, implicit []byte) (string, error) {
	return t.SignWith(key, implicit)
}
