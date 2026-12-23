// Package pase2go provides a modern, pure-Go, version-agnostic implementation
// of Platform-Agnostic Security Tokens (PASETO).
package pase2go

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
// It uses json.Decoder.UseNumber to preserve full 64-bit integer precision
// and rejects trailing non-whitespace tokens after the JSON object.
type JSONCodec struct{}

// Marshal encodes v as JSON.
func (JSONCodec) Marshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

// Unmarshal decodes a single JSON value from data into v using UseNumber().
func (JSONCodec) Unmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("pase2go: trailing data after JSON payload")
	}
	return nil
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

// ensureWritable prepares t.claims for mutation, performing copy-on-write when t
// still shares an unmutated parsed claims map so value copies cannot desynchronize
// rawPayload from claims.
func (t *Token) ensureWritable() {
	if t.claims == nil {
		t.claims = make(map[string]any)
	} else if !t.dirty {
		t.claims = maps.Clone(t.claims)
	}
	t.rawPayload = nil
	t.dirty = true
}

// Clone returns an independent deep copy of the Token.
func (t Token) Clone() Token {
	codec := t.activeCodec()
	if raw, err := t.RawPayload(); err == nil {
		if cloned, err := NewTokenFromBytes(raw, t.footer, WithTokenCodec(codec)); err == nil {
			cloned.dirty = t.dirty
			if t.dirty {
				cloned.rawPayload = nil
			}
			return *cloned
		}
	}
	return Token{
		claims:     maps.Clone(t.claims),
		rawPayload: bytes.Clone(t.rawPayload),
		footer:     bytes.Clone(t.footer),
		codec:      codec,
		dirty:      t.dirty,
	}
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

// SetFooterJSON JSON-encodes v and stores it as the token footer.
func (t *Token) SetFooterJSON(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return &TokenError{Op: "encode footer", Err: err}
	}
	t.footer = raw
	return nil
}

// FooterJSON JSON-decodes the token footer into dst using UseNumber().
func (t Token) FooterJSON(dst any) error {
	if len(t.footer) == 0 {
		return &TokenError{Op: "decode footer", Err: ErrInvalidToken}
	}
	if err := (JSONCodec{}).Unmarshal(t.footer, dst); err != nil {
		return &TokenError{Op: "decode footer", Err: fmt.Errorf("%w: %w", ErrInvalidToken, err)}
	}
	return nil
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

// UnmarshalClaims decodes the entire token payload into dst (typically a pointer
// to a user-defined claims struct) using the token's active Codec.
func (t Token) UnmarshalClaims(dst any) error {
	if dst == nil {
		return errors.New("pase2go: dst must be a non-nil pointer")
	}
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return errors.New("pase2go: dst must be a non-nil pointer")
	}
	raw, err := t.RawPayload()
	if err != nil {
		return err
	}
	if err := t.activeCodec().Unmarshal(raw, dst); err != nil {
		return &TokenError{Op: "unmarshal claims", Err: err}
	}
	return nil
}

// Claims returns a shallow copy of the token's claims map.
func (t Token) Claims() map[string]any {
	if len(t.claims) == 0 {
		return map[string]any{}
	}
	return maps.Clone(t.claims)
}

// Has reports whether key is present in the token's claims.
func (t Token) Has(key string) bool {
	if t.claims == nil {
		return false
	}
	_, ok := t.claims[key]
	return ok
}

// Set stores a custom or registered claim on the token.
func (t *Token) Set(key string, val any) {
	t.ensureWritable()
	t.claims[key] = val
}

// Delete removes a claim from the token if present.
func (t *Token) Delete(key string) {
	if t.claims == nil {
		return
	}
	if _, ok := t.claims[key]; !ok {
		return
	}
	t.ensureWritable()
	delete(t.claims, key)
}

func isImmutableScalar(v any) bool {
	if _, ok := v.(time.Time); ok {
		return true
	}
	switch reflect.ValueOf(v).Kind() {
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64,
		reflect.String:
		return true
	default:
		return false
	}
}

// Get decodes the claim stored under key into dst (which must be a non-nil pointer).
// Missing claims wrap ErrClaimNotFound.
func (t Token) Get(key string, dst any) error {
	if dst == nil {
		return errors.New("pase2go: dst must be a non-nil pointer")
	}
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return errors.New("pase2go: dst must be a non-nil pointer")
	}
	if t.claims == nil {
		return fmt.Errorf("%w: %q", ErrClaimNotFound, key)
	}
	val, ok := t.claims[key]
	if !ok {
		return fmt.Errorf("%w: %q", ErrClaimNotFound, key)
	}
	if val == nil {
		rv.Elem().SetZero()
		return nil
	}
	if isImmutableScalar(val) && reflect.TypeOf(val).AssignableTo(rv.Elem().Type()) {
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

// GetString retrieves a string claim. Missing claims wrap ErrClaimNotFound.
func (t Token) GetString(key string) (string, error) {
	if t.claims == nil {
		return "", fmt.Errorf("%w: %q", ErrClaimNotFound, key)
	}
	val, ok := t.claims[key]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrClaimNotFound, key)
	}
	s, ok := val.(string)
	if !ok {
		return "", fmt.Errorf("pase2go: claim %q is not a string", key)
	}
	return s, nil
}

// SetTime stores a UTC RFC 3339 timestamp claim, preserving fractional seconds
// when present and omitting them for whole-second timestamps.
func (t *Token) SetTime(key string, val time.Time) {
	t.Set(key, val.UTC().Format(time.RFC3339Nano))
}

// GetTime parses an RFC 3339 timestamp claim (supporting optional fractional seconds).
// Missing claims wrap ErrClaimNotFound.
func (t Token) GetTime(key string) (time.Time, error) {
	if t.claims == nil {
		return time.Time{}, fmt.Errorf("%w: %q", ErrClaimNotFound, key)
	}
	val, ok := t.claims[key]
	if !ok {
		return time.Time{}, fmt.Errorf("%w: %q", ErrClaimNotFound, key)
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

// SetTTL sets "iat" to time.Now().UTC() and "exp" to iat + ttl.
func (t *Token) SetTTL(ttl time.Duration) {
	t.SetTTLAt(time.Now().UTC(), ttl)
}

// SetTTLAt sets "iat" to now and "exp" to now + ttl.
func (t *Token) SetTTLAt(now time.Time, ttl time.Duration) {
	t.SetIssuedAt(now)
	t.SetExpiration(now.Add(ttl))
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
