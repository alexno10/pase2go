package pase2go

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"
)

type wrappedCodec struct {
	prefix []byte
}

func (c wrappedCodec) Marshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	out := make([]byte, len(c.prefix)+len(encoded))
	copy(out, c.prefix)
	copy(out[len(c.prefix):], encoded)
	return out, nil
}

func (c wrappedCodec) Unmarshal(data []byte, v any) error {
	if !bytes.HasPrefix(data, c.prefix) {
		return errors.New("missing codec prefix")
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(data[len(c.prefix):]))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func TestTokenRegisteredAndCustomClaims(t *testing.T) {
	tok := NewToken()
	now := time.Date(2026, 6, 15, 12, 30, 45, 0, time.UTC)

	tok.SetIssuer("auth.example.com")
	tok.SetSubject("user-42")
	tok.SetAudience("api.example.com")
	tok.SetExpiration(now.Add(time.Hour))
	tok.SetNotBefore(now.Add(-time.Minute))
	tok.SetIssuedAt(now)
	tok.SetJti("jti-123")

	type profile struct {
		Role  string   `json:"role"`
		Scope []string `json:"scope"`
	}
	wantProfile := profile{Role: "admin", Scope: []string{"read", "write"}}
	tok.Set("profile", wantProfile)
	tok.Set("count", 7)

	footer := []byte(`{"kid":"k1"}`)
	tok.SetFooter(footer)
	footer[0] = 'X' // mutate caller slice to verify defensive copy
	if got := tok.Footer(); string(got) != `{"kid":"k1"}` {
		t.Fatalf("Footer() = %q, want original copied value", got)
	}
	gotFooter := tok.Footer()
	gotFooter[0] = 'Y'
	if string(tok.Footer()) != `{"kid":"k1"}` {
		t.Fatal("mutating returned Footer() slice mutated Token")
	}

	raw, err := tok.RawPayload()
	if err != nil {
		t.Fatalf("RawPayload() error = %v", err)
	}

	parsed, err := NewTokenFromBytes(raw, tok.Footer())
	if err != nil {
		t.Fatalf("NewTokenFromBytes() error = %v", err)
	}

	if got, err := parsed.GetIssuer(); err != nil || got != "auth.example.com" {
		t.Fatalf("GetIssuer() = %q, %v", got, err)
	}
	if got, err := parsed.GetSubject(); err != nil || got != "user-42" {
		t.Fatalf("GetSubject() = %q, %v", got, err)
	}
	if got, err := parsed.GetAudience(); err != nil || got != "api.example.com" {
		t.Fatalf("GetAudience() = %q, %v", got, err)
	}
	if got, err := parsed.GetJti(); err != nil || got != "jti-123" {
		t.Fatalf("GetJti() = %q, %v", got, err)
	}
	if got, err := parsed.GetExpiration(); err != nil || !got.Equal(now.Add(time.Hour)) {
		t.Fatalf("GetExpiration() = %v, %v", got, err)
	}
	if got, err := parsed.GetNotBefore(); err != nil || !got.Equal(now.Add(-time.Minute)) {
		t.Fatalf("GetNotBefore() = %v, %v", got, err)
	}
	if got, err := parsed.GetIssuedAt(); err != nil || !got.Equal(now) {
		t.Fatalf("GetIssuedAt() = %v, %v", got, err)
	}

	var gotProfile profile
	if err := parsed.Get("profile", &gotProfile); err != nil {
		t.Fatalf("Get(profile) error = %v", err)
	}
	if !reflect.DeepEqual(gotProfile, wantProfile) {
		t.Fatalf("Get(profile) = %+v, want %+v", gotProfile, wantProfile)
	}

	var gotCount int
	if err := parsed.Get("count", &gotCount); err != nil || gotCount != 7 {
		t.Fatalf("Get(count) = %d, %v", gotCount, err)
	}

	// Verify RawPayload returns exact cached bytes before mutation, and updates after Set.
	cachedRaw, err := parsed.RawPayload()
	if err != nil || !bytes.Equal(cachedRaw, raw) {
		t.Fatalf("cached RawPayload mismatch: got %q, want %q, err=%v", cachedRaw, raw, err)
	}
	parsed.Set("extra", true)
	updatedRaw, err := parsed.RawPayload()
	if err != nil || bytes.Equal(updatedRaw, raw) {
		t.Fatalf("expected RawPayload to re-encode after Set, err=%v", err)
	}
}

func TestTokenTimeFormatsAndErrors(t *testing.T) {
	payload := []byte(`{"exp":"2026-01-02T15:04:05.123456+02:00","iat":"2026-01-02T13:04:05Z","num":123,"badtime":"not-a-time"}`)
	tok, err := NewTokenFromBytes(payload, nil)
	if err != nil {
		t.Fatalf("NewTokenFromBytes() error = %v", err)
	}

	exp, err := tok.GetExpiration()
	if err != nil {
		t.Fatalf("GetExpiration() fractional offset error = %v", err)
	}
	wantExp := time.Date(2026, 1, 2, 13, 4, 5, 123456000, time.UTC)
	if !exp.Equal(wantExp) {
		t.Fatalf("exp = %v, want %v", exp, wantExp)
	}

	if _, err := tok.GetTime("num"); err == nil {
		t.Fatal("expected error for non-string timestamp")
	}
	if _, err := tok.GetTime("badtime"); err == nil {
		t.Fatal("expected error for invalid RFC3339 timestamp")
	}
	if _, err := tok.GetString("num"); err == nil {
		t.Fatal("expected error for non-string claim in GetString")
	}
	if _, err := tok.GetString("missing"); err == nil {
		t.Fatal("expected error for missing claim")
	}

	var s string
	if err := tok.Get("missing", &s); err == nil {
		t.Fatal("expected error for missing claim in Get")
	}
	if err := tok.Get("num", nil); err == nil {
		t.Fatal("expected error for nil dst")
	}
	if err := tok.Get("num", s); err == nil {
		t.Fatal("expected error for non-pointer dst")
	}
	var nilPtr *int
	if err := tok.Get("num", nilPtr); err == nil {
		t.Fatal("expected error for typed nil pointer dst")
	}
	if err := tok.Get("num", &s); err == nil {
		t.Fatal("expected error decoding number into string")
	}
}

func TestTokenInvalidPayloadInputs(t *testing.T) {
	for _, raw := range [][]byte{nil, {}, []byte("null"), []byte(`"string"`), []byte("{bad")} {
		if _, err := NewTokenFromBytes(raw, nil); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("NewTokenFromBytes(%q) error = %v, want ErrInvalidToken", raw, err)
		}
	}
}

func TestTokenCustomCodec(t *testing.T) {
	codec := wrappedCodec{prefix: []byte("CUSTOM:")}
	tok := NewToken(WithTokenCodec(codec))
	tok.SetIssuer("custom-issuer")
	tok.Set("n", 99)

	raw, err := tok.RawPayload()
	if err != nil {
		t.Fatalf("RawPayload() error = %v", err)
	}
	if !bytes.HasPrefix(raw, []byte("CUSTOM:")) {
		t.Fatalf("expected custom codec prefix, got %q", raw)
	}

	if _, err := NewTokenFromBytes(raw, nil); err == nil {
		t.Fatal("expected default JSONCodec to fail on custom-encoded payload")
	}

	decoded, err := NewTokenFromBytes(raw, nil, WithTokenCodec(codec))
	if err != nil {
		t.Fatalf("NewTokenFromBytes with custom codec error = %v", err)
	}
	if iss, err := decoded.GetIssuer(); err != nil || iss != "custom-issuer" {
		t.Fatalf("GetIssuer() = %q, %v", iss, err)
	}
	var n int
	if err := decoded.Get("n", &n); err != nil || n != 99 {
		t.Fatalf("Get(n) = %d, %v", n, err)
	}
}

func TestZeroValueTokenSafety(t *testing.T) {
	var tok Token
	if got := tok.Footer(); got != nil {
		t.Fatalf("zero Token.Footer() = %v, want nil", got)
	}
	if claims := tok.Claims(); len(claims) != 0 {
		t.Fatalf("zero Token.Claims() = %v, want empty", claims)
	}
	raw, err := tok.RawPayload()
	if err != nil || string(raw) != "{}" {
		t.Fatalf("zero Token.RawPayload() = %q, %v", raw, err)
	}
	var dst string
	if err := tok.Get("k", &dst); err == nil {
		t.Fatal("expected error on zero Token.Get")
	}
	tok.SetFooter([]byte("f"))
	tok.Set("k", "v")
	if err := tok.Get("k", &dst); err != nil || dst != "v" {
		t.Fatalf("Token.Get after Set = %q, %v", dst, err)
	}
}
