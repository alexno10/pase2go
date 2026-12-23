package pase2go

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	v4 "github.com/alexno10/pase2go/v4"
)

func TestTokenJSONInt64PrecisionAndTrailingData(t *testing.T) {
	const wantID int64 = 9007199254740993 // 2^53 + 1 (loses precision in float64)
	tok := NewToken()
	tok.Set("snowflake", wantID)

	raw, err := tok.RawPayload()
	if err != nil {
		t.Fatalf("RawPayload: %v", err)
	}
	parsed, err := NewTokenFromBytes(raw, nil)
	if err != nil {
		t.Fatalf("NewTokenFromBytes: %v", err)
	}
	var gotID int64
	if err := parsed.Get("snowflake", &gotID); err != nil {
		t.Fatalf("Get(snowflake): %v", err)
	}
	if gotID != wantID {
		t.Fatalf("int64 precision lost: got %d, want %d", gotID, wantID)
	}

	// Trailing garbage JSON must be rejected
	if _, err := NewTokenFromBytes([]byte(`{"sub":"a"}{"sub":"b"}`), nil); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("trailing JSON garbage = %v, want ErrInvalidToken", err)
	}
}

func TestTokenValueCopyAndGetAliasingSafety(t *testing.T) {
	orig, err := NewTokenFromBytes([]byte(`{"sub":"alice","tags":["a","b"],"meta":{"k":"v"}}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	rawBefore, err := orig.RawPayload()
	if err != nil {
		t.Fatal(err)
	}

	// Value copy mutation must not corrupt orig claims or RawPayload cache
	copied := *orig
	copied.Set("role", "admin")
	if orig.Has("role") {
		t.Fatal("mutating copied Token mutated original claims")
	}
	rawAfter, err := orig.RawPayload()
	if err != nil || !bytes.Equal(rawAfter, rawBefore) {
		t.Fatalf("orig RawPayload mutated: got %q, want %q", rawAfter, rawBefore)
	}

	// Mutating slice/map returned by Get must not mutate internal token state
	var tags []any
	if err := orig.Get("tags", &tags); err != nil {
		t.Fatalf("Get(tags): %v", err)
	}
	tags[0] = "HACKED"
	var tagsAgain []string
	if err := orig.Get("tags", &tagsAgain); err != nil {
		t.Fatal(err)
	}
	if tagsAgain[0] != "a" {
		t.Fatalf("mutating slice from Get mutated internal token claim: %v", tagsAgain)
	}

	// Null claim must zero destination instead of leaving stale value
	nullTok, err := NewTokenFromBytes([]byte(`{"x":null}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := "preexisting"
	if err := nullTok.Get("x", &s); err != nil {
		t.Fatalf("Get(null): %v", err)
	}
	if s != "" {
		t.Fatalf("Get(null) left stale value %q, want empty", s)
	}

	// Missing claim must wrap ErrClaimNotFound
	if err := orig.Get("nope", &s); !errors.Is(err, ErrClaimNotFound) {
		t.Fatalf("Get(missing) = %v, want ErrClaimNotFound", err)
	}
	if _, err := orig.GetString("nope"); !errors.Is(err, ErrClaimNotFound) {
		t.Fatalf("GetString(missing) = %v, want ErrClaimNotFound", err)
	}
	if _, err := orig.GetTime("nope"); !errors.Is(err, ErrClaimNotFound) {
		t.Fatalf("GetTime(missing) = %v, want ErrClaimNotFound", err)
	}
}

func TestTokenSubsecondTimeDeleteCloneBindAndHelpers(t *testing.T) {
	// Sub-second expiry must not immediately expire by truncating down to second boundary
	now := time.Date(2026, 6, 1, 12, 0, 0, 900_000_000, time.FixedZone("TEST", 3*3600))
	tok := NewToken()
	tok.SetExpiration(now.Add(50 * time.Millisecond))
	exp, err := tok.GetExpiration()
	if err != nil {
		t.Fatal(err)
	}
	if !exp.After(now) {
		t.Fatalf("sub-second expiration truncated into past: now=%v exp=%v", now, exp)
	}

	// Whole-second timestamp stays clean RFC3339 UTC without fractional zeros
	whole := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	tok.SetIssuedAt(whole)
	iatStr, err := tok.GetString(ClaimIssuedAt)
	if err != nil || iatStr != "2026-06-01T12:00:00Z" {
		t.Fatalf("whole-second iat = %q, %v", iatStr, err)
	}

	// SetTTLAt, Has, Delete, Clone, UnmarshalClaims, SetFooterJSON / FooterJSON
	tok.SetTTLAt(whole, 15*time.Minute)
	tok.SetSubject("user-1")
	tok.Set("temp", "remove-me")
	if !tok.Has("temp") {
		t.Fatal("Has(temp) = false")
	}
	tok.Delete("temp")
	if tok.Has("temp") {
		t.Fatal("Has(temp) after Delete = true")
	}

	type footerDoc struct {
		KID string `json:"kid"`
	}
	if err := tok.SetFooterJSON(footerDoc{KID: "k4.lid.xyz"}); err != nil {
		t.Fatal(err)
	}
	var gotFooter footerDoc
	if err := tok.FooterJSON(&gotFooter); err != nil || gotFooter.KID != "k4.lid.xyz" {
		t.Fatalf("FooterJSON = %+v, %v", gotFooter, err)
	}

	cloned := tok.Clone()
	cloned.SetSubject("user-2")
	if sub, _ := tok.GetSubject(); sub != "user-1" {
		t.Fatalf("Clone mutated original: sub=%q", sub)
	}

	type myClaims struct {
		Subject string `json:"sub"`
		Exp     string `json:"exp"`
	}
	var mc myClaims
	if err := tok.UnmarshalClaims(&mc); err != nil {
		t.Fatalf("UnmarshalClaims: %v", err)
	}
	if mc.Subject != "user-1" || mc.Exp == "" {
		t.Fatalf("UnmarshalClaims got %+v", mc)
	}
}

func TestParserLeewayDefaultNBFDynamicRulesAndMaxSize(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// WithLeeway accepts slightly expired and slightly future nbf claims.
	tok := NewToken()
	tok.SetExpiration(base.Add(-10 * time.Second))
	tok.SetNotBefore(base.Add(10 * time.Second))

	pLeeway := NewParser(
		WithClock(func() time.Time { return base }),
		WithLeeway(30*time.Second),
	)
	if err := pLeeway.Validate(tok); err != nil {
		t.Fatalf("WithLeeway(30s) should accept +-10s skew, got %v", err)
	}

	// Without leeway, default parser rejects future nbf AND expired token
	futureNBF := NewToken()
	futureNBF.SetNotBefore(base.Add(time.Minute))
	futureNBF.SetExpiration(base.Add(time.Hour))
	pDefault := NewParser(WithClock(func() time.Time { return base }))
	if err := pDefault.Validate(futureNBF); !errors.Is(err, ErrTokenNotValidYet) {
		t.Fatalf("default parser should reject future nbf with ErrTokenNotValidYet, got %v", err)
	}

	// Negative leeway in ValidAt must fail with ErrInvalidOptions even on valid token
	validTok := NewToken()
	validTok.SetExpiration(base.Add(time.Hour))
	if err := ValidAt(base, -5*time.Second)(validTok); !errors.Is(err, ErrInvalidOptions) || !errors.Is(err, ErrRuleFailed) {
		t.Fatalf("negative leeway = %v, want ErrInvalidOptions + ErrRuleFailed", err)
	}

	// Dynamic ValidAtClock advances across Validate calls on the SAME Parser
	cur := base
	pDyn := NewParserWithoutExpiryCheck(
		WithRules(ValidAtClock(func() time.Time { return cur }, 5*time.Second)),
	)
	shortTok := NewToken()
	shortTok.SetIssuedAt(base)
	shortTok.SetExpiration(base.Add(10 * time.Second))
	if err := pDyn.Validate(shortTok); err != nil {
		t.Fatalf("ValidAtClock at t=0: %v", err)
	}
	cur = base.Add(20 * time.Second)
	if err := pDyn.Validate(shortTok); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("ValidAtClock at t=20s = %v, want ErrTokenExpired", err)
	}

	// ValidNow, NotBefore, MaxAge, FooterEquals, ForAnyAudience, HasClaim, RequireClaim
	nowTok := NewToken()
	nowTok.SetIssuedAt(time.Now().UTC().Add(-2 * time.Second))
	nowTok.SetNotBefore(time.Now().UTC().Add(-time.Second))
	nowTok.SetExpiration(time.Now().UTC().Add(time.Minute))
	nowTok.SetAudience("api-b")
	nowTok.Set("tenant", "acme")
	nowTok.SetFooter([]byte("ftr-1"))

	pRich := NewParser(
		WithExpectedFooter([]byte("ftr-1")),
		WithRules(
			ValidNow(5*time.Second),
			NotBefore(5*time.Second),
			MaxAge(time.Minute),
			FooterEquals([]byte("ftr-1")),
			ForAnyAudience("api-a", "api-b"),
			HasClaim("tenant"),
			RequireClaim("tenant", "acme"),
		),
	)
	if err := pRich.Validate(nowTok); err != nil {
		t.Fatalf("rich rules failed: %v", err)
	}
	if err := MaxAge(time.Second)(nowTok); !errors.Is(err, ErrRuleFailed) {
		t.Fatalf("MaxAge should reject 2s-old token, got %v", err)
	}
	if err := ForAnyAudience("api-x", "api-y")(nowTok); !errors.Is(err, ErrRuleFailed) {
		t.Fatalf("ForAnyAudience mismatch = %v", err)
	}
	if err := RequireClaim("tenant", "other")(nowTok); !errors.Is(err, ErrRuleFailed) {
		t.Fatalf("RequireClaim mismatch = %v", err)
	}

	// Parser value copy must not alias rules slice
	p1 := NewParserWithoutExpiryCheck(WithRules(IssuedBy("a")))
	p2 := p1
	p2.AddRule(Subject("b"))
	p1.AddRule(Subject("c"))
	tokC := NewToken()
	tokC.SetIssuer("a")
	tokC.SetSubject("c")
	if err := p1.Validate(tokC); err != nil {
		t.Fatalf("p1 was corrupted by p2.AddRule: %v", err)
	}

	// WithMaxTokenSize rejects oversized tokens before decrypt/verify
	key := v4.NewSymmetricKey()
	bigTok := NewToken()
	bigTok.SetExpiration(time.Now().Add(time.Hour))
	bigTok.Set("blob", strings.Repeat("x", 512))
	enc, err := bigTok.V4Encrypt(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	pSmall := NewParser(WithMaxTokenSize(128))
	if _, err := pSmall.ParseV4Local(key, enc, nil); !errors.Is(err, ErrTokenTooLarge) {
		t.Fatalf("oversized token = %v, want ErrTokenTooLarge", err)
	}
}

func TestInspectPeekFooterAndKeyringRotation(t *testing.T) {
	k1 := v4.NewSymmetricKey()
	k2 := v4.NewSymmetricKey()
	sk1 := v4.NewAsymmetricSecretKey()
	sk2 := v4.NewAsymmetricSecretKey()

	tok := NewToken()
	tok.SetSubject("alice")
	tok.SetExpiration(time.Now().UTC().Add(time.Hour))
	if err := tok.SetFooterJSON(map[string]string{"kid": "key-v2"}); err != nil {
		t.Fatal(err)
	}

	locToken, err := tok.V4Encrypt(k2, []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	pubToken, err := tok.V4Sign(sk2, []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}

	info, err := Inspect(locToken)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if info.Version != "v4" || info.Purpose != "local" || info.Header != "v4.local." {
		t.Fatalf("unexpected TokenInfo: %+v", info)
	}
	footerBytes, err := PeekFooter(locToken)
	if err != nil || !bytes.Equal(footerBytes, info.Footer) {
		t.Fatalf("PeekFooter mismatch: %q, %v", footerBytes, err)
	}
	var fMap map[string]string
	if err := PeekFooterJSON(locToken, &fMap); err != nil || fMap["kid"] != "key-v2" {
		t.Fatalf("PeekFooterJSON = %v, %v", fMap, err)
	}

	// Keyring resolves rotated keys by kid safely under concurrency
	ring := NewKeyring()
	ring.AddLocal("key-v1", k1)
	ring.AddLocal("key-v2", k2)
	ring.AddPublic("key-v1", sk1.Public())
	ring.AddPublic("key-v2", sk2.Public())

	parser := NewParser(WithRules(Subject("alice")))

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			parsed, err := parser.ParseLocalWithResolver(ring, locToken, []byte("ctx"))
			if err != nil {
				t.Errorf("ParseLocalWithResolver: %v", err)
				return
			}
			if sub, _ := parsed.GetSubject(); sub != "alice" {
				t.Errorf("sub = %q", sub)
			}
		}()
		go func() {
			defer wg.Done()
			parsed, err := parser.ParsePublicWithResolver(ring, pubToken, []byte("ctx"))
			if err != nil {
				t.Errorf("ParsePublicWithResolver: %v", err)
				return
			}
			if sub, _ := parsed.GetSubject(); sub != "alice" {
				t.Errorf("sub = %q", sub)
			}
		}()
	}
	wg.Wait()

	// Unknown kid returns ErrKeyNotFound
	ring.RemoveLocal("key-v2")
	if _, err := parser.ParseLocalWithResolver(ring, locToken, []byte("ctx")); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("missing kid = %v, want ErrKeyNotFound", err)
	}

	// Default key fallback when token has no footer
	noFooterTok := NewToken()
	noFooterTok.SetSubject("alice")
	noFooterTok.SetExpiration(time.Now().UTC().Add(time.Hour))
	noFooterStr, _ := noFooterTok.V4Encrypt(k1, nil)
	ring.SetDefaultLocal("key-v1")
	if _, err := parser.ParseLocalWithResolver(ring, noFooterStr, nil); err != nil {
		t.Fatalf("default fallback key failed: %v", err)
	}
}
