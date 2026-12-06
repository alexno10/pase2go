package pase2go

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

type mockLocalAdapter struct{}

func (mockLocalAdapter) Encrypt(payload, footer, implicit []byte) (string, error) {
	return "mock.local." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(footer) + "." +
		base64.RawURLEncoding.EncodeToString(implicit), nil
}

func (mockLocalAdapter) Decrypt(token string, implicit []byte) ([]byte, []byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 5 || parts[0] != "mock" || parts[1] != "local" {
		return nil, nil, ErrInvalidHeader
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, nil, ErrInvalidEncoding
	}
	footer, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return nil, nil, ErrInvalidEncoding
	}
	gotImplicit, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil || !bytes.Equal(gotImplicit, implicit) {
		return nil, nil, ErrInvalidMAC
	}
	return payload, footer, nil
}

type mockPublicAdapter struct{}

func (mockPublicAdapter) Sign(payload, footer, implicit []byte) (string, error) {
	return "mock.public." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(footer) + "." +
		base64.RawURLEncoding.EncodeToString(implicit), nil
}

func (mockPublicAdapter) Verify(token string, implicit []byte) ([]byte, []byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 5 || parts[0] != "mock" || parts[1] != "public" {
		return nil, nil, ErrInvalidHeader
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, nil, ErrInvalidEncoding
	}
	footer, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return nil, nil, ErrInvalidEncoding
	}
	gotImplicit, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil || !bytes.Equal(gotImplicit, implicit) {
		return nil, nil, ErrInvalidSignature
	}
	return payload, footer, nil
}

func TestParserDefaultExpiryCheck(t *testing.T) {
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	t.Run("rejects_missing_exp", func(t *testing.T) {
		tok := NewToken()
		tok.SetIssuer("svc")
		p := NewParser(WithClock(func() time.Time { return fixedNow }))
		err := p.Validate(tok)
		if !errors.Is(err, ErrRuleFailed) {
			t.Fatalf("expected ErrRuleFailed, got %v", err)
		}
		if errors.Is(err, ErrTokenExpired) {
			t.Fatalf("missing exp should not report ErrTokenExpired, got %v", err)
		}
	})

	t.Run("rejects_expired_token", func(t *testing.T) {
		tok := NewToken()
		tok.SetExpiration(fixedNow.Add(-time.Second))
		p := NewParser(WithClock(func() time.Time { return fixedNow }))
		err := p.Validate(tok)
		if !errors.Is(err, ErrRuleFailed) || !errors.Is(err, ErrTokenExpired) {
			t.Fatalf("expected ErrRuleFailed and ErrTokenExpired, got %v", err)
		}
	})

	t.Run("accepts_unexpired_token", func(t *testing.T) {
		tok := NewToken()
		tok.SetExpiration(fixedNow.Add(time.Minute))
		p := NewParser(WithClock(func() time.Time { return fixedNow }))
		if err := p.Validate(tok); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("without_expiry_check_allows_missing_and_expired", func(t *testing.T) {
		tok := NewToken()
		tok.SetExpiration(fixedNow.Add(-24 * time.Hour))
		p := NewParserWithoutExpiryCheck()
		if err := p.Validate(tok); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		noExp := NewToken()
		if err := p.Validate(noExp); err != nil {
			t.Fatalf("unexpected error without exp: %v", err)
		}
	})
}

func TestNotExpiredRule(t *testing.T) {
	tok := NewToken()
	tok.SetExpiration(time.Now().Add(-time.Minute))
	if err := NotExpired()(tok); !errors.Is(err, ErrTokenExpired) || !errors.Is(err, ErrRuleFailed) {
		t.Fatalf("NotExpired on expired token = %v", err)
	}

	tok.SetExpiration(time.Now().Add(time.Minute))
	if err := NotExpired()(tok); err != nil {
		t.Fatalf("NotExpired on valid token = %v", err)
	}
}

func TestValidAtRule(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	makeToken := func(iat, nbf, exp time.Time) Token {
		tok := NewToken()
		tok.SetIssuedAt(iat)
		tok.SetNotBefore(nbf)
		tok.SetExpiration(exp)
		return tok
	}

	tok := makeToken(base, base.Add(time.Minute), base.Add(10*time.Minute))

	tests := []struct {
		name    string
		tok     Token
		at      time.Time
		leeway  []time.Duration
		wantErr error
	}{
		{
			name: "valid_in_window",
			tok:  tok,
			at:   base.Add(5 * time.Minute),
		},
		{
			name: "valid_at_exact_nbf_and_exp",
			tok:  makeToken(base, base, base.Add(5*time.Minute)),
			at:   base.Add(5 * time.Minute),
		},
		{
			name: "valid_only_exp_present",
			tok: func() Token {
				x := NewToken()
				x.SetExpiration(base.Add(time.Minute))
				return x
			}(),
			at: base,
		},
		{
			name:    "before_iat",
			tok:     tok,
			at:      base.Add(-time.Second),
			wantErr: ErrTokenNotValidYet,
		},
		{
			name:    "before_nbf",
			tok:     tok,
			at:      base.Add(30 * time.Second),
			wantErr: ErrTokenNotValidYet,
		},
		{
			name:    "after_exp",
			tok:     tok,
			at:      base.Add(10*time.Minute + time.Second),
			wantErr: ErrTokenExpired,
		},
		{
			name:   "within_leeway_before_nbf",
			tok:    tok,
			at:     base.Add(55 * time.Second),
			leeway: []time.Duration{10 * time.Second},
		},
		{
			name:   "within_leeway_after_exp",
			tok:    tok,
			at:     base.Add(10*time.Minute + 5*time.Second),
			leeway: []time.Duration{10 * time.Second},
		},
		{
			name:    "negative_leeway_clamped_to_zero",
			tok:     tok,
			at:      base.Add(10*time.Minute + time.Second),
			leeway:  []time.Duration{-30 * time.Second},
			wantErr: ErrTokenExpired,
		},
		{
			name:    "multiple_leeways_rejected",
			tok:     tok,
			at:      base.Add(5 * time.Minute),
			leeway:  []time.Duration{time.Second, time.Second},
			wantErr: ErrRuleFailed,
		},
		{
			name: "malformed_iat",
			tok: func() Token {
				x := NewToken()
				x.Set(ClaimIssuedAt, "invalid")
				return x
			}(),
			at:      base,
			wantErr: ErrRuleFailed,
		},
		{
			name: "malformed_nbf",
			tok: func() Token {
				x := NewToken()
				x.Set(ClaimNotBefore, "invalid")
				return x
			}(),
			at:      base,
			wantErr: ErrRuleFailed,
		},
		{
			name: "malformed_exp",
			tok: func() Token {
				x := NewToken()
				x.Set(ClaimExpiration, "invalid")
				return x
			}(),
			at:      base,
			wantErr: ErrRuleFailed,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidAt(tc.at, tc.leeway...)(tc.tok)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrRuleFailed) || !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v (and ErrRuleFailed)", err, tc.wantErr)
			}
		})
	}
}

func TestIdentityRules(t *testing.T) {
	tok := NewToken()
	tok.SetIssuer("issuer-1")
	tok.SetAudience("aud-1")
	tok.SetSubject("sub-1")
	tok.SetJti("jti-1")

	if err := IssuedBy("issuer-1")(tok); err != nil {
		t.Fatalf("IssuedBy failed: %v", err)
	}
	if err := ForAudience("aud-1")(tok); err != nil {
		t.Fatalf("ForAudience failed: %v", err)
	}
	if err := Subject("sub-1")(tok); err != nil {
		t.Fatalf("Subject failed: %v", err)
	}
	if err := IdentifiedBy("jti-1")(tok); err != nil {
		t.Fatalf("IdentifiedBy failed: %v", err)
	}

	for _, rule := range []Rule{
		IssuedBy("wrong"),
		ForAudience("wrong"),
		Subject("wrong"),
		IdentifiedBy("wrong"),
	} {
		if err := rule(tok); !errors.Is(err, ErrRuleFailed) {
			t.Fatalf("expected ErrRuleFailed for mismatch, got %v", err)
		}
	}

	empty := NewToken()
	empty.Set(ClaimIssuer, 123) // wrong type
	for _, rule := range []Rule{
		IssuedBy("issuer-1"),
		ForAudience("aud-1"),
		Subject("sub-1"),
		IdentifiedBy("jti-1"),
	} {
		if err := rule(empty); !errors.Is(err, ErrRuleFailed) {
			t.Fatalf("expected ErrRuleFailed for missing/wrong-type claim, got %v", err)
		}
	}
}

func TestParserInterfacesAndCustomCodecEndToEnd(t *testing.T) {
	codec := wrappedCodec{prefix: []byte("W1:")}
	fixedNow := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	tok := NewToken(WithTokenCodec(codec))
	tok.SetIssuer("issuer")
	tok.SetAudience("aud")
	tok.SetExpiration(fixedNow.Add(time.Hour))
	tok.SetFooter([]byte("footer-bytes"))

	implicit := []byte("context-1")

	encStr, err := tok.EncryptWith(mockLocalAdapter{}, implicit)
	if err != nil {
		t.Fatalf("EncryptWith error = %v", err)
	}
	sigStr, err := tok.SignWith(mockPublicAdapter{}, implicit)
	if err != nil {
		t.Fatalf("SignWith error = %v", err)
	}

	p := NewParser(
		WithCodec(codec),
		WithClock(func() time.Time { return fixedNow }),
		WithRules(IssuedBy("issuer")),
	)
	p.AddRule(ForAudience("aud"))

	parsedLocal, err := p.ParseLocal(mockLocalAdapter{}, encStr, implicit)
	if err != nil {
		t.Fatalf("ParseLocal error = %v", err)
	}
	if string(parsedLocal.Footer()) != "footer-bytes" {
		t.Fatalf("local footer = %q", parsedLocal.Footer())
	}

	parsedPublic, err := p.ParsePublic(mockPublicAdapter{}, sigStr, implicit)
	if err != nil {
		t.Fatalf("ParsePublic error = %v", err)
	}
	if iss, err := parsedPublic.GetIssuer(); err != nil || iss != "issuer" {
		t.Fatalf("public issuer = %q, %v", iss, err)
	}

	// Wrong implicit assertion must fail.
	if _, err := p.ParseLocal(mockLocalAdapter{}, encStr, []byte("wrong")); !errors.Is(err, ErrInvalidMAC) {
		t.Fatalf("expected ErrInvalidMAC, got %v", err)
	}
	if _, err := p.ParsePublic(mockPublicAdapter{}, sigStr, []byte("wrong")); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	// SetRules replaces rules.
	p.SetRules([]Rule{Subject("missing-sub")})
	if _, err := p.ParsePublic(mockPublicAdapter{}, sigStr, implicit); !errors.Is(err, ErrRuleFailed) {
		t.Fatalf("expected ErrRuleFailed after SetRules, got %v", err)
	}

	// Nil adapters return ErrInvalidKey.
	if _, err := tok.EncryptWith(nil, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("EncryptWith(nil) = %v", err)
	}
	if _, err := tok.SignWith(nil, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("SignWith(nil) = %v", err)
	}
	if _, err := p.ParseLocal(nil, encStr, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ParseLocal(nil) = %v", err)
	}
	if _, err := p.ParsePublic(nil, sigStr, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ParsePublic(nil) = %v", err)
	}
}
