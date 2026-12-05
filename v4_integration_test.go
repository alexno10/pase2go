package paseto_test

import (
	"errors"
	"testing"
	"time"

	"github.com/alexno10/paseto"
	v4 "github.com/alexno10/paseto/v4"
)

func TestV4EndToEndTokenAndParser(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	tok := paseto.NewToken()
	tok.SetIssuer("auth.svc")
	tok.SetAudience("orders.api")
	tok.SetSubject("user-99")
	tok.SetJti("tok-001")
	tok.SetIssuedAt(now)
	tok.SetNotBefore(now.Add(-time.Minute))
	tok.SetExpiration(now.Add(15 * time.Minute))
	tok.Set("scopes", []string{"orders:read", "orders:write"})
	tok.SetFooter([]byte(`{"kid":"key-2026"}`))

	implicit := []byte("tenant=acme")

	// v4.local
	symKey := v4.NewSymmetricKey()
	localToken, err := tok.V4Encrypt(symKey, implicit)
	if err != nil {
		t.Fatalf("V4Encrypt error = %v", err)
	}

	parser := paseto.NewParser(
		paseto.WithRules(
			paseto.IssuedBy("auth.svc"),
			paseto.ForAudience("orders.api"),
			paseto.Subject("user-99"),
			paseto.IdentifiedBy("tok-001"),
			paseto.ValidAt(now),
		),
	)

	parsedLocal, err := parser.ParseV4Local(symKey, localToken, implicit)
	if err != nil {
		t.Fatalf("ParseV4Local error = %v", err)
	}
	var scopes []string
	if err := parsedLocal.Get("scopes", &scopes); err != nil {
		t.Fatalf("Get(scopes) error = %v", err)
	}
	if len(scopes) != 2 || scopes[0] != "orders:read" || scopes[1] != "orders:write" {
		t.Fatalf("unexpected scopes: %v", scopes)
	}
	if string(parsedLocal.Footer()) != `{"kid":"key-2026"}` {
		t.Fatalf("unexpected footer: %q", parsedLocal.Footer())
	}

	// v4.public
	sk := v4.NewAsymmetricSecretKey()
	pk := sk.Public()
	publicToken, err := tok.V4Sign(sk, implicit)
	if err != nil {
		t.Fatalf("V4Sign error = %v", err)
	}

	parsedPublic, err := parser.ParseV4Public(pk, publicToken, implicit)
	if err != nil {
		t.Fatalf("ParseV4Public error = %v", err)
	}
	if sub, err := parsedPublic.GetSubject(); err != nil || sub != "user-99" {
		t.Fatalf("GetSubject = %q, %v", sub, err)
	}

	// Expired token rejected by default parser
	expiredTok := paseto.NewToken()
	expiredTok.SetExpiration(now.Add(-time.Hour))
	expiredStr, err := expiredTok.V4Encrypt(symKey, nil)
	if err != nil {
		t.Fatalf("V4Encrypt expired: %v", err)
	}
	if _, err := paseto.NewParser().ParseV4Local(symKey, expiredStr, nil); !errors.Is(err, paseto.ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
	if _, err := paseto.NewParserWithoutExpiryCheck().ParseV4Local(symKey, expiredStr, nil); err != nil {
		t.Fatalf("NewParserWithoutExpiryCheck unexpected error: %v", err)
	}
}
