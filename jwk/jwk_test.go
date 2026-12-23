package jwk

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/alexno10/pase2go"
	paserk "github.com/alexno10/pase2go/paserk/v4"
	v4 "github.com/alexno10/pase2go/v4"
)

func TestJWKRoundTripRedactionAndValidation(t *testing.T) {
	sk := v4.NewAsymmetricSecretKey()
	defer sk.Clear()
	pk := sk.Public()

	pubJWK, err := FromPublicKey(pk, "")
	if err != nil {
		t.Fatalf("FromPublicKey: %v", err)
	}
	wantPID, _ := paserk.PublicID(pk)
	if pubJWK.Kty != "OKP" || pubJWK.Crv != "Ed25519" || pubJWK.Kid != wantPID || pubJWK.D != "" {
		t.Fatalf("unexpected pubJWK: %+v", pubJWK)
	}
	gotPK, err := pubJWK.PublicKey()
	if err != nil || !gotPK.Equal(pk) {
		t.Fatalf("PublicKey round-trip failed: %v", err)
	}
	if _, err := pubJWK.SecretKey(); !errors.Is(err, pase2go.ErrInvalidKey) {
		t.Fatalf("SecretKey on public JWK = %v, want ErrInvalidKey", err)
	}

	secJWK, err := FromSecretKey(sk, "kid-1")
	if err != nil {
		t.Fatalf("FromSecretKey: %v", err)
	}
	if secJWK.Kid != "kid-1" || secJWK.D == "" || secJWK.X == "" {
		t.Fatalf("unexpected secJWK fields")
	}
	// Redaction check on private JWK
	if strings.Contains(fmt.Sprint(secJWK), secJWK.D) || strings.Contains(fmt.Sprintf("%#v", secJWK), secJWK.D) {
		t.Fatal("private JWK leaked 'd' in fmt formatting")
	}

	gotSK, err := secJWK.SecretKey()
	if err != nil || !gotSK.Equal(sk) {
		t.Fatalf("SecretKey round-trip failed: %v", err)
	}

	// Mismatched X vs D must fail
	badJWK := secJWK
	otherJWK, _ := FromPublicKey(v4.NewAsymmetricSecretKey().Public(), "other")
	badJWK.X = otherJWK.X
	if _, err := badJWK.SecretKey(); !errors.Is(err, pase2go.ErrInvalidKey) {
		t.Fatalf("mismatched X/D JWK = %v, want ErrInvalidKey", err)
	}

	// Non-Ed25519 JWK rejected
	if _, err := (Key{Kty: "RSA", Crv: "P-256", X: pubJWK.X}).PublicKey(); !errors.Is(err, pase2go.ErrInvalidKey) {
		t.Fatalf("RSA JWK = %v, want ErrInvalidKey", err)
	}
}

func TestJWKSetToKeyringEndToEnd(t *testing.T) {
	sk1 := v4.NewAsymmetricSecretKey()
	sk2 := v4.NewAsymmetricSecretKey()
	k1, _ := FromPublicKey(sk1.Public(), "k1")
	k2, _ := FromPublicKey(sk2.Public(), "k2")

	rawJWKS, err := json.Marshal(Set{Keys: []Key{
		k1,
		{Kty: "EC", Crv: "P-256", Kid: "ignored-ec"},
		k2,
	}})
	if err != nil {
		t.Fatal(err)
	}

	set, err := ParseSet(rawJWKS)
	if err != nil {
		t.Fatalf("ParseSet: %v", err)
	}
	if pk, err := set.PublicKeyByID("k2"); err != nil || !pk.Equal(sk2.Public()) {
		t.Fatalf("PublicKeyByID(k2) = %v", err)
	}
	if _, err := set.PublicKeyByID("missing"); !errors.Is(err, pase2go.ErrKeyNotFound) {
		t.Fatalf("PublicKeyByID(missing) = %v, want ErrKeyNotFound", err)
	}

	ring, err := set.ToKeyring()
	if err != nil {
		t.Fatalf("ToKeyring: %v", err)
	}

	tok := pase2go.NewToken()
	tok.SetSubject("jwks-user")
	tok.SetExpiration(time.Now().UTC().Add(time.Hour))
	_ = tok.SetFooterJSON(map[string]string{"kid": "k2"})
	signed, err := tok.V4Sign(sk2, nil)
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := pase2go.NewParser().ParsePublicWithResolver(ring, signed, nil)
	if err != nil {
		t.Fatalf("ParsePublicWithResolver via JWKS Keyring: %v", err)
	}
	if sub, _ := parsed.GetSubject(); sub != "jwks-user" {
		t.Fatalf("sub = %q", sub)
	}
}
