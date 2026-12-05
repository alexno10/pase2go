//go:build go1.27

package pqc

import (
	"crypto/mldsa"
	"errors"
	"testing"
	"time"

	"github.com/alexno10/paseto"
)

func TestMLDSATokenSignAndParseEndToEnd(t *testing.T) {
	paramSets := []struct {
		name   string
		params mldsa.Parameters
	}{
		{name: "ML-DSA-44", params: mldsa.MLDSA44()},
		{name: "ML-DSA-65", params: mldsa.MLDSA65()},
		{name: "ML-DSA-87", params: mldsa.MLDSA87()},
	}

	now := time.Now().UTC().Truncate(time.Second)

	for _, ps := range paramSets {
		t.Run(ps.name, func(t *testing.T) {
			sk, err := GenerateKey(ps.params)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			pk := sk.Public()

			// Verify seed + public key serialization round-trip
			sk2, err := SecretKeyFromSeed(ps.params, sk.Seed())
			if err != nil {
				t.Fatalf("SecretKeyFromSeed: %v", err)
			}
			pk2, err := PublicKeyFromBytes(ps.params, pk.ExportBytes())
			if err != nil {
				t.Fatalf("PublicKeyFromBytes: %v", err)
			}

			tok := paseto.NewToken()
			tok.SetIssuer("pqc.auth.svc")
			tok.SetSubject("alice")
			tok.SetExpiration(now.Add(time.Hour))
			tok.Set("alg", ps.name)
			tok.SetFooter([]byte(`{"kid":"pqc-1"}`))

			implicit := []byte("pqc-context")

			signed, err := tok.SignWith(sk2, implicit)
			if err != nil {
				t.Fatalf("SignWith: %v", err)
			}

			parser := paseto.NewParser(
				paseto.WithRules(
					paseto.IssuedBy("pqc.auth.svc"),
					paseto.Subject("alice"),
				),
			)
			parsed, err := parser.ParsePublic(pk2, signed, implicit)
			if err != nil {
				t.Fatalf("ParsePublic: %v", err)
			}
			var gotAlg string
			if err := parsed.Get("alg", &gotAlg); err != nil || gotAlg != ps.name {
				t.Fatalf("Get(alg) = %q, %v", gotAlg, err)
			}
			if string(parsed.Footer()) != `{"kid":"pqc-1"}` {
				t.Fatalf("unexpected footer: %q", parsed.Footer())
			}

			// Tampered implicit assertion must fail verification
			if _, err := parser.ParsePublic(pk2, signed, []byte("wrong")); !errors.Is(err, paseto.ErrInvalidSignature) {
				t.Fatalf("expected ErrInvalidSignature, got %v", err)
			}

			// Wrong key of same parameter set must fail
			otherSK, err := GenerateKey(ps.params)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := parser.ParsePublic(otherSK.Public(), signed, implicit); !errors.Is(err, paseto.ErrInvalidSignature) {
				t.Fatalf("wrong key should return ErrInvalidSignature, got %v", err)
			}
		})
	}
}

func TestMLDSAAlgorithmLucidityAndErrors(t *testing.T) {
	sk44, err := GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	sk65, err := GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}

	tok := paseto.NewToken()
	tok.SetExpiration(time.Now().Add(time.Hour))
	signed65, err := tok.SignWith(sk65, nil)
	if err != nil {
		t.Fatal(err)
	}

	// ML-DSA-44 key must reject ML-DSA-65 token header
	if _, err := paseto.NewParser().ParsePublic(sk44.Public(), signed65, nil); !errors.Is(err, paseto.ErrInvalidHeader) {
		t.Fatalf("cross-parameter verification = %v, want ErrInvalidHeader", err)
	}

	// Nil/uninitialized keys must fail cleanly
	var nilSK *SecretKey
	var nilPK *PublicKey
	if _, err := nilSK.Sign([]byte("a"), nil, nil); !errors.Is(err, paseto.ErrInvalidKey) {
		t.Fatalf("nilSK.Sign = %v", err)
	}
	if _, _, err := nilPK.Verify(signed65, nil); !errors.Is(err, paseto.ErrInvalidKey) {
		t.Fatalf("nilPK.Verify = %v", err)
	}
	if _, err := GenerateKey(mldsa.Parameters{}); !errors.Is(err, paseto.ErrInvalidKey) {
		t.Fatalf("GenerateKey(zero params) = %v", err)
	}
}
