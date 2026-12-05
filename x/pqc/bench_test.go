//go:build go1.27

package pqc

import (
	"crypto/mldsa"
	"testing"

	v4 "github.com/alexno10/paseto/v4"
)

var (
	benchPayload  = []byte(`{"iss":"auth.example.com","sub":"user-12345","aud":"api.example.com","exp":"2027-01-01T00:00:00Z","iat":"2026-01-01T00:00:00Z"}`)
	benchFooter   = []byte(`{"kid":"example"}`)
	benchImplicit = []byte(`{"tenant":"prod"}`)
)

func BenchmarkCompareTokenSizesAndLatency(b *testing.B) {
	b.Run("v4.local/Encrypt", func(b *testing.B) {
		key := v4.NewSymmetricKey()
		tok, _ := v4.Encrypt(key, benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := v4.Encrypt(key, benchPayload, benchFooter, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	b.Run("v4.local/Decrypt", func(b *testing.B) {
		key := v4.NewSymmetricKey()
		tok, _ := v4.Encrypt(key, benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := v4.Decrypt(key, tok, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	b.Run("v4.public/Sign", func(b *testing.B) {
		sk := v4.NewAsymmetricSecretKey()
		tok, _ := v4.Sign(sk, benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := v4.Sign(sk, benchPayload, benchFooter, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	b.Run("v4.public/Verify", func(b *testing.B) {
		sk := v4.NewAsymmetricSecretKey()
		pk := sk.Public()
		tok, _ := v4.Sign(sk, benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := v4.Verify(pk, tok, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	pqcVariants := []struct {
		name   string
		params mldsa.Parameters
	}{
		{name: "ML-DSA-44", params: mldsa.MLDSA44()},
		{name: "ML-DSA-65", params: mldsa.MLDSA65()},
		{name: "ML-DSA-87", params: mldsa.MLDSA87()},
	}

	for _, pv := range pqcVariants {
		b.Run(pv.name+"/Sign", func(b *testing.B) {
			sk, err := GenerateKey(pv.params)
			if err != nil {
				b.Fatal(err)
			}
			tok, err := sk.Sign(benchPayload, benchFooter, benchImplicit)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := sk.Sign(benchPayload, benchFooter, benchImplicit); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(tok)), "token-bytes")
		})

		b.Run(pv.name+"/Verify", func(b *testing.B) {
			sk, err := GenerateKey(pv.params)
			if err != nil {
				b.Fatal(err)
			}
			pk := sk.Public()
			tok, err := sk.Sign(benchPayload, benchFooter, benchImplicit)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, _, err := pk.Verify(tok, benchImplicit); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(tok)), "token-bytes")
		})
	}
}
