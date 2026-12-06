//go:build go1.27

package pqc

import (
	"testing"

	paserk "github.com/alexno10/pase2go/paserk/v4"
	v4 "github.com/alexno10/pase2go/v4"
	"github.com/alexno10/pase2go/x/pqc/hybrid"
	"github.com/alexno10/pase2go/x/pqc/seal"
	v5 "github.com/alexno10/pase2go/x/pqc/v5"
	v6 "github.com/alexno10/pase2go/x/pqc/v6"
)

var (
	benchPayload  = []byte(`{"iss":"auth.example.com","sub":"user-12345","aud":"api.example.com","exp":"2027-01-01T00:00:00Z","iat":"2026-01-01T00:00:00Z"}`)
	benchFooter   = []byte(`{"kid":"example"}`)
	benchImplicit = []byte(`{"tenant":"prod"}`)
)

func BenchmarkTokensComparison(b *testing.B) {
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

	b.Run("v5.local/Encrypt", func(b *testing.B) {
		key := v5.NewSymmetricKey()
		tok, _ := v5.Encrypt(key, benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := v5.Encrypt(key, benchPayload, benchFooter, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	b.Run("v5.local/Decrypt", func(b *testing.B) {
		key := v5.NewSymmetricKey()
		tok, _ := v5.Encrypt(key, benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := v5.Decrypt(key, tok, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	b.Run("v6.local/Encrypt", func(b *testing.B) {
		key := v6.NewSymmetricKey()
		tok, _ := v6.Encrypt(key, benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := v6.Encrypt(key, benchPayload, benchFooter, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	b.Run("v6.local/Decrypt", func(b *testing.B) {
		key := v6.NewSymmetricKey()
		tok, _ := v6.Encrypt(key, benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := v6.Decrypt(key, tok, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	b.Run("v4.public_Ed25519/Sign", func(b *testing.B) {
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

	b.Run("v4.public_Ed25519/Verify", func(b *testing.B) {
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

	b.Run("v6.public_MLDSA44/Sign", func(b *testing.B) {
		sk, err := v6.NewAsymmetricSecretKey()
		if err != nil {
			b.Fatal(err)
		}
		tok, _ := v6.Sign(sk, benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := v6.Sign(sk, benchPayload, benchFooter, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	b.Run("v6.public_MLDSA44/Verify", func(b *testing.B) {
		sk, err := v6.NewAsymmetricSecretKey()
		if err != nil {
			b.Fatal(err)
		}
		pk := sk.Public()
		tok, _ := v6.Sign(sk, benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := v6.Verify(pk, tok, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	b.Run("v5.public_MLDSA87/Sign", func(b *testing.B) {
		sk, err := v5.NewAsymmetricSecretKey()
		if err != nil {
			b.Fatal(err)
		}
		tok, _ := v5.Sign(sk, benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := v5.Sign(sk, benchPayload, benchFooter, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	b.Run("v5.public_MLDSA87/Verify", func(b *testing.B) {
		sk, err := v5.NewAsymmetricSecretKey()
		if err != nil {
			b.Fatal(err)
		}
		pk := sk.Public()
		tok, _ := v5.Sign(sk, benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := v5.Verify(pk, tok, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	b.Run("hybrid_Ed25519+MLDSA65/Sign", func(b *testing.B) {
		sk, err := hybrid.GenerateKey()
		if err != nil {
			b.Fatal(err)
		}
		tok, _ := sk.Sign(benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := sk.Sign(benchPayload, benchFooter, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})

	b.Run("hybrid_Ed25519+MLDSA65/Verify", func(b *testing.B) {
		sk, err := hybrid.GenerateKey()
		if err != nil {
			b.Fatal(err)
		}
		pk := sk.Public()
		tok, _ := sk.Sign(benchPayload, benchFooter, benchImplicit)
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := pk.Verify(tok, benchImplicit); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(tok)), "token-bytes")
	})
}

func BenchmarkSealComparison(b *testing.B) {
	pdk := v4.NewSymmetricKey()

	b.Run("k4.seal_X25519/Seal", func(b *testing.B) {
		sk := v4.NewAsymmetricSecretKey()
		pk := sk.Public()
		sealed, _ := paserk.Seal(pdk, pk)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := paserk.Seal(pdk, pk); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(sealed)), "sealed-bytes")
	})

	b.Run("k4.seal_X25519/Unseal", func(b *testing.B) {
		sk := v4.NewAsymmetricSecretKey()
		sealed, _ := paserk.Seal(pdk, sk.Public())
		b.ReportAllocs()
		for b.Loop() {
			if _, err := paserk.Unseal(sealed, sk); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(sealed)), "sealed-bytes")
	})

	b.Run("xpqc.seal_X25519+MLKEM768/Seal", func(b *testing.B) {
		sk, err := seal.GenerateKey(seal.SuiteX25519MLKEM768)
		if err != nil {
			b.Fatal(err)
		}
		pk := sk.Public()
		sealed, _ := seal.SealV4(pdk, pk)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := seal.SealV4(pdk, pk); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(sealed)), "sealed-bytes")
	})

	b.Run("xpqc.seal_X25519+MLKEM768/Unseal", func(b *testing.B) {
		sk, err := seal.GenerateKey(seal.SuiteX25519MLKEM768)
		if err != nil {
			b.Fatal(err)
		}
		sealed, _ := seal.SealV4(pdk, sk.Public())
		b.ReportAllocs()
		for b.Loop() {
			if _, err := seal.UnsealV4(sealed, sk); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(sealed)), "sealed-bytes")
	})

	b.Run("xpqc.seal_MLKEM1024/Seal", func(b *testing.B) {
		sk, err := seal.GenerateKey(seal.SuiteMLKEM1024)
		if err != nil {
			b.Fatal(err)
		}
		pk := sk.Public()
		sealed, _ := seal.SealV4(pdk, pk)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := seal.SealV4(pdk, pk); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(sealed)), "sealed-bytes")
	})

	b.Run("xpqc.seal_MLKEM1024/Unseal", func(b *testing.B) {
		sk, err := seal.GenerateKey(seal.SuiteMLKEM1024)
		if err != nil {
			b.Fatal(err)
		}
		sealed, _ := seal.SealV4(pdk, sk.Public())
		b.ReportAllocs()
		for b.Loop() {
			if _, err := seal.UnsealV4(sealed, sk); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(sealed)), "sealed-bytes")
	})
}
