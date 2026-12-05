package v4

import "testing"

var (
	benchPayload  = []byte(`{"iss":"auth.example.com","sub":"user-12345","aud":"api.example.com","exp":"2027-01-01T00:00:00Z","iat":"2026-01-01T00:00:00Z"}`)
	benchFooter   = []byte(`{"kid":"k4.pid.9ShR3xc8-qVJ_di0tc9nx0IDIqbatdeM2mqLFBJsKRHs"}`)
	benchImplicit = []byte(`{"tenant":"prod"}`)
)

func BenchmarkV4LocalEncrypt(b *testing.B) {
	key := NewSymmetricKey()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		tok, err := Encrypt(key, benchPayload, benchFooter, benchImplicit)
		if err != nil {
			b.Fatal(err)
		}
		if len(tok) == 0 {
			b.Fatal("empty token")
		}
	}
}

func BenchmarkV4LocalDecrypt(b *testing.B) {
	key := NewSymmetricKey()
	tok, err := Encrypt(key, benchPayload, benchFooter, benchImplicit)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		p, f, err := Decrypt(key, tok, benchImplicit)
		if err != nil {
			b.Fatal(err)
		}
		if len(p) == 0 || len(f) == 0 {
			b.Fatal("empty decoded output")
		}
	}
}

func BenchmarkV4PublicSign(b *testing.B) {
	sk := NewAsymmetricSecretKey()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		tok, err := Sign(sk, benchPayload, benchFooter, benchImplicit)
		if err != nil {
			b.Fatal(err)
		}
		if len(tok) == 0 {
			b.Fatal("empty token")
		}
	}
}

func BenchmarkV4PublicVerify(b *testing.B) {
	sk := NewAsymmetricSecretKey()
	pk := sk.Public()
	tok, err := Sign(sk, benchPayload, benchFooter, benchImplicit)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		p, f, err := Verify(pk, tok, benchImplicit)
		if err != nil {
			b.Fatal(err)
		}
		if len(p) == 0 || len(f) == 0 {
			b.Fatal("empty verified output")
		}
	}
}
