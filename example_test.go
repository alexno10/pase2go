package pase2go_test

import (
	"fmt"
	"strings"
	"time"

	"github.com/alexno10/pase2go"
	v4 "github.com/alexno10/pase2go/v4"
)

func ExampleToken_V4Encrypt() {
	key := v4.NewSymmetricKey()
	defer key.Clear()

	tok := pase2go.NewToken()
	tok.SetIssuer("auth.example.com")
	tok.SetSubject("user-42")
	tok.SetExpiration(time.Now().Add(15 * time.Minute))
	tok.Set("role", "admin")
	tok.SetFooter([]byte(`{"kid":"k4.lid.example"}`))

	encrypted, err := tok.V4Encrypt(key, []byte("tenant=acme"))
	if err != nil {
		panic(err)
	}

	parser := pase2go.NewParser(
		pase2go.WithLeeway(30*time.Second),
		pase2go.WithRules(pase2go.IssuedBy("auth.example.com")),
	)
	parsed, err := parser.ParseV4Local(key, encrypted, []byte("tenant=acme"))
	if err != nil {
		panic(err)
	}

	var role string
	_ = parsed.Get("role", &role)
	fmt.Println(strings.HasPrefix(encrypted, v4.LocalHeader), role)
	// Output:
	// true admin
}

func ExampleToken_V4Sign() {
	sk := v4.NewAsymmetricSecretKey()
	defer sk.Clear()
	pk := sk.Public()

	tok := pase2go.NewToken()
	tok.SetSubject("service-a")
	tok.SetExpiration(time.Now().Add(time.Hour))

	signed, err := tok.V4Sign(sk, nil)
	if err != nil {
		panic(err)
	}

	parsed, err := pase2go.NewParser().ParseV4Public(pk, signed, nil)
	if err != nil {
		panic(err)
	}

	sub, _ := parsed.GetSubject()
	fmt.Println(strings.HasPrefix(signed, v4.PublicHeader), sub)
	// Output:
	// true service-a
}

func ExampleNewParser() {
	key := v4.NewSymmetricKey()
	defer key.Clear()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	tok := pase2go.NewToken()
	tok.SetAudience("orders.api")
	tok.SetNotBefore(now.Add(-time.Minute))
	tok.SetExpiration(now.Add(10 * time.Minute))

	encrypted, err := tok.V4Encrypt(key, nil)
	if err != nil {
		panic(err)
	}

	parser := pase2go.NewParser(
		pase2go.WithClock(func() time.Time { return now }),
		pase2go.WithLeeway(30*time.Second),
		pase2go.WithRules(pase2go.ForAudience("orders.api")),
	)
	parsed, err := parser.ParseV4Local(key, encrypted, nil)
	if err != nil {
		panic(err)
	}

	aud, _ := parsed.GetAudience()
	fmt.Println(aud)
	// Output:
	// orders.api
}

func ExampleNewKeyring() {
	k1 := v4.NewSymmetricKey()
	k2 := v4.NewSymmetricKey()
	defer k1.Clear()
	defer k2.Clear()

	ring := pase2go.NewKeyring()
	ring.AddLocal("k-2025", k1)
	ring.AddLocal("k-2026", k2)

	tok := pase2go.NewToken()
	tok.SetSubject("user-42")
	tok.SetTTL(15 * time.Minute)
	_ = tok.SetFooterJSON(map[string]string{"kid": "k-2026"})

	encrypted, err := tok.V4Encrypt(k2, nil)
	if err != nil {
		panic(err)
	}

	info, err := pase2go.Inspect(encrypted)
	if err != nil {
		panic(err)
	}
	parsed, err := pase2go.NewParser().ParseLocalWithResolver(ring, encrypted, nil)
	if err != nil {
		panic(err)
	}

	sub, _ := parsed.GetSubject()
	fmt.Println(info.Header, sub)
	// Output:
	// v4.local. user-42
}
