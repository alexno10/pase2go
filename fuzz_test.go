package pase2go

import (
	"testing"
	"time"

	v4 "github.com/alexno10/pase2go/v4"
)

func fuzzSymKey() v4.SymmetricKey {
	raw := make([]byte, v4.SymmetricKeySize)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	k, err := v4.SymmetricKeyFromBytes(raw)
	if err != nil {
		panic(err)
	}
	return k
}

func fuzzSecretKey() v4.SecretKey {
	seed := make([]byte, v4.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 0x20)
	}
	sk, err := v4.SecretKeyFromSeed(seed)
	if err != nil {
		panic(err)
	}
	return sk
}

func FuzzParseV4Local(f *testing.F) {
	key := fuzzSymKey()
	tok := NewToken()
	tok.SetIssuer("fuzz.local")
	tok.SetExpiration(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC))
	tok.SetFooter([]byte(`{"kid":"k4"}`))

	validPlain, _ := v4.Encrypt(key, []byte(`{"data":"ok","exp":"2099-01-01T00:00:00Z"}`), nil, nil)
	validFull, _ := tok.V4Encrypt(key, []byte("imp"))
	badJSON, _ := v4.Encrypt(key, []byte("not-json"), []byte("f"), nil)

	f.Add(validPlain, []byte(nil))
	f.Add(validFull, []byte("imp"))
	f.Add(badJSON, []byte(nil))
	f.Add("v4.local.", []byte(nil))
	f.Add("v4.local.AAAA", []byte(nil))
	f.Add("v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAr68PS4AXe7If_ZgesdkUMvSwscFlAl1pk5HC0e8kApeaqMfGo_7OpBnwJOAbY9V7WU6abu74MmcUE8YWAiaArVI8XJ5hOb_4v9RmDkneN0S92dx0OW4pgy7omxgf3S8c3LlQh", []byte(nil))
	f.Add("v4.local.abc==.def", []byte(nil))
	f.Add("v3.local.abc", []byte(nil))
	f.Add("v4.local.abc.def.ghi", []byte(nil))

	parser := NewParserWithoutExpiryCheck()

	f.Fuzz(func(t *testing.T, token string, implicit []byte) {
		parsed, err := parser.ParseV4Local(key, token, implicit)
		if err != nil {
			return
		}
		_ = parsed.Footer()
		_ = parsed.Claims()
		if _, err := parsed.RawPayload(); err != nil {
			t.Fatalf("RawPayload failed on parsed token: %v", err)
		}
	})
}

func FuzzParseV4Public(f *testing.F) {
	sk := fuzzSecretKey()
	pk := sk.Public()

	tok := NewToken()
	tok.SetIssuer("fuzz.public")
	tok.SetExpiration(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC))
	tok.SetFooter([]byte(`{"kid":"k4"}`))

	validPlain, _ := v4.Sign(sk, []byte(`{"data":"ok","exp":"2099-01-01T00:00:00Z"}`), nil, nil)
	validFull, _ := tok.V4Sign(sk, []byte("imp"))
	badJSON, _ := v4.Sign(sk, []byte("not-json"), []byte("f"), nil)

	f.Add(validPlain, []byte(nil))
	f.Add(validFull, []byte("imp"))
	f.Add(badJSON, []byte(nil))
	f.Add("v4.public.", []byte(nil))
	f.Add("v4.public.AAAA", []byte(nil))
	f.Add("v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIn0=.eyJraWQiOiIxIn0", []byte(nil))
	f.Add("v4.local.AAAA", []byte(nil))
	f.Add("v4.public.abc.def.ghi", []byte(nil))

	parser := NewParserWithoutExpiryCheck()

	f.Fuzz(func(t *testing.T, token string, implicit []byte) {
		parsed, err := parser.ParseV4Public(pk, token, implicit)
		if err != nil {
			return
		}
		_ = parsed.Footer()
		_ = parsed.Claims()
		if _, err := parsed.RawPayload(); err != nil {
			t.Fatalf("RawPayload failed on parsed token: %v", err)
		}
	})
}
