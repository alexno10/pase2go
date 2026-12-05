//go:build go1.27

package hybrid

import "testing"

func FuzzHybridVerify(f *testing.F) {
	seed := make([]byte, SeedSize)
	for i := range seed {
		seed[i] = byte(i + 0x10)
	}
	sk, _ := SecretKeyFromSeed(seed)
	pk := sk.Public()
	valid, _ := sk.Sign([]byte(`{"sub":"fuzz"}`), []byte("f"), []byte("i"))

	f.Add(valid, []byte("i"))
	f.Add(Header, []byte(nil))
	f.Add(Header+"AAAA", []byte(nil))
	f.Add(Header+"abc==.def", []byte(nil))
	f.Add("v4.public.AAAA", []byte(nil))

	f.Fuzz(func(t *testing.T, token string, implicit []byte) {
		_, _, _ = pk.Verify(token, implicit)
	})
}
