//go:build go1.27

package v6

import "testing"

func fuzzV6Keys() (SymmetricKey, SecretKey) {
	symRaw := make([]byte, SymmetricKeySize)
	seed := make([]byte, SeedSize)
	for i := range symRaw {
		symRaw[i] = byte(i + 2)
		seed[i] = byte(i + 0x60)
	}
	sym, _ := SymmetricKeyFromBytes(symRaw)
	sk, _ := SecretKeyFromSeed(seed)
	return sym, sk
}

func FuzzV6LocalDecrypt(f *testing.F) {
	sym, _ := fuzzV6Keys()
	valid, _ := Encrypt(sym, []byte(`{"sub":"fuzz"}`), []byte("f"), []byte("i"))

	f.Add(valid, []byte("i"))
	f.Add("v6.local.", []byte(nil))
	f.Add("v6.local.AAAA", []byte(nil))
	f.Add("v6.local.abc==.def", []byte(nil))
	f.Add("v4.local.AAAA", []byte(nil))

	f.Fuzz(func(t *testing.T, token string, implicit []byte) {
		_, _, _ = Decrypt(sym, token, implicit)
	})
}

func FuzzV6PublicVerify(f *testing.F) {
	_, sk := fuzzV6Keys()
	pk := sk.Public()
	valid, _ := Sign(sk, []byte(`{"sub":"fuzz"}`), []byte("f"), []byte("i"))

	f.Add(valid, []byte("i"))
	f.Add("v6.public.", []byte(nil))
	f.Add("v6.public.AAAA", []byte(nil))
	f.Add("v6.public.abc.def.ghi", []byte(nil))
	f.Add("v5.public.AAAA", []byte(nil))

	f.Fuzz(func(t *testing.T, token string, implicit []byte) {
		_, _, _ = Verify(pk, token, implicit)
	})
}
