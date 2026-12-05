//go:build go1.27

package seal

import "testing"

func FuzzSealUnseal(f *testing.F) {
	skHybrid, _ := GenerateKey(SuiteX25519MLKEM768)
	skML1024, _ := GenerateKey(SuiteMLKEM1024)

	rawKey := make([]byte, SymmetricKeySize)
	for i := range rawKey {
		rawKey[i] = byte(i + 7)
	}
	sHybrid, _ := SealKeyBytes(rawKey, skHybrid.Public())
	sML1024, _ := SealKeyBytes(rawKey, skML1024.Public())

	f.Add(sHybrid)
	f.Add(sML1024)
	f.Add(X25519MLKEM768SealHeader)
	f.Add(MLKEM1024SealHeader + "AAAA")
	f.Add("k4.seal.AAAA")

	f.Fuzz(func(t *testing.T, input string) {
		_, _ = UnsealKeyBytes(input, skHybrid)
		_, _ = UnsealKeyBytes(input, skML1024)
		_, _ = DecodePublic(input)
		_, _ = DecodeSecret(input)
	})
}
