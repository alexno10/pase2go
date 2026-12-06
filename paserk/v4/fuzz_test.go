package paserk

import (
	"testing"

	v4 "github.com/alexno10/pase2go/v4"
)

func FuzzPASERKDecode(f *testing.F) {
	symBytes := make([]byte, v4.SymmetricKeySize)
	wkBytes := make([]byte, v4.SymmetricKeySize)
	seedBytes := make([]byte, v4.SeedSize)
	for i := range symBytes {
		symBytes[i] = byte(i + 1)
		wkBytes[i] = byte(i + 0x40)
		seedBytes[i] = byte(i + 0x80)
	}
	sym, _ := v4.SymmetricKeyFromBytes(symBytes)
	wk, _ := v4.SymmetricKeyFromBytes(wkBytes)
	sk, _ := v4.SecretKeyFromSeed(seedBytes)
	pk := sk.Public()

	fastOpts := PasswordOptions{Memory: 64 * 1024, Time: 1, Parallelism: 1}
	pw := []byte("fuzz-password")

	sLocal, _ := EncodeLocal(sym)
	sPublic, _ := EncodePublic(pk)
	sSecret, _ := EncodeSecret(sk)
	sLID, _ := LocalID(sym)
	sPID, _ := PublicID(pk)
	sSID, _ := SecretID(sk)
	sWrapLocal, _ := WrapLocalPIE(sym, wk)
	sWrapSecret, _ := WrapSecretPIE(sk, wk)
	sPWLocal, _ := WrapLocalPW(sym, pw, fastOpts)
	sPWSecret, _ := WrapSecretPW(sk, pw, fastOpts)
	sSeal, _ := Seal(sym, pk)

	for _, seed := range []string{
		sLocal,
		sPublic,
		sSecret,
		sLID,
		sPID,
		sSID,
		sWrapLocal,
		sWrapSecret,
		sPWLocal,
		sPWSecret,
		sSeal,
		"k4.local.",
		"k4.local.AAAA=",
		"k4.public.Qh",
		"k4.secret.AAAA.BBBB",
		"k3.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"k4.local-wrap.pie.AAAA",
		"k4.secret-wrap.pie.AAAA",
		"k4.local-pw.AAAA",
		"k4.secret-pw.AAAA",
		"k4.seal.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"",
	} {
		f.Add(seed, pw)
	}

	limits := PasswordLimits{MaxMemory: 128 * 1024, MaxTime: 2}

	f.Fuzz(func(t *testing.T, input string, password []byte) {
		_, _ = DecodeLocal(input)
		_, _ = DecodePublic(input)
		_, _ = DecodeSecret(input)
		_, _ = LocalIDFromPASERK(input)
		_, _ = PublicIDFromPASERK(input)
		_, _ = SecretIDFromPASERK(input)
		_, _ = UnwrapLocalPIE(input, wk)
		_, _ = UnwrapSecretPIE(input, wk)
		_, _ = UnwrapLocalPWWithLimits(input, password, limits)
		_, _ = UnwrapSecretPWWithLimits(input, password, limits)
		_, _ = Unseal(input, sk)
	})
}
