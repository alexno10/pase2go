package v4

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/alexno10/pase2go/internal/errs"
)

func TestKeyLifecycleAndValidation(t *testing.T) {
	sym := NewSymmetricKey()
	rawSym := sym.ExportBytes()
	if len(rawSym) != SymmetricKeySize {
		t.Fatalf("len(rawSym) = %d", len(rawSym))
	}
	rawSym[0] ^= 0xff // mutating exported copy must not alter key
	sym2, err := SymmetricKeyFromBytes(sym.ExportBytes())
	if err != nil || !sym.Equal(sym2) {
		t.Fatalf("SymmetricKey copy mismatch: %v", err)
	}
	if sym.Equal(NewSymmetricKey()) {
		t.Fatal("two random symmetric keys should not be equal")
	}
	sym2.Clear()
	if sym2.Equal(sym) {
		t.Fatal("cleared key should not equal original")
	}
	if !sym2.state.cleared {
		t.Fatal("cleared symmetric key should mark state.cleared")
	}
	for _, b := range sym2.state.material {
		if b != 0 {
			t.Fatalf("cleared symmetric key byte != 0: %d", b)
		}
	}

	if _, err := SymmetricKeyFromBytes([]byte("short")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey, got %v", err)
	}

	sk := NewAsymmetricSecretKey()
	pk := sk.Public()
	if len(sk.Seed()) != SeedSize || len(sk.ExportBytes()) != SecretKeySize || len(pk.ExportBytes()) != PublicKeySize {
		t.Fatal("unexpected asymmetric key lengths")
	}

	// Corrupted public half in 64-byte secret key must be rejected.
	badSK := sk.ExportBytes()
	badSK[SecretKeySize-1] ^= 0x01
	if _, err := SecretKeyFromBytes(badSK); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("corrupted secret key half should fail with ErrInvalidKey, got %v", err)
	}
	if _, err := SecretKeyFromBytes([]byte("short")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short secret key should fail with ErrInvalidKey, got %v", err)
	}
	if _, err := SecretKeyFromSeed([]byte("short")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short seed should fail with ErrInvalidKey, got %v", err)
	}
	if _, err := PublicKeyFromBytes([]byte("short")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short public key should fail with ErrInvalidKey, got %v", err)
	}

	skPEM, err := sk.ExportPEM()
	if err != nil {
		t.Fatalf("sk.ExportPEM: %v", err)
	}
	skFromPEM, err := SecretKeyFromPEM(skPEM)
	if err != nil || !skFromPEM.Equal(sk) {
		t.Fatalf("SecretKeyFromPEM mismatch: %v", err)
	}

	pkPEM, err := pk.ExportPEM()
	if err != nil {
		t.Fatalf("pk.ExportPEM: %v", err)
	}
	pkFromPEM, err := PublicKeyFromPEM(pkPEM)
	if err != nil || !pkFromPEM.Equal(pk) {
		t.Fatalf("PublicKeyFromPEM mismatch: %v", err)
	}

	skCopy, _ := SecretKeyFromBytes(sk.ExportBytes())
	skCopy.Clear()
	if skCopy.Equal(sk) {
		t.Fatal("cleared secret key should not equal original")
	}
	if skCopy.Public().Equal(pk) {
		t.Fatal("cleared secret key should have zeroed public key")
	}
}

func TestUninitializedAndInvalidPEMErrors(t *testing.T) {
	var zeroSym SymmetricKey
	var zeroSK SecretKey
	var zeroPK PublicKey

	if _, err := zeroSym.Encrypt([]byte("hi"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("zeroSym.Encrypt = %v", err)
	}
	if _, _, err := zeroSym.Decrypt("v4.local.abc", nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("zeroSym.Decrypt = %v", err)
	}
	if _, err := zeroSK.Sign([]byte("hi"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("zeroSK.Sign = %v", err)
	}
	if _, _, err := zeroPK.Verify("v4.public.abc", nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("zeroPK.Verify = %v", err)
	}
	if _, err := zeroSK.ExportPEM(); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("zeroSK.ExportPEM = %v", err)
	}
	if _, err := zeroPK.ExportPEM(); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("zeroPK.ExportPEM = %v", err)
	}
	if zeroSym.ExportBytes() != nil || zeroSK.ExportBytes() != nil || zeroSK.Seed() != nil || zeroPK.ExportBytes() != nil {
		t.Fatal("zero keys should return nil ExportBytes/Seed")
	}
	if !zeroSK.Public().Equal(PublicKey{}) && len(zeroSK.Public().ExportBytes()) != 0 {
		t.Fatal("zero SecretKey.Public() should be uninitialized")
	}

	// Non-Ed25519 PEM (ECDSA P-256) must be rejected.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPrivDER, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	ecPrivPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPrivDER})
	if _, err := SecretKeyFromPEM(ecPrivPEM); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("non-Ed25519 private PEM should return ErrInvalidKey, got %v", err)
	}
	ecPubDER, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	ecPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecPubDER})
	if _, err := PublicKeyFromPEM(ecPubPEM); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("non-Ed25519 public PEM should return ErrInvalidKey, got %v", err)
	}
	if _, err := SecretKeyFromPEM([]byte("garbage")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("garbage private PEM = %v", err)
	}
	if _, err := PublicKeyFromPEM([]byte("garbage")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("garbage public PEM = %v", err)
	}
}

func TestTamperingAndMalformedTokens(t *testing.T) {
	sym := NewSymmetricKey()
	payload := []byte(`{"sub":"alice"}`)
	footer := []byte(`{"kid":"k1"}`)
	implicit := []byte("implicit")

	localTok, err := sym.Encrypt(payload, footer, implicit)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Wrong implicit
	if _, _, err := sym.Decrypt(localTok, []byte("wrong")); !errors.Is(err, errs.ErrInvalidMAC) {
		t.Fatalf("Decrypt wrong implicit = %v, want ErrInvalidMAC", err)
	}
	// Wrong key
	if _, _, err := NewSymmetricKey().Decrypt(localTok, implicit); !errors.Is(err, errs.ErrInvalidMAC) {
		t.Fatalf("Decrypt wrong key = %v, want ErrInvalidMAC", err)
	}
	// Tamper body char
	parts := strings.Split(localTok, ".")
	bodyRunes := []byte(parts[2])
	if bodyRunes[len(bodyRunes)-2] == 'A' {
		bodyRunes[len(bodyRunes)-2] = 'B'
	} else {
		bodyRunes[len(bodyRunes)-2] = 'A'
	}
	tampered := parts[0] + "." + parts[1] + "." + string(bodyRunes) + "." + parts[3]
	if _, _, err := sym.Decrypt(tampered, implicit); !errors.Is(err, errs.ErrInvalidMAC) {
		t.Fatalf("Decrypt tampered MAC = %v, want ErrInvalidMAC", err)
	}

	// Trailing dot, empty body, extra dot, truncated body
	for _, bad := range []string{
		"v4.local.",
		"v4.local.abc.",
		"v4.local.abc.def.ghi",
		"v4.local.AAAA",
		"v4.public.",
		"v4.public.AAAA",
	} {
		if strings.HasPrefix(bad, "v4.local.") {
			if _, _, err := sym.Decrypt(bad, nil); !errors.Is(err, errs.ErrInvalidToken) {
				t.Fatalf("Decrypt(%q) = %v, want ErrInvalidToken", bad, err)
			}
		} else {
			if _, _, err := NewAsymmetricSecretKey().Public().Verify(bad, nil); !errors.Is(err, errs.ErrInvalidToken) {
				t.Fatalf("Verify(%q) = %v, want ErrInvalidToken", bad, err)
			}
		}
	}

	// Empty payload encryption & signing should work cleanly per PASETO spec.
	emptyLocal, err := Encrypt(sym, nil, nil, nil)
	if err != nil {
		t.Fatalf("Encrypt empty payload: %v", err)
	}
	decEmpty, decFooter, err := Decrypt(sym, emptyLocal, nil)
	if err != nil || len(decEmpty) != 0 || len(decFooter) != 0 {
		t.Fatalf("Decrypt empty payload: %q, %q, %v", decEmpty, decFooter, err)
	}

	sk := NewAsymmetricSecretKey()
	pk := sk.Public()
	pubTok, err := Sign(sk, payload, footer, implicit)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, _, err := Verify(pk, pubTok, []byte("wrong")); !errors.Is(err, errs.ErrInvalidSignature) {
		t.Fatalf("Verify wrong implicit = %v, want ErrInvalidSignature", err)
	}
	if _, _, err := Verify(NewAsymmetricSecretKey().Public(), pubTok, implicit); !errors.Is(err, errs.ErrInvalidSignature) {
		t.Fatalf("Verify wrong key = %v, want ErrInvalidSignature", err)
	}

	// Header mismatch
	if _, _, err := Verify(pk, localTok, implicit); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("Verify local token = %v, want ErrInvalidHeader", err)
	}
	if _, _, err := Decrypt(sym, pubTok, implicit); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("Decrypt public token = %v, want ErrInvalidHeader", err)
	}
}
