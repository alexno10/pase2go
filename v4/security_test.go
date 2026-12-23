package v4

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/alexno10/pase2go/internal/errs"
)

func TestClearedKeysAreUnusableIncludingCopies(t *testing.T) {
	sym1 := NewSymmetricKey()
	sym1Copy := sym1
	sym2 := NewSymmetricKey()

	tok, err := sym1.Encrypt([]byte(`{"sub":"alice"}`), nil, nil)
	if err != nil {
		t.Fatalf("Encrypt before Clear: %v", err)
	}

	sym1.Clear()
	sym2.Clear()

	if sym1.ExportBytes() != nil {
		t.Fatal("cleared SymmetricKey.ExportBytes() must return nil")
	}
	if sym1Copy.ExportBytes() != nil {
		t.Fatal("copied SymmetricKey.ExportBytes() after Clear() must return nil")
	}
	if sym1.Equal(sym2) {
		t.Fatal("two cleared SymmetricKeys must not be equal")
	}
	if _, err := sym1.Encrypt([]byte("msg"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("cleared SymmetricKey.Encrypt = %v, want ErrInvalidKey", err)
	}
	if _, err := sym1Copy.Encrypt([]byte("msg"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("copied SymmetricKey.Encrypt after Clear = %v, want ErrInvalidKey", err)
	}
	if _, _, err := sym1.Decrypt(tok, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("cleared SymmetricKey.Decrypt = %v, want ErrInvalidKey", err)
	}

	sk1 := NewAsymmetricSecretKey()
	sk1Copy := sk1
	sk2 := NewAsymmetricSecretKey()
	sk1.Clear()
	sk2.Clear()

	if sk1.ExportBytes() != nil || sk1.Seed() != nil || sk1.Public().ExportBytes() != nil {
		t.Fatal("cleared SecretKey must return nil ExportBytes/Seed and zero PublicKey")
	}
	if sk1Copy.ExportBytes() != nil {
		t.Fatal("copied SecretKey after Clear() must return nil ExportBytes")
	}
	if sk1.Equal(sk2) {
		t.Fatal("two cleared SecretKeys must not be equal")
	}
	if _, err := sk1.Sign([]byte("msg"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("cleared SecretKey.Sign = %v, want ErrInvalidKey", err)
	}
	if _, err := sk1Copy.Sign([]byte("msg"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("copied SecretKey.Sign after Clear = %v, want ErrInvalidKey", err)
	}
	if _, err := sk1.ExportPEM(); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("cleared SecretKey.ExportPEM = %v, want ErrInvalidKey", err)
	}
}

func TestConcurrentClearIsRaceFree(t *testing.T) {
	sym := NewSymmetricKey()
	sk := NewAsymmetricSecretKey()

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_, _ = sym.Encrypt([]byte("payload"), nil, nil)
		}
	}()
	go func() {
		defer wg.Done()
		sym.Clear()
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_, _ = sk.Sign([]byte("payload"), nil, nil)
		}
	}()
	go func() {
		defer wg.Done()
		sk.Clear()
	}()
	wg.Wait()
}

func TestSecretKeyRedactionInFormatting(t *testing.T) {
	sym := NewSymmetricKey()
	sk := NewAsymmetricSecretKey()

	for _, s := range []string{
		fmt.Sprint(sym),
		fmt.Sprintf("%+v", sym),
		fmt.Sprintf("%#v", sym),
		fmt.Sprint(sk),
		fmt.Sprintf("%+v", sk),
		fmt.Sprintf("%#v", sk),
	} {
		if !strings.Contains(s, "REDACTED") {
			t.Fatalf("formatted secret key not redacted: %q", s)
		}
	}
}

func TestPEMRejectsWrongBlockTypeAndTrailingData(t *testing.T) {
	sk := NewAsymmetricSecretKey()
	pk := sk.Public()

	skPEM, err := sk.ExportPEM()
	if err != nil {
		t.Fatal(err)
	}
	pkPEM, err := pk.ExportPEM()
	if err != nil {
		t.Fatal(err)
	}

	// Wrong PEM block type
	block, _ := pem.Decode(skPEM)
	wrongTypeSK := pem.EncodeToMemory(&pem.Block{Type: "ED25519 PRIVATE KEY", Bytes: block.Bytes})
	if _, err := SecretKeyFromPEM(wrongTypeSK); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("wrong private PEM type = %v, want ErrInvalidKey", err)
	}
	pubBlock, _ := pem.Decode(pkPEM)
	wrongTypePK := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: pubBlock.Bytes})
	if _, err := PublicKeyFromPEM(wrongTypePK); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("wrong public PEM type = %v, want ErrInvalidKey", err)
	}

	// Trailing garbage
	if _, err := SecretKeyFromPEM(append(bytes.Clone(skPEM), []byte("EXTRA")...)); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("trailing data in private PEM should fail")
	}
	if _, err := PublicKeyFromPEM(append(bytes.Clone(pkPEM), []byte("EXTRA")...)); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("trailing data in public PEM should fail")
	}
}

func TestExpectedFooterAndPayloadCapacityIsolation(t *testing.T) {
	sym := NewSymmetricKey()
	sk := NewAsymmetricSecretKey()
	pk := sk.Public()
	payload := []byte(`{"sub":"bob"}`)
	footer := []byte(`{"kid":"k4.pid.123"}`)
	implicit := []byte("ctx")

	locTok, err := Encrypt(sym, payload, footer, implicit)
	if err != nil {
		t.Fatal(err)
	}
	gotPayload, gotFooter, err := DecryptWithExpectedFooter(sym, locTok, footer, implicit)
	if err != nil || !bytes.Equal(gotPayload, payload) || !bytes.Equal(gotFooter, footer) {
		t.Fatalf("DecryptWithExpectedFooter match failed: %q, %q, %v", gotPayload, gotFooter, err)
	}
	if cap(gotPayload) != len(gotPayload) {
		t.Fatalf("Decrypt payload capacity leak: cap=%d, len=%d", cap(gotPayload), len(gotPayload))
	}
	if _, _, err := DecryptWithExpectedFooter(sym, locTok, []byte("wrong"), implicit); !errors.Is(err, errs.ErrInvalidToken) {
		t.Fatalf("DecryptWithExpectedFooter mismatch = %v, want ErrInvalidToken", err)
	}

	pubTok, err := Sign(sk, payload, footer, implicit)
	if err != nil {
		t.Fatal(err)
	}
	gotPubPayload, gotPubFooter, err := VerifyWithExpectedFooter(pk, pubTok, footer, implicit)
	if err != nil || !bytes.Equal(gotPubPayload, payload) || !bytes.Equal(gotPubFooter, footer) {
		t.Fatalf("VerifyWithExpectedFooter match failed: %q, %q, %v", gotPubPayload, gotPubFooter, err)
	}
	if cap(gotPubPayload) != len(gotPubPayload) {
		t.Fatalf("Verify payload capacity leak: cap=%d, len=%d", cap(gotPubPayload), len(gotPubPayload))
	}
	if _, _, err := VerifyWithExpectedFooter(pk, pubTok, []byte("wrong"), implicit); !errors.Is(err, errs.ErrInvalidToken) {
		t.Fatalf("VerifyWithExpectedFooter mismatch = %v, want ErrInvalidToken", err)
	}
}

type badSigSigner struct{ pub ed25519.PublicKey }

func (b badSigSigner) Public() crypto.PublicKey { return b.pub }
func (b badSigSigner) Sign(_ io.Reader, _ []byte, _ crypto.SignerOpts) ([]byte, error) {
	return []byte("short"), nil
}

func TestCryptoSignerAdapter(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(edPriv)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	payload := []byte(`{"sub":"kms-user"}`)
	footer := []byte(`{"kid":"hsm-1"}`)
	implicit := []byte("tenant=prod")

	tok, err := signer.Sign(payload, footer, implicit)
	if err != nil {
		t.Fatalf("Signer.Sign: %v", err)
	}
	gotPayload, gotFooter, err := Verify(signer.Public(), tok, implicit)
	if err != nil || !bytes.Equal(gotPayload, payload) || !bytes.Equal(gotFooter, footer) {
		t.Fatalf("Verify(Signer) = %q, %q, %v", gotPayload, gotFooter, err)
	}

	// Nil and non-Ed25519 signers must be rejected
	if _, err := NewSigner(nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("NewSigner(nil) = %v, want ErrInvalidKey", err)
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := NewSigner(ecKey); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("NewSigner(ecdsa) = %v, want ErrInvalidKey", err)
	}

	// Bad signature length returned by external signer must be rejected
	bad, err := NewSigner(badSigSigner{pub: edPriv.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Sign(payload, nil, nil); err == nil {
		t.Fatal("expected error for invalid signature length from external signer")
	}
}
