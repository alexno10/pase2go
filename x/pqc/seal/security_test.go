//go:build go1.27

package seal

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
	v5 "github.com/alexno10/pase2go/x/pqc/v5"
	v6 "github.com/alexno10/pase2go/x/pqc/v6"
)

func TestSealCrossVersionKeySeparationAndEquality(t *testing.T) {
	for _, suite := range []Suite{SuiteX25519MLKEM768, SuiteMLKEM1024} {
		sk, err := GenerateKey(suite)
		if err != nil {
			t.Fatal(err)
		}
		pk := sk.Public()

		k4 := v4.NewSymmetricKey()
		k5 := v5.NewSymmetricKey()
		k6 := v6.NewSymmetricKey()

		s4, err := SealV4(k4, pk)
		if err != nil {
			t.Fatal(err)
		}
		s5, err := SealV5(k5, pk)
		if err != nil {
			t.Fatal(err)
		}
		s6, err := SealV6(k6, pk)
		if err != nil {
			t.Fatal(err)
		}

		// Cross-version unsealing MUST fail with ErrInvalidHeader
		if _, err := UnsealV5(s4, sk); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Fatalf("UnsealV5(SealV4) = %v, want ErrInvalidHeader", err)
		}
		if _, err := UnsealV6(s4, sk); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Fatalf("UnsealV6(SealV4) = %v, want ErrInvalidHeader", err)
		}
		if _, err := UnsealV4(s5, sk); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Fatalf("UnsealV4(SealV5) = %v, want ErrInvalidHeader", err)
		}
		if _, err := UnsealV6(s5, sk); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Fatalf("UnsealV6(SealV5) = %v, want ErrInvalidHeader", err)
		}
		if _, err := UnsealV4(s6, sk); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Fatalf("UnsealV4(SealV6) = %v, want ErrInvalidHeader", err)
		}
		if _, err := UnsealV5(s6, sk); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Fatalf("UnsealV5(SealV6) = %v, want ErrInvalidHeader", err)
		}
		if _, err := UnsealKeyBytes(s4, sk); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Fatalf("UnsealKeyBytes(SealV4) = %v, want ErrInvalidHeader", err)
		}

		// Equal() on SecretKey and PublicKey
		serSK, _ := EncodeSecret(sk)
		decSK, _ := DecodeSecret(serSK)
		if !sk.Equal(decSK) {
			t.Fatal("SecretKey.Equal returned false for identical decoded key")
		}
		if !pk.Equal(decSK.Public()) {
			t.Fatal("PublicKey.Equal returned false for identical decoded key")
		}
		otherSK, _ := GenerateKey(suite)
		if sk.Equal(otherSK) || pk.Equal(otherSK.Public()) {
			t.Fatal("distinct keys reported equal")
		}

		// Redacted formatting on SecretKey
		for _, s := range []string{fmt.Sprint(sk), fmt.Sprintf("%#v", sk)} {
			if !strings.Contains(s, "REDACTED") {
				t.Fatalf("seal SecretKey not redacted: %q", s)
			}
		}
	}
}
