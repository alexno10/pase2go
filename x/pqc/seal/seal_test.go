//go:build go1.27

package seal

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
	v5 "github.com/alexno10/pase2go/x/pqc/v5"
	v6 "github.com/alexno10/pase2go/x/pqc/v6"
)

func TestSealSuitesAndTypedKeys(t *testing.T) {
	suites := []struct {
		name         string
		suite        Suite
		sealV4Prefix string
		pidPrefix    string
	}{
		{
			name:         "X25519+ML-KEM-768",
			suite:        SuiteX25519MLKEM768,
			sealV4Prefix: X25519MLKEM768SealV4Header,
			pidPrefix:    X25519MLKEM768PIDHeader,
		},
		{
			name:         "ML-KEM-1024",
			suite:        SuiteMLKEM1024,
			sealV4Prefix: MLKEM1024SealV4Header,
			pidPrefix:    MLKEM1024PIDHeader,
		},
	}

	for _, sc := range suites {
		t.Run(sc.name, func(t *testing.T) {
			sk, err := GenerateKey(sc.suite)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			pk := sk.Public()
			if sk.Suite() != sc.suite || pk.Suite() != sc.suite {
				t.Fatal("suite getter mismatch")
			}

			// Serialize & deserialize public and secret keys
			serPK, err := EncodePublic(pk)
			if err != nil {
				t.Fatal(err)
			}
			decPK, err := DecodePublic(serPK)
			if err != nil || !bytes.Equal(decPK.ExportBytes(), pk.ExportBytes()) {
				t.Fatalf("DecodePublic mismatch: %v", err)
			}

			serSK, err := EncodeSecret(sk)
			if err != nil {
				t.Fatal(err)
			}
			decSK, err := DecodeSecret(serSK)
			if err != nil {
				t.Fatalf("DecodeSecret mismatch: %v", err)
			}
			expSK1, err := sk.ExportBytes()
			if err != nil {
				t.Fatal(err)
			}
			expSK2, err := decSK.ExportBytes()
			if err != nil || !bytes.Equal(expSK1, expSK2) {
				t.Fatalf("ExportBytes mismatch: %v", err)
			}

			pid, err := PublicID(pk)
			if err != nil || !strings.HasPrefix(pid, sc.pidPrefix) || len(pid) != len(sc.pidPrefix)+44 {
				t.Fatalf("unexpected PublicID: %q, %v", pid, err)
			}

			// v4.SymmetricKey seal/unseal
			k4 := v4.NewSymmetricKey()
			s4, err := SealV4(k4, decPK)
			if err != nil || !strings.HasPrefix(s4, sc.sealV4Prefix) {
				t.Fatalf("SealV4: %q, %v", s4, err)
			}
			u4, err := UnsealV4(s4, decSK)
			if err != nil || !u4.Equal(k4) {
				t.Fatalf("UnsealV4 mismatch: %v", err)
			}

			// v5.SymmetricKey seal/unseal
			k5 := v5.NewSymmetricKey()
			s5, err := SealV5(k5, decPK)
			if err != nil {
				t.Fatalf("SealV5: %v", err)
			}
			u5, err := UnsealV5(s5, decSK)
			if err != nil || !u5.Equal(k5) {
				t.Fatalf("UnsealV5 mismatch: %v", err)
			}

			// v6.SymmetricKey seal/unseal
			k6 := v6.NewSymmetricKey()
			s6, err := SealV6(k6, decPK)
			if err != nil {
				t.Fatalf("SealV6: %v", err)
			}
			u6, err := UnsealV6(s6, decSK)
			if err != nil || !u6.Equal(k6) {
				t.Fatalf("UnsealV6 mismatch: %v", err)
			}

			// Wrong recipient key must fail with ErrInvalidMAC
			otherSK, _ := GenerateKey(sc.suite)
			if _, err := UnsealV4(s4, otherSK); !errors.Is(err, errs.ErrInvalidMAC) {
				t.Fatalf("wrong key unseal = %v, want ErrInvalidMAC", err)
			}

			// Tampered ciphertext must fail with ErrInvalidMAC
			rawCT, _ := decodePayload(s4, sc.sealV4Prefix)
			rawCT[len(rawCT)-1] ^= 0x01
			tampered := sc.sealV4Prefix + encoding.Encode(rawCT)
			if _, err := UnsealV4(tampered, decSK); !errors.Is(err, errs.ErrInvalidMAC) {
				t.Fatalf("tampered unseal = %v, want ErrInvalidMAC", err)
			}
		})
	}
}

func TestSealCrossSuiteAndValidationErrors(t *testing.T) {
	skHybrid, err := GenerateKey(SuiteX25519MLKEM768)
	if err != nil {
		t.Fatal(err)
	}
	skML1024, err := GenerateKey(SuiteMLKEM1024)
	if err != nil {
		t.Fatal(err)
	}

	k4 := v4.NewSymmetricKey()
	sealedHybrid, err := SealV4(k4, skHybrid.Public())
	if err != nil {
		t.Fatal(err)
	}

	// Cross-suite unseal must fail with ErrInvalidHeader
	if _, err := UnsealV4(sealedHybrid, skML1024); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("cross-suite unseal = %v, want ErrInvalidHeader", err)
	}

	// Invalid key length / unsupported suite / nil keys
	if _, err := SealKeyBytes([]byte("short"), skHybrid.Public()); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short key SealKeyBytes = %v", err)
	}
	if _, err := GenerateKey(Suite(99)); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("unsupported suite GenerateKey = %v", err)
	}
	if _, err := PublicKeyFromBytes(SuiteMLKEM1024, []byte("short")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short pk = %v", err)
	}
	if _, err := SecretKeyFromBytes(SuiteMLKEM1024, []byte("short")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short sk = %v", err)
	}

	skHybrid.Clear()
	if skHybrid.Public() != nil || skHybrid.Suite() != 0 {
		t.Fatal("cleared SecretKey should reset public and suite")
	}
	if _, err := UnsealV4(sealedHybrid, skHybrid); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("cleared sk UnsealV4 = %v", err)
	}
	var nilPK *PublicKey
	if _, err := SealV4(k4, nilPK); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("nil pk SealV4 = %v", err)
	}
	if _, err := DecodePublic("xpqc.seal-pk.unknown.abc"); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("unknown DecodePublic = %v", err)
	}
	if _, err := DecodeSecret("xpqc.seal-sk.unknown.abc"); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("unknown DecodeSecret = %v", err)
	}
}
