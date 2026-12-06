package paserk

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	v4 "github.com/alexno10/pase2go/v4"
)

func loadVectorFile[T any](t *testing.T, name string) []T {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	var wrapper struct {
		Name  string `json:"name"`
		Tests []T    `json:"tests"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		t.Fatalf("unmarshal %s: %v", name, err)
	}
	if len(wrapper.Tests) == 0 {
		t.Fatalf("%s has zero tests", name)
	}
	return wrapper.Tests
}

type simpleVector struct {
	Name       string  `json:"name"`
	ExpectFail bool    `json:"expect-fail"`
	Key        *string `json:"key"`
	PublicKey  *string `json:"public-key"`
	Seed       *string `json:"seed"`
	PASERK     *string `json:"paserk"`
}

func TestOfficialK4LocalVectors(t *testing.T) {
	for _, tc := range loadVectorFile[simpleVector](t, "k4.local.json") {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.ExpectFail {
				if tc.PASERK != nil {
					if _, err := DecodeLocal(*tc.PASERK); err == nil {
						t.Fatalf("DecodeLocal(%q) unexpectedly succeeded", *tc.PASERK)
					}
				}
				return
			}
			keyBytes, err := hex.DecodeString(*tc.Key)
			if err != nil {
				t.Fatal(err)
			}
			key, err := v4.SymmetricKeyFromBytes(keyBytes)
			if err != nil {
				t.Fatal(err)
			}
			got, err := EncodeLocal(key)
			if err != nil {
				t.Fatal(err)
			}
			if got != *tc.PASERK {
				t.Fatalf("EncodeLocal = %q, want %q", got, *tc.PASERK)
			}
			decoded, err := DecodeLocal(*tc.PASERK)
			if err != nil {
				t.Fatal(err)
			}
			if !decoded.Equal(key) {
				t.Fatal("DecodeLocal key mismatch")
			}
		})
	}
}

func TestOfficialK4PublicVectors(t *testing.T) {
	for _, tc := range loadVectorFile[simpleVector](t, "k4.public.json") {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.ExpectFail {
				if tc.Key != nil {
					keyBytes, err := hex.DecodeString(*tc.Key)
					if err != nil {
						t.Fatal(err)
					}
					if pk, err := v4.PublicKeyFromBytes(keyBytes); err == nil {
						if _, err := EncodePublic(pk); err == nil {
							t.Fatal("EncodePublic unexpectedly succeeded for invalid key")
						}
					}
				}
				if tc.PASERK != nil {
					if _, err := DecodePublic(*tc.PASERK); err == nil {
						t.Fatal("DecodePublic unexpectedly succeeded")
					}
				}
				return
			}
			keyBytes, err := hex.DecodeString(*tc.Key)
			if err != nil {
				t.Fatal(err)
			}
			pk, err := v4.PublicKeyFromBytes(keyBytes)
			if err != nil {
				t.Fatal(err)
			}
			got, err := EncodePublic(pk)
			if err != nil {
				t.Fatal(err)
			}
			if got != *tc.PASERK {
				t.Fatalf("EncodePublic = %q, want %q", got, *tc.PASERK)
			}
			decoded, err := DecodePublic(*tc.PASERK)
			if err != nil {
				t.Fatal(err)
			}
			if !decoded.Equal(pk) {
				t.Fatal("DecodePublic key mismatch")
			}
		})
	}
}

func TestOfficialK4SecretVectors(t *testing.T) {
	for _, tc := range loadVectorFile[simpleVector](t, "k4.secret.json") {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.ExpectFail {
				if tc.Key != nil {
					keyBytes, err := hex.DecodeString(*tc.Key)
					if err != nil {
						t.Fatal(err)
					}
					if sk, err := v4.SecretKeyFromBytes(keyBytes); err == nil {
						if _, err := EncodeSecret(sk); err == nil {
							t.Fatal("EncodeSecret unexpectedly succeeded")
						}
					}
				}
				if tc.PASERK != nil {
					if _, err := DecodeSecret(*tc.PASERK); err == nil {
						t.Fatal("DecodeSecret unexpectedly succeeded")
					}
				}
				return
			}
			keyBytes, err := hex.DecodeString(*tc.Key)
			if err != nil {
				t.Fatal(err)
			}
			sk, err := v4.SecretKeyFromBytes(keyBytes)
			if err != nil {
				t.Fatal(err)
			}
			got, err := EncodeSecret(sk)
			if err != nil {
				t.Fatal(err)
			}
			if got != *tc.PASERK {
				t.Fatalf("EncodeSecret = %q, want %q", got, *tc.PASERK)
			}
			decoded, err := DecodeSecret(*tc.PASERK)
			if err != nil {
				t.Fatal(err)
			}
			if !decoded.Equal(sk) {
				t.Fatal("DecodeSecret key mismatch")
			}
		})
	}
}

func TestOfficialK4IDVectors(t *testing.T) {
	for _, tc := range loadVectorFile[simpleVector](t, "k4.lid.json") {
		t.Run(tc.Name, func(t *testing.T) {
			keyBytes, err := hex.DecodeString(*tc.Key)
			if err != nil {
				t.Fatal(err)
			}
			if tc.ExpectFail {
				if key, err := v4.SymmetricKeyFromBytes(keyBytes); err == nil {
					if _, err := LocalID(key); err == nil {
						t.Fatal("LocalID unexpectedly succeeded")
					}
				}
				return
			}
			key, err := v4.SymmetricKeyFromBytes(keyBytes)
			if err != nil {
				t.Fatal(err)
			}
			got, err := LocalID(key)
			if err != nil {
				t.Fatal(err)
			}
			if got != *tc.PASERK {
				t.Fatalf("LocalID = %q, want %q", got, *tc.PASERK)
			}
		})
	}

	for _, tc := range loadVectorFile[simpleVector](t, "k4.pid.json") {
		t.Run(tc.Name, func(t *testing.T) {
			keyBytes, err := hex.DecodeString(*tc.Key)
			if err != nil {
				t.Fatal(err)
			}
			if tc.ExpectFail {
				if pk, err := v4.PublicKeyFromBytes(keyBytes); err == nil {
					if _, err := PublicID(pk); err == nil {
						t.Fatal("PublicID unexpectedly succeeded")
					}
				}
				return
			}
			pk, err := v4.PublicKeyFromBytes(keyBytes)
			if err != nil {
				t.Fatal(err)
			}
			got, err := PublicID(pk)
			if err != nil {
				t.Fatal(err)
			}
			if got != *tc.PASERK {
				t.Fatalf("PublicID = %q, want %q", got, *tc.PASERK)
			}
		})
	}

	for _, tc := range loadVectorFile[simpleVector](t, "k4.sid.json") {
		t.Run(tc.Name, func(t *testing.T) {
			keyBytes, err := hex.DecodeString(*tc.Key)
			if err != nil {
				t.Fatal(err)
			}
			if tc.ExpectFail {
				if sk, err := v4.SecretKeyFromBytes(keyBytes); err == nil {
					if _, err := SecretID(sk); err == nil {
						t.Fatal("SecretID unexpectedly succeeded")
					}
				}
				return
			}
			sk, err := v4.SecretKeyFromBytes(keyBytes)
			if err != nil {
				t.Fatal(err)
			}
			got, err := SecretID(sk)
			if err != nil {
				t.Fatal(err)
			}
			if got != *tc.PASERK {
				t.Fatalf("SecretID = %q, want %q", got, *tc.PASERK)
			}
		})
	}
}

type wrapVector struct {
	Name        string  `json:"name"`
	ExpectFail  bool    `json:"expect-fail"`
	Unwrapped   *string `json:"unwrapped"`
	WrappingKey string  `json:"wrapping-key"`
	PASERK      string  `json:"paserk"`
}

func TestOfficialK4WrapPIEVectors(t *testing.T) {
	for _, tc := range loadVectorFile[wrapVector](t, "k4.local-wrap.pie.json") {
		t.Run(tc.Name, func(t *testing.T) {
			wkBytes, err := hex.DecodeString(tc.WrappingKey)
			if err != nil {
				t.Fatal(err)
			}
			wk, err := v4.SymmetricKeyFromBytes(wkBytes)
			if err != nil {
				t.Fatal(err)
			}
			if tc.ExpectFail {
				if _, err := UnwrapLocalPIE(tc.PASERK, wk); err == nil {
					t.Fatal("UnwrapLocalPIE unexpectedly succeeded")
				}
				return
			}

			wantBytes, err := hex.DecodeString(*tc.Unwrapped)
			if err != nil {
				t.Fatal(err)
			}
			wantKey, err := v4.SymmetricKeyFromBytes(wantBytes)
			if err != nil {
				t.Fatal(err)
			}

			got, err := UnwrapLocalPIE(tc.PASERK, wk)
			if err != nil {
				t.Fatalf("UnwrapLocalPIE: %v", err)
			}
			if !got.Equal(wantKey) {
				t.Fatal("UnwrapLocalPIE key mismatch")
			}

			wrapped, err := WrapLocalPIE(wantKey, wk)
			if err != nil {
				t.Fatalf("WrapLocalPIE: %v", err)
			}
			roundTrip, err := UnwrapLocalPIE(wrapped, wk)
			if err != nil || !roundTrip.Equal(wantKey) {
				t.Fatalf("WrapLocalPIE round-trip failed: %v", err)
			}
		})
	}

	for _, tc := range loadVectorFile[wrapVector](t, "k4.secret-wrap.pie.json") {
		t.Run(tc.Name, func(t *testing.T) {
			wkBytes, err := hex.DecodeString(tc.WrappingKey)
			if err != nil {
				t.Fatal(err)
			}
			wk, err := v4.SymmetricKeyFromBytes(wkBytes)
			if err != nil {
				t.Fatal(err)
			}
			if tc.ExpectFail {
				if _, err := UnwrapSecretPIE(tc.PASERK, wk); err == nil {
					t.Fatal("UnwrapSecretPIE unexpectedly succeeded")
				}
				return
			}

			wantBytes, err := hex.DecodeString(*tc.Unwrapped)
			if err != nil {
				t.Fatal(err)
			}
			wantKey, err := v4.SecretKeyFromBytes(wantBytes)
			if err != nil {
				t.Fatal(err)
			}

			got, err := UnwrapSecretPIE(tc.PASERK, wk)
			if err != nil {
				t.Fatalf("UnwrapSecretPIE: %v", err)
			}
			if !got.Equal(wantKey) {
				t.Fatal("UnwrapSecretPIE key mismatch")
			}

			wrapped, err := WrapSecretPIE(wantKey, wk)
			if err != nil {
				t.Fatalf("WrapSecretPIE: %v", err)
			}
			roundTrip, err := UnwrapSecretPIE(wrapped, wk)
			if err != nil || !roundTrip.Equal(wantKey) {
				t.Fatalf("WrapSecretPIE round-trip failed: %v", err)
			}
		})
	}
}

type pwVector struct {
	Name       string  `json:"name"`
	ExpectFail bool    `json:"expect-fail"`
	Unwrapped  *string `json:"unwrapped"`
	Password   string  `json:"password"`
	Options    struct {
		MemLimit uint64 `json:"memlimit"`
		OpsLimit uint32 `json:"opslimit"`
	} `json:"options"`
	PASERK string `json:"paserk"`
}

func TestOfficialK4PWVectors(t *testing.T) {
	for _, tc := range loadVectorFile[pwVector](t, "k4.local-pw.json") {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.ExpectFail {
				if _, err := UnwrapLocalPW(tc.PASERK, []byte(tc.Password)); err == nil {
					t.Fatal("UnwrapLocalPW unexpectedly succeeded")
				}
				return
			}

			wantBytes, err := hex.DecodeString(*tc.Unwrapped)
			if err != nil {
				t.Fatal(err)
			}
			wantKey, err := v4.SymmetricKeyFromBytes(wantBytes)
			if err != nil {
				t.Fatal(err)
			}

			got, err := UnwrapLocalPW(tc.PASERK, []byte(tc.Password))
			if err != nil {
				t.Fatalf("UnwrapLocalPW: %v", err)
			}
			if !got.Equal(wantKey) {
				t.Fatal("UnwrapLocalPW key mismatch")
			}

			opts := PasswordOptions{
				Memory:      tc.Options.MemLimit,
				Time:        tc.Options.OpsLimit,
				Parallelism: 1,
			}
			wrapped, err := WrapLocalPW(wantKey, []byte(tc.Password), opts)
			if err != nil {
				t.Fatalf("WrapLocalPW: %v", err)
			}
			roundTrip, err := UnwrapLocalPW(wrapped, []byte(tc.Password))
			if err != nil || !roundTrip.Equal(wantKey) {
				t.Fatalf("WrapLocalPW round-trip failed: %v", err)
			}
		})
	}

	for _, tc := range loadVectorFile[pwVector](t, "k4.secret-pw.json") {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.ExpectFail {
				if _, err := UnwrapSecretPW(tc.PASERK, []byte(tc.Password)); err == nil {
					t.Fatal("UnwrapSecretPW unexpectedly succeeded")
				}
				return
			}

			wantBytes, err := hex.DecodeString(*tc.Unwrapped)
			if err != nil {
				t.Fatal(err)
			}
			wantKey, err := v4.SecretKeyFromBytes(wantBytes)
			if err != nil {
				t.Fatal(err)
			}

			got, err := UnwrapSecretPW(tc.PASERK, []byte(tc.Password))
			if err != nil {
				t.Fatalf("UnwrapSecretPW: %v", err)
			}
			if !got.Equal(wantKey) {
				t.Fatal("UnwrapSecretPW key mismatch")
			}

			opts := PasswordOptions{
				Memory:      tc.Options.MemLimit,
				Time:        tc.Options.OpsLimit,
				Parallelism: 1,
			}
			wrapped, err := WrapSecretPW(wantKey, []byte(tc.Password), opts)
			if err != nil {
				t.Fatalf("WrapSecretPW: %v", err)
			}
			roundTrip, err := UnwrapSecretPW(wrapped, []byte(tc.Password))
			if err != nil || !roundTrip.Equal(wantKey) {
				t.Fatalf("WrapSecretPW round-trip failed: %v", err)
			}
		})
	}
}

type sealVector struct {
	Name             string  `json:"name"`
	ExpectFail       bool    `json:"expect-fail"`
	SealingSecretKey string  `json:"sealing-secret-key"`
	SealingPublicKey string  `json:"sealing-public-key"`
	Unsealed         *string `json:"unsealed"`
	PASERK           string  `json:"paserk"`
}

func TestOfficialK4SealVectors(t *testing.T) {
	for _, tc := range loadVectorFile[sealVector](t, "k4.seal.json") {
		t.Run(tc.Name, func(t *testing.T) {
			skBytes, err := hex.DecodeString(tc.SealingSecretKey)
			if err != nil {
				t.Fatal(err)
			}
			sk, err := v4.SecretKeyFromBytes(skBytes)
			if err != nil {
				t.Fatal(err)
			}
			pkBytes, err := hex.DecodeString(tc.SealingPublicKey)
			if err != nil {
				t.Fatal(err)
			}
			pk, err := v4.PublicKeyFromBytes(pkBytes)
			if err != nil {
				t.Fatal(err)
			}

			if tc.ExpectFail {
				if _, err := Unseal(tc.PASERK, sk); err == nil {
					t.Fatal("Unseal unexpectedly succeeded")
				}
				return
			}

			wantBytes, err := hex.DecodeString(*tc.Unsealed)
			if err != nil {
				t.Fatal(err)
			}
			wantKey, err := v4.SymmetricKeyFromBytes(wantBytes)
			if err != nil {
				t.Fatal(err)
			}

			got, err := Unseal(tc.PASERK, sk)
			if err != nil {
				t.Fatalf("Unseal: %v", err)
			}
			if !got.Equal(wantKey) {
				t.Fatal("Unseal key mismatch")
			}

			sealed, err := Seal(wantKey, pk)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			roundTrip, err := Unseal(sealed, sk)
			if err != nil || !roundTrip.Equal(wantKey) {
				t.Fatalf("Seal round-trip failed: %v", err)
			}
		})
	}
}
