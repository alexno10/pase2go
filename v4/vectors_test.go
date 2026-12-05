package v4

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type v4VectorFile struct {
	Name  string     `json:"name"`
	Tests []v4Vector `json:"tests"`
}

type v4Vector struct {
	Name              string  `json:"name"`
	ExpectFail        bool    `json:"expect-fail"`
	Key               string  `json:"key"`
	Nonce             string  `json:"nonce"`
	PublicKey         string  `json:"public-key"`
	SecretKey         string  `json:"secret-key"`
	SecretKeySeed     string  `json:"secret-key-seed"`
	SecretKeyPEM      string  `json:"secret-key-pem"`
	PublicKeyPEM      string  `json:"public-key-pem"`
	Token             string  `json:"token"`
	Payload           *string `json:"payload"`
	Footer            string  `json:"footer"`
	ImplicitAssertion string  `json:"implicit-assertion"`
}

func TestOfficialV4Vectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "v4.json"))
	if err != nil {
		t.Fatalf("read v4.json: %v", err)
	}
	var file v4VectorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("unmarshal v4.json: %v", err)
	}
	if len(file.Tests) == 0 {
		t.Fatal("v4.json contains zero test vectors")
	}

	for _, tc := range file.Tests {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.ExpectFail {
				runFailVector(t, tc)
				return
			}
			if tc.Key != "" {
				runLocalPassVector(t, tc)
				return
			}
			if tc.SecretKey != "" && tc.PublicKey != "" {
				runPublicPassVector(t, tc)
				return
			}
			t.Fatalf("unrecognized vector structure: %+v", tc)
		})
	}
}

func runLocalPassVector(t *testing.T, tc v4Vector) {
	t.Helper()
	keyBytes, err := hex.DecodeString(tc.Key)
	if err != nil {
		t.Fatalf("decode key hex: %v", err)
	}
	nonceBytes, err := hex.DecodeString(tc.Nonce)
	if err != nil {
		t.Fatalf("decode nonce hex: %v", err)
	}
	key, err := SymmetricKeyFromBytes(keyBytes)
	if err != nil {
		t.Fatalf("SymmetricKeyFromBytes: %v", err)
	}
	if tc.Payload == nil {
		t.Fatal("expected non-nil payload")
	}

	gotToken, err := encryptWithNonce(key, []byte(*tc.Payload), []byte(tc.Footer), []byte(tc.ImplicitAssertion), nonceBytes)
	if err != nil {
		t.Fatalf("encryptWithNonce: %v", err)
	}
	if gotToken != tc.Token {
		t.Fatalf("token mismatch:\ngot:  %s\nwant: %s", gotToken, tc.Token)
	}

	gotPayload, gotFooter, err := Decrypt(key, tc.Token, []byte(tc.ImplicitAssertion))
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(gotPayload) != *tc.Payload {
		t.Fatalf("payload mismatch: got %q, want %q", gotPayload, *tc.Payload)
	}
	if string(gotFooter) != tc.Footer {
		t.Fatalf("footer mismatch: got %q, want %q", gotFooter, tc.Footer)
	}
}

func runPublicPassVector(t *testing.T, tc v4Vector) {
	t.Helper()
	skBytes, err := hex.DecodeString(tc.SecretKey)
	if err != nil {
		t.Fatalf("decode secret-key hex: %v", err)
	}
	seedBytes, err := hex.DecodeString(tc.SecretKeySeed)
	if err != nil {
		t.Fatalf("decode secret-key-seed hex: %v", err)
	}
	pkBytes, err := hex.DecodeString(tc.PublicKey)
	if err != nil {
		t.Fatalf("decode public-key hex: %v", err)
	}

	sk, err := SecretKeyFromBytes(skBytes)
	if err != nil {
		t.Fatalf("SecretKeyFromBytes: %v", err)
	}
	skFromSeed, err := SecretKeyFromSeed(seedBytes)
	if err != nil {
		t.Fatalf("SecretKeyFromSeed: %v", err)
	}
	if !sk.Equal(skFromSeed) {
		t.Fatal("SecretKeyFromBytes and SecretKeyFromSeed disagree")
	}
	pk, err := PublicKeyFromBytes(pkBytes)
	if err != nil {
		t.Fatalf("PublicKeyFromBytes: %v", err)
	}
	if !sk.Public().Equal(pk) {
		t.Fatal("sk.Public() does not match public-key vector")
	}

	if tc.SecretKeyPEM != "" {
		pemSK, err := SecretKeyFromPEM([]byte(tc.SecretKeyPEM))
		if err != nil {
			t.Fatalf("SecretKeyFromPEM: %v", err)
		}
		if !pemSK.Equal(sk) {
			t.Fatal("SecretKeyFromPEM mismatch")
		}
		exportedPEM, err := sk.ExportPEM()
		if err != nil {
			t.Fatalf("sk.ExportPEM: %v", err)
		}
		if string(bytes.TrimSpace(exportedPEM)) != tc.SecretKeyPEM {
			t.Fatalf("ExportPEM secret mismatch:\ngot:\n%s\nwant:\n%s", exportedPEM, tc.SecretKeyPEM)
		}
	}
	if tc.PublicKeyPEM != "" {
		pemPK, err := PublicKeyFromPEM([]byte(tc.PublicKeyPEM))
		if err != nil {
			t.Fatalf("PublicKeyFromPEM: %v", err)
		}
		if !pemPK.Equal(pk) {
			t.Fatal("PublicKeyFromPEM mismatch")
		}
		exportedPEM, err := pk.ExportPEM()
		if err != nil {
			t.Fatalf("pk.ExportPEM: %v", err)
		}
		if string(bytes.TrimSpace(exportedPEM)) != tc.PublicKeyPEM {
			t.Fatalf("ExportPEM public mismatch:\ngot:\n%s\nwant:\n%s", exportedPEM, tc.PublicKeyPEM)
		}
	}

	if tc.Payload == nil {
		t.Fatal("expected non-nil payload")
	}

	gotToken, err := Sign(sk, []byte(*tc.Payload), []byte(tc.Footer), []byte(tc.ImplicitAssertion))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if gotToken != tc.Token {
		t.Fatalf("token mismatch:\ngot:  %s\nwant: %s", gotToken, tc.Token)
	}

	gotPayload, gotFooter, err := Verify(pk, tc.Token, []byte(tc.ImplicitAssertion))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if string(gotPayload) != *tc.Payload {
		t.Fatalf("payload mismatch: got %q, want %q", gotPayload, *tc.Payload)
	}
	if string(gotFooter) != tc.Footer {
		t.Fatalf("footer mismatch: got %q, want %q", gotFooter, tc.Footer)
	}
}

func runFailVector(t *testing.T, tc v4Vector) {
	t.Helper()
	if tc.Key != "" {
		keyBytes, err := hex.DecodeString(tc.Key)
		if err != nil {
			t.Fatalf("decode key hex: %v", err)
		}
		key, err := SymmetricKeyFromBytes(keyBytes)
		if err != nil {
			t.Fatalf("SymmetricKeyFromBytes: %v", err)
		}
		if _, _, err := Decrypt(key, tc.Token, []byte(tc.ImplicitAssertion)); err == nil {
			t.Fatalf("Decrypt unexpectedly succeeded for fail vector %s", tc.Name)
		}
	}
	if tc.PublicKey != "" {
		pkBytes, err := hex.DecodeString(tc.PublicKey)
		if err != nil {
			t.Fatalf("decode public-key hex: %v", err)
		}
		pk, err := PublicKeyFromBytes(pkBytes)
		if err != nil {
			t.Fatalf("PublicKeyFromBytes: %v", err)
		}
		if _, _, err := Verify(pk, tc.Token, []byte(tc.ImplicitAssertion)); err == nil {
			t.Fatalf("Verify unexpectedly succeeded for fail vector %s", tc.Name)
		}
	}
}
