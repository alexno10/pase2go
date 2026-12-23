//go:build go1.27

package v5

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/alexno10/pase2go"
	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	"github.com/alexno10/pase2go/internal/pae"
	"github.com/alexno10/pase2go/internal/tokenfmt"
	v4 "github.com/alexno10/pase2go/v4"
)

func TestAES256CTRCounterWrapBoundaries(t *testing.T) {
	// Per PASETO Common.md AES-256-CTR Counter Encoding table.
	cases := []struct {
		name    string
		initHex string
		nextHex string
	}{
		{
			name:    "carry_1_byte",
			initHex: "000000000000000000000000000000ff",
			nextHex: "00000000000000000000000000000100",
		},
		{
			name:    "carry_4_bytes",
			initHex: "000000000000000000000000ffffffff",
			nextHex: "00000000000000000000000100000000",
		},
		{
			name:    "wrap_128_bits",
			initHex: "ffffffffffffffffffffffffffffffff",
			nextHex: "00000000000000000000000000000000",
		},
	}

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			initCtr, _ := hex.DecodeString(tc.initHex)
			nextCtr, _ := hex.DecodeString(tc.nextHex)

			var want [32]byte
			block.Encrypt(want[:16], initCtr)
			block.Encrypt(want[16:], nextCtr)

			got := make([]byte, 32)
			cipher.NewCTR(block, initCtr).XORKeyStream(got, got)
			if !bytes.Equal(got, want[:]) {
				t.Fatalf("CTR keystream mismatch:\ngot:  %x\nwant: %x", got, want)
			}
		})
	}
}

func TestV5LocalAndPublicWithRootParser(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	tok := pase2go.NewToken()
	tok.SetIssuer("pqc.v5.issuer")
	tok.SetAudience("v5.api")
	tok.SetSubject("user-v5")
	tok.SetExpiration(now.Add(30 * time.Minute))
	tok.Set("tier", "nist-level-5")
	tok.SetFooter([]byte(`{"kid":"xk5.pid.demo"}`))
	implicit := []byte("v5-context")

	// v5.local
	sym := NewSymmetricKey()
	localStr, err := tok.EncryptWith(sym, implicit)
	if err != nil {
		t.Fatalf("EncryptWith(v5): %v", err)
	}
	if !strings.HasPrefix(localStr, LocalHeader) {
		t.Fatalf("unexpected v5.local header: %q", localStr)
	}

	parser := pase2go.NewParser(
		pase2go.WithRules(
			pase2go.IssuedBy("pqc.v5.issuer"),
			pase2go.ForAudience("v5.api"),
			pase2go.Subject("user-v5"),
		),
	)
	parsedLocal, err := parser.ParseLocal(sym, localStr, implicit)
	if err != nil {
		t.Fatalf("ParseLocal(v5): %v", err)
	}
	var tier string
	if err := parsedLocal.Get("tier", &tier); err != nil || tier != "nist-level-5" {
		t.Fatalf("Get(tier) = %q, %v", tier, err)
	}

	// v5.public (ML-DSA-87)
	sk, err := NewAsymmetricSecretKey()
	if err != nil {
		t.Fatalf("NewAsymmetricSecretKey: %v", err)
	}
	pk := sk.Public()

	pubStr, err := tok.SignWith(sk, implicit)
	if err != nil {
		t.Fatalf("SignWith(v5): %v", err)
	}
	if !strings.HasPrefix(pubStr, PublicHeader) {
		t.Fatalf("unexpected v5.public header: %q", pubStr)
	}

	parsedPublic, err := parser.ParsePublic(pk, pubStr, implicit)
	if err != nil {
		t.Fatalf("ParsePublic(v5): %v", err)
	}
	if sub, err := parsedPublic.GetSubject(); err != nil || sub != "user-v5" {
		t.Fatalf("GetSubject = %q, %v", sub, err)
	}

	// Verify pk is bound as first element in PAE per Version5.md.
	rawSigPart, _, err := tokenfmt.Split(pubStr, PublicHeader)
	if err != nil {
		t.Fatal(err)
	}
	msg := rawSigPart[:len(rawSigPart)-SignatureSize]
	sig := rawSigPart[len(rawSigPart)-SignatureSize:]
	m2WithPK := pae.Encode(pk.ExportBytes(), []byte(PublicHeader), msg, parsedPublic.Footer(), implicit)
	if err := mldsa.Verify(pk.pk, m2WithPK, sig, nil); err != nil {
		t.Fatalf("direct ML-DSA verify with pk in PAE failed: %v", err)
	}
	m2WithoutPK := pae.Encode([]byte(PublicHeader), msg, parsedPublic.Footer(), implicit)
	if err := mldsa.Verify(pk.pk, m2WithoutPK, sig, nil); err == nil {
		t.Fatal("verification without pk in PAE unexpectedly succeeded")
	}
}

func TestV5ExpectedFooterAndErrors(t *testing.T) {
	sym := NewSymmetricKey()
	sk, err := NewAsymmetricSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.Public()

	payload := []byte(`{"msg":"hello"}`)
	footer := []byte("expected-footer")
	implicit := []byte("imp")

	locWithFooter, err := Encrypt(sym, payload, footer, implicit)
	if err != nil {
		t.Fatal(err)
	}
	locNoFooter, err := Encrypt(sym, payload, nil, implicit)
	if err != nil {
		t.Fatal(err)
	}

	if p, f, err := DecryptWithExpectedFooter(sym, locWithFooter, footer, implicit); err != nil || string(p) != string(payload) || string(f) != string(footer) {
		t.Fatalf("DecryptWithExpectedFooter match failed: %q %q %v", p, f, err)
	}
	if _, _, err := DecryptWithExpectedFooter(sym, locWithFooter, []byte("wrong"), implicit); !errors.Is(err, errs.ErrInvalidToken) {
		t.Fatalf("DecryptWithExpectedFooter mismatch = %v, want ErrInvalidToken", err)
	}
	if _, _, err := DecryptWithExpectedFooter(sym, locWithFooter, nil, implicit); !errors.Is(err, errs.ErrInvalidToken) {
		t.Fatalf("DecryptWithExpectedFooter empty expected vs non-empty = %v", err)
	}
	if _, _, err := DecryptWithExpectedFooter(sym, locNoFooter, nil, implicit); err != nil {
		t.Fatalf("DecryptWithExpectedFooter empty match = %v", err)
	}

	pubWithFooter, err := Sign(sk, payload, footer, implicit)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyWithExpectedFooter(pk, pubWithFooter, footer, implicit); err != nil {
		t.Fatalf("VerifyWithExpectedFooter match failed: %v", err)
	}
	if _, _, err := VerifyWithExpectedFooter(pk, pubWithFooter, []byte("wrong"), implicit); !errors.Is(err, errs.ErrInvalidToken) {
		t.Fatalf("VerifyWithExpectedFooter mismatch = %v", err)
	}

	// Wrong MAC, wrong signature, wrong implicit, wrong key, cross-version v4 rejection
	if _, _, err := Decrypt(sym, locWithFooter, []byte("bad")); !errors.Is(err, errs.ErrInvalidMAC) {
		t.Fatalf("Decrypt wrong implicit = %v", err)
	}
	if _, _, err := Decrypt(NewSymmetricKey(), locWithFooter, implicit); !errors.Is(err, errs.ErrInvalidMAC) {
		t.Fatalf("Decrypt wrong key = %v", err)
	}
	if _, _, err := Verify(pk, pubWithFooter, []byte("bad")); !errors.Is(err, errs.ErrInvalidSignature) {
		t.Fatalf("Verify wrong implicit = %v", err)
	}
	otherSK, _ := NewAsymmetricSecretKey()
	if _, _, err := Verify(otherSK.Public(), pubWithFooter, implicit); !errors.Is(err, errs.ErrInvalidSignature) {
		t.Fatalf("Verify wrong key = %v", err)
	}

	v4Tok, _ := v4.Encrypt(v4.NewSymmetricKey(), payload, nil, nil)
	if _, _, err := Decrypt(sym, v4Tok, nil); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("v4 token passed to v5.Decrypt = %v", err)
	}
	if _, _, err := Verify(pk, locWithFooter, implicit); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("v5.local token passed to v5.Verify = %v", err)
	}
}

func TestV5KeysSerializationIDsAndClear(t *testing.T) {
	sym := NewSymmetricKey()
	sk, err := NewAsymmetricSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.Public()

	serSym, err := EncodeLocal(sym)
	if err != nil {
		t.Fatal(err)
	}
	decSym, err := DecodeLocal(serSym)
	if err != nil || !decSym.Equal(sym) {
		t.Fatalf("DecodeLocal mismatch: %v", err)
	}

	serPub, err := EncodePublic(pk)
	if err != nil {
		t.Fatal(err)
	}
	decPub, err := DecodePublic(serPub)
	if err != nil || !decPub.Equal(pk) {
		t.Fatalf("DecodePublic mismatch: %v", err)
	}

	serSec, err := EncodeSecret(sk)
	if err != nil {
		t.Fatal(err)
	}
	decSec, err := DecodeSecret(serSec)
	if err != nil || !decSec.Equal(sk) {
		t.Fatalf("DecodeSecret mismatch: %v", err)
	}

	lid, err := LocalID(sym)
	if err != nil || !strings.HasPrefix(lid, LIDHeader) || len(lid) != len(LIDHeader)+44 {
		t.Fatalf("unexpected LocalID: %q, %v", lid, err)
	}
	pid, err := PublicID(pk)
	if err != nil || !strings.HasPrefix(pid, PIDHeader) || len(pid) != len(PIDHeader)+44 {
		t.Fatalf("unexpected PublicID: %q, %v", pid, err)
	}
	sid, err := SecretID(sk)
	if err != nil || !strings.HasPrefix(sid, SIDHeader) || len(sid) != len(SIDHeader)+44 {
		t.Fatalf("unexpected SecretID: %q, %v", sid, err)
	}

	// Clear() and zero-value keys must reject operations
	sym.Clear()
	sk.Clear()
	var zeroPK PublicKey
	if _, err := sym.Encrypt([]byte("a"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("cleared SymmetricKey.Encrypt = %v", err)
	}
	if _, err := sk.Sign([]byte("a"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("cleared SecretKey.Sign = %v", err)
	}
	if _, _, err := zeroPK.Verify("v5.public.abc", nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("zero PublicKey.Verify = %v", err)
	}
	if _, err := SymmetricKeyFromBytes([]byte("short")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short sym key = %v", err)
	}
	if _, err := SecretKeyFromSeed([]byte("short")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short seed = %v", err)
	}
	if _, err := PublicKeyFromBytes([]byte("short")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short pub key = %v", err)
	}
	if _, err := DecodeLocal("xk5.local." + encoding.Encode([]byte("short"))); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short decoded xk5.local = %v", err)
	}
}
