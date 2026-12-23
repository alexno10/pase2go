//go:build go1.27

package v6

import (
	"crypto/mldsa"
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
	v5 "github.com/alexno10/pase2go/x/pqc/v5"
)

func TestV6LocalAndPublicWithRootParser(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	tok := pase2go.NewToken()
	tok.SetIssuer("pqc.v6.issuer")
	tok.SetAudience("v6.api")
	tok.SetSubject("user-v6")
	tok.SetExpiration(now.Add(30 * time.Minute))
	tok.Set("tier", "sodium-ml-dsa-44")
	tok.SetFooter([]byte(`{"kid":"xk6.pid.demo"}`))
	implicit := []byte("v6-context")

	// v6.local
	sym := NewSymmetricKey()
	localStr, err := tok.EncryptWith(sym, implicit)
	if err != nil {
		t.Fatalf("EncryptWith(v6): %v", err)
	}
	if !strings.HasPrefix(localStr, LocalHeader) {
		t.Fatalf("unexpected v6.local header: %q", localStr)
	}

	parser := pase2go.NewParser(
		pase2go.WithRules(
			pase2go.IssuedBy("pqc.v6.issuer"),
			pase2go.ForAudience("v6.api"),
			pase2go.Subject("user-v6"),
		),
	)
	parsedLocal, err := parser.ParseLocal(sym, localStr, implicit)
	if err != nil {
		t.Fatalf("ParseLocal(v6): %v", err)
	}
	var tier string
	if err := parsedLocal.Get("tier", &tier); err != nil || tier != "sodium-ml-dsa-44" {
		t.Fatalf("Get(tier) = %q, %v", tier, err)
	}

	// v6.public (ML-DSA-44)
	sk, err := NewAsymmetricSecretKey()
	if err != nil {
		t.Fatalf("NewAsymmetricSecretKey: %v", err)
	}
	pk := sk.Public()

	pubStr, err := tok.SignWith(sk, implicit)
	if err != nil {
		t.Fatalf("SignWith(v6): %v", err)
	}
	if !strings.HasPrefix(pubStr, PublicHeader) {
		t.Fatalf("unexpected v6.public header: %q", pubStr)
	}

	parsedPublic, err := parser.ParsePublic(pk, pubStr, implicit)
	if err != nil {
		t.Fatalf("ParsePublic(v6): %v", err)
	}
	if sub, err := parsedPublic.GetSubject(); err != nil || sub != "user-v6" {
		t.Fatalf("GetSubject = %q, %v", sub, err)
	}

	// Verify pk is bound as first element in PAE per Version6.md.
	rawSigPart, _, err := tokenfmt.Split(pubStr, PublicHeader)
	if err != nil {
		t.Fatal(err)
	}
	msg := rawSigPart[:len(rawSigPart)-SignatureSize]
	sig := rawSigPart[len(rawSigPart)-SignatureSize:]
	m2WithPK := pae.Encode(pk.ExportBytes(), []byte(PublicHeader), msg, parsedPublic.Footer(), implicit)
	if err := mldsa.Verify(pk.pk, m2WithPK, sig, nil); err != nil {
		t.Fatalf("direct ML-DSA-44 verify with pk in PAE failed: %v", err)
	}
	m2WithoutPK := pae.Encode([]byte(PublicHeader), msg, parsedPublic.Footer(), implicit)
	if err := mldsa.Verify(pk.pk, m2WithoutPK, sig, nil); err == nil {
		t.Fatal("verification without pk in PAE unexpectedly succeeded")
	}
}

func TestV6CrossVersionAndErrors(t *testing.T) {
	sym := NewSymmetricKey()
	sk, err := NewAsymmetricSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.Public()

	payload := []byte(`{"msg":"v6"}`)
	footer := []byte("footer-v6")
	implicit := []byte("imp")

	locTok, err := Encrypt(sym, payload, footer, implicit)
	if err != nil {
		t.Fatal(err)
	}
	pubTok, err := Sign(sk, payload, footer, implicit)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := DecryptWithExpectedFooter(sym, locTok, footer, implicit); err != nil {
		t.Fatalf("DecryptWithExpectedFooter failed: %v", err)
	}
	if _, _, err := DecryptWithExpectedFooter(sym, locTok, []byte("wrong"), implicit); !errors.Is(err, errs.ErrInvalidToken) {
		t.Fatalf("DecryptWithExpectedFooter mismatch = %v", err)
	}
	if _, _, err := VerifyWithExpectedFooter(pk, pubTok, footer, implicit); err != nil {
		t.Fatalf("VerifyWithExpectedFooter failed: %v", err)
	}
	if _, _, err := VerifyWithExpectedFooter(pk, pubTok, []byte("wrong"), implicit); !errors.Is(err, errs.ErrInvalidToken) {
		t.Fatalf("VerifyWithExpectedFooter mismatch = %v", err)
	}

	if _, _, err := Decrypt(sym, locTok, []byte("bad")); !errors.Is(err, errs.ErrInvalidMAC) {
		t.Fatalf("Decrypt wrong implicit = %v", err)
	}
	if _, _, err := Verify(pk, pubTok, []byte("bad")); !errors.Is(err, errs.ErrInvalidSignature) {
		t.Fatalf("Verify wrong implicit = %v", err)
	}

	// Cross-version rejection against v4 and v5
	v4Tok, _ := v4.Encrypt(v4.NewSymmetricKey(), payload, nil, nil)
	v5Tok, _ := v5.Encrypt(v5.NewSymmetricKey(), payload, nil, nil)
	v5SK, _ := v5.NewAsymmetricSecretKey()
	v5PubTok, _ := v5.Sign(v5SK, payload, nil, nil)

	for _, foreign := range []string{v4Tok, v5Tok} {
		if _, _, err := Decrypt(sym, foreign, nil); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Fatalf("foreign local token %q = %v, want ErrInvalidHeader", foreign[:10], err)
		}
	}
	if _, _, err := Verify(pk, v5PubTok, nil); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("v5.public token passed to v6.Verify = %v", err)
	}
}

func TestV6KeysSerializationIDsAndClear(t *testing.T) {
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

	sym.Clear()
	sk.Clear()
	var zeroPK PublicKey
	if _, err := sym.Encrypt([]byte("a"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("cleared SymmetricKey.Encrypt = %v", err)
	}
	if _, err := sk.Sign([]byte("a"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("cleared SecretKey.Sign = %v", err)
	}
	if _, _, err := zeroPK.Verify("v6.public.abc", nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("zero PublicKey.Verify = %v", err)
	}
	if _, err := DecodeLocal("xk6.local." + encoding.Encode([]byte("short"))); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short decoded xk6.local = %v", err)
	}
}
