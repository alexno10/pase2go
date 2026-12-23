//go:build go1.27

package hybrid

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/alexno10/pase2go"
	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	"github.com/alexno10/pase2go/internal/pae"
	"github.com/alexno10/pase2go/internal/tokenfmt"
)

func TestHybridSignAndParseWithRootParser(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pk := sk.Public()

	tok := pase2go.NewToken()
	tok.SetIssuer("hybrid.auth")
	tok.SetSubject("alice")
	tok.SetExpiration(time.Now().UTC().Add(time.Hour))
	tok.Set("mode", "ed25519+ml-dsa-65")
	tok.SetFooter([]byte(`{"kid":"hybrid-1"}`))
	implicit := []byte("hybrid-ctx")

	signed, err := tok.SignWith(sk, implicit)
	if err != nil {
		t.Fatalf("SignWith: %v", err)
	}
	if !strings.HasPrefix(signed, Header) {
		t.Fatalf("unexpected header: %q", signed)
	}

	parser := pase2go.NewParser(
		pase2go.WithRules(
			pase2go.IssuedBy("hybrid.auth"),
			pase2go.Subject("alice"),
		),
	)
	parsed, err := parser.ParsePublic(pk, signed, implicit)
	if err != nil {
		t.Fatalf("ParsePublic: %v", err)
	}
	var mode string
	if err := parsed.Get("mode", &mode); err != nil || mode != "ed25519+ml-dsa-65" {
		t.Fatalf("Get(mode) = %q, %v", mode, err)
	}
	if string(parsed.Footer()) != `{"kid":"hybrid-1"}` {
		t.Fatalf("unexpected footer: %q", parsed.Footer())
	}
}

func TestHybridDefenseInDepthBothSignaturesRequired(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.Public()
	payload := []byte(`{"sub":"alice"}`)
	footer := []byte("ftr")
	implicit := []byte("imp")

	signed, err := sk.Sign(payload, footer, implicit)
	if err != nil {
		t.Fatal(err)
	}

	body, gotFooter, err := tokenfmt.Split(signed, Header)
	if err != nil {
		t.Fatal(err)
	}
	msg := body[:len(body)-SignatureSize]

	// Corrupt 1 bit inside Ed25519 signature only (ML-DSA-65 remains valid).
	corruptEd := append([]byte(nil), body...)
	corruptEd[len(msg)] ^= 0x01
	tokBadEd := tokenfmt.Format(Header, corruptEd, gotFooter)
	if _, _, err := pk.Verify(tokBadEd, implicit); !errors.Is(err, errs.ErrInvalidSignature) {
		t.Fatalf("corrupted Ed25519 half = %v, want ErrInvalidSignature", err)
	}

	// Corrupt 1 bit inside ML-DSA-65 signature only (Ed25519 remains valid).
	corruptML := append([]byte(nil), body...)
	corruptML[len(corruptML)-1] ^= 0x01
	tokBadML := tokenfmt.Format(Header, corruptML, gotFooter)
	if _, _, err := pk.Verify(tokBadML, implicit); !errors.Is(err, errs.ErrInvalidSignature) {
		t.Fatalf("corrupted ML-DSA-65 half = %v, want ErrInvalidSignature", err)
	}

	// Swapping either half of the composite public key must fail verification.
	otherSK, _ := GenerateKey()
	otherPK := otherSK.Public()

	mixedPKBytes := make([]byte, PublicKeySize)
	copy(mixedPKBytes[:edPubSize], otherPK.edPK)
	copy(mixedPKBytes[edPubSize:], pk.mlPKRaw)
	mixedPK, err := PublicKeyFromBytes(mixedPKBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := mixedPK.Verify(signed, implicit); !errors.Is(err, errs.ErrInvalidSignature) {
		t.Fatalf("swapped Ed25519 pk = %v, want ErrInvalidSignature", err)
	}

	// Re-signing Ed25519 over mixedPK's PAE while reusing the original ML-DSA-65 signature must fail.
	m2Mixed := pae.Encode(mixedPK.edPK, mixedPK.mlPKRaw, headerBytes, msg, gotFooter, implicit)
	forgedEdSig := ed25519.Sign(otherSK.edSK, m2Mixed)
	forgedBody := append([]byte(nil), body...)
	copy(forgedBody[len(msg):len(msg)+edSigSize], forgedEdSig)
	forgedTok := tokenfmt.Format(Header, forgedBody, gotFooter)
	if _, _, err := mixedPK.Verify(forgedTok, implicit); !errors.Is(err, errs.ErrInvalidSignature) {
		t.Fatalf("forged swapped-PK token = %v, want ErrInvalidSignature", err)
	}
}

func TestHybridKeySerializationIDsAndClear(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.Public()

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

	pid, err := pk.ID()
	if err != nil || !strings.HasPrefix(pid, PIDHeader) || len(pid) != len(PIDHeader)+44 {
		t.Fatalf("unexpected ID: %q, %v", pid, err)
	}

	sk.Clear()
	if sk.Public() != nil || sk.Seed() != nil {
		t.Fatal("cleared SecretKey should return nil Public/Seed")
	}
	if _, err := sk.Sign([]byte("a"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("cleared SecretKey.Sign = %v", err)
	}

	var nilSK *SecretKey
	var nilPK *PublicKey
	if _, err := nilSK.Sign([]byte("a"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("nil SecretKey.Sign = %v", err)
	}
	if _, _, err := nilPK.Verify(Header+"AAAA", nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("nil PublicKey.Verify = %v", err)
	}
	if _, err := SecretKeyFromSeed([]byte("short")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short seed = %v", err)
	}
	if _, err := PublicKeyFromBytes([]byte("short")); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short pk = %v", err)
	}
	if _, err := DecodePublic(PublicKeyHeader + encoding.Encode([]byte("short"))); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("short decoded pub = %v", err)
	}
}
