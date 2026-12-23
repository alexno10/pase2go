package paserk

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/alexno10/pase2go"
	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
)

func TestPasswordLimitsDefaultNormalizationAndParallelismCap(t *testing.T) {
	sym := v4.NewSymmetricKey()

	// Invalid options on Wrap must return ErrInvalidOptions (not ErrInvalidToken)
	if _, err := WrapLocalPW(sym, []byte("pw"), PasswordOptions{Memory: 64 * 1024, Time: 0, Parallelism: 1}); !errors.Is(err, errs.ErrInvalidOptions) {
		t.Fatalf("WrapLocalPW invalid opts = %v, want ErrInvalidOptions", err)
	}

	// DefaultPasswordLimits must cap Parallelism (reject crafted parallelism=64)
	var craftedPara [pwOverhead + v4.SymmetricKeySize]byte
	binary.BigEndian.PutUint64(craftedPara[16:24], 64*1024*1024)
	binary.BigEndian.PutUint32(craftedPara[24:28], 2)
	binary.BigEndian.PutUint32(craftedPara[28:32], 64) // exceeds DefaultMaxParallelism
	craftedParaStr := LocalPWHeader + encoding.Encode(craftedPara[:])
	if _, err := UnwrapLocalPW(craftedParaStr, []byte("pw")); err == nil {
		t.Fatal("expected UnwrapLocalPW to reject excessive parallelism=64")
	}

	// Zero fields in PasswordLimits must default to DefaultPasswordLimits (not disable limits!)
	var craftedHugeTime [pwOverhead + v4.SymmetricKeySize]byte
	binary.BigEndian.PutUint64(craftedHugeTime[16:24], 64*1024)
	binary.BigEndian.PutUint32(craftedHugeTime[24:28], 50) // > DefaultMaxTime (10)
	binary.BigEndian.PutUint32(craftedHugeTime[28:32], 1)
	craftedTimeStr := LocalPWHeader + encoding.Encode(craftedHugeTime[:])
	if _, err := UnwrapLocalPWWithLimits(craftedTimeStr, []byte("pw"), PasswordLimits{MaxMemory: 128 * 1024}); err == nil {
		t.Fatal("expected zero MaxTime to default to DefaultMaxTime and reject time=50")
	}
	if _, err := UnwrapLocalPWWithLimits(craftedTimeStr, []byte("pw"), PasswordLimits{}); err == nil {
		t.Fatal("expected empty PasswordLimits to enforce DefaultPasswordLimits")
	}

	// InteractivePasswordLimits preset check
	if lim := InteractivePasswordLimits(); lim.MaxMemory == 0 || lim.MaxTime == 0 || lim.MaxParallelism == 0 {
		t.Fatalf("invalid InteractivePasswordLimits: %+v", lim)
	}
}

func TestBirationalMapRejectsLowOrderAndNonCanonicalZeroX(t *testing.T) {
	// Order-2 point (0, -1) with signBit = 0 AND non-canonical signBit = 1
	pMinusOne, _ := hex.DecodeString("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	if _, err := ed25519PubToX25519(pMinusOne); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("order-2 (0, -1) = %v, want ErrInvalidKey", err)
	}
	nonCanonZeroX := bytes.Clone(pMinusOne)
	nonCanonZeroX[31] |= 0x80
	if _, err := ed25519PubToX25519(nonCanonZeroX); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("non-canonical (0, -1) with signBit=1 = %v, want ErrInvalidKey", err)
	}

	// Order-4 point (sqrt(-1), 0): y = 0 -> u = 1
	var order4 [32]byte
	if _, err := ed25519PubToX25519(order4[:]); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("order-4 point (y=0) = %v, want ErrInvalidKey", err)
	}

	// Order-8 Ed25519 torsion points (from libsodium/RFC 8032 low-order list)
	order8Hexes := []string{
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	}
	for _, h := range order8Hexes {
		pt, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ed25519PubToX25519(pt); !errors.Is(err, errs.ErrInvalidKey) {
			t.Fatalf("order-8 point %s accepted: %v", h, err)
		}
	}
}

func TestLocalIDAndSecretIDZeroAllocSecretBuffer(t *testing.T) {
	sym := v4.NewSymmetricKey()
	sk := v4.NewAsymmetricSecretKey()

	lid, err := LocalID(sym)
	if err != nil {
		t.Fatal(err)
	}
	serLocal, _ := EncodeLocal(sym)
	wantLID, err := LocalIDFromPASERK(serLocal)
	if err != nil || lid != wantLID {
		t.Fatalf("LocalID mismatch: got %q, want %q", lid, wantLID)
	}

	sid, err := SecretID(sk)
	if err != nil {
		t.Fatal(err)
	}
	serSecret, _ := EncodeSecret(sk)
	wantSID, err := SecretIDFromPASERK(serSecret)
	if err != nil || sid != wantSID {
		t.Fatalf("SecretID mismatch: got %q, want %q", sid, wantSID)
	}
}

type xorTestWrapper struct {
	proto string
	mask  byte
}

func (w xorTestWrapper) Protocol() string { return w.proto }
func (w xorTestWrapper) Wrap(ptk []byte) ([]byte, error) {
	out := make([]byte, len(ptk))
	for i, b := range ptk {
		out[i] = b ^ w.mask
	}
	return out, nil
}
func (w xorTestWrapper) Unwrap(wrapped []byte) ([]byte, error) {
	return w.Wrap(wrapped)
}

func TestInspectAndCustomWrapper(t *testing.T) {
	sym := v4.NewSymmetricKey()
	kek := v4.NewSymmetricKey()
	sk := v4.NewAsymmetricSecretKey()
	pk := sk.Public()

	sLocal, _ := EncodeLocal(sym)
	sPub, _ := EncodePublic(pk)
	sSec, _ := EncodeSecret(sk)
	sLID, _ := LocalID(sym)
	sPID, _ := PublicID(pk)
	sSID, _ := SecretID(sk)
	sPIE, _ := WrapLocalPIE(sym, kek)
	sSecPIE, _ := WrapSecretPIE(sk, kek)
	sPW, _ := WrapLocalPW(sym, []byte("pw"), PasswordOptions{Memory: 64 * 1024, Time: 1, Parallelism: 1})
	sSecPW, _ := WrapSecretPW(sk, []byte("pw"), PasswordOptions{Memory: 64 * 1024, Time: 1, Parallelism: 1})
	sSeal, _ := Seal(sym, pk)

	customW := xorTestWrapper{proto: "mock-kms", mask: 0x5a}
	sCustLocal, err := WrapLocalCustom(sym, customW)
	if err != nil {
		t.Fatalf("WrapLocalCustom: %v", err)
	}
	if !strings.HasPrefix(sCustLocal, "k4.local-wrap.mock-kms.") {
		t.Fatalf("unexpected custom local prefix: %q", sCustLocal)
	}
	gotSym, err := UnwrapLocalCustom(sCustLocal, customW)
	if err != nil || !gotSym.Equal(sym) {
		t.Fatalf("UnwrapLocalCustom mismatch: %v", err)
	}

	sCustSec, err := WrapSecretCustom(sk, customW)
	if err != nil {
		t.Fatalf("WrapSecretCustom: %v", err)
	}
	gotSK, err := UnwrapSecretCustom(sCustSec, customW)
	if err != nil || !gotSK.Equal(sk) {
		t.Fatalf("UnwrapSecretCustom mismatch: %v", err)
	}

	// "pie" protocol name must be rejected for CustomWrapper
	if _, err := WrapLocalCustom(sym, xorTestWrapper{proto: "pie", mask: 1}); !errors.Is(err, errs.ErrInvalidOptions) {
		t.Fatalf("custom wrapper with reserved proto 'pie' = %v, want ErrInvalidOptions", err)
	}

	// Custom wrapped keys work with LocalIDFromPASERK / SecretIDFromPASERK
	if lid, err := LocalIDFromPASERK(sCustLocal); err != nil || !strings.HasPrefix(lid, LIDHeader) {
		t.Fatalf("LocalIDFromPASERK(custom) = %q, %v", lid, err)
	}
	if sid, err := SecretIDFromPASERK(sCustSec); err != nil || !strings.HasPrefix(sid, SIDHeader) {
		t.Fatalf("SecretIDFromPASERK(custom) = %q, %v", sid, err)
	}

	cases := []struct {
		in   string
		want Type
	}{
		{sLocal, TypeLocal},
		{sPub, TypePublic},
		{sSec, TypeSecret},
		{sLID, TypeLID},
		{sPID, TypePID},
		{sSID, TypeSID},
		{sPIE, TypeLocalWrapPIE},
		{sSecPIE, TypeSecretWrapPIE},
		{sCustLocal, TypeLocalWrapCustom},
		{sCustSec, TypeSecretWrapCustom},
		{sPW, TypeLocalPW},
		{sSecPW, TypeSecretPW},
		{sSeal, TypeSeal},
	}
	for _, tc := range cases {
		got, err := Inspect(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("Inspect(%q) = (%v, %v), want %v", tc.in, got, err, tc.want)
		}
	}
	if _, err := Inspect("k3.local.AAAA"); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("Inspect(k3) = %v, want ErrInvalidHeader", err)
	}
}

func TestPASERKEnvelopeResolverPIEAndSeal(t *testing.T) {
	kek := v4.NewSymmetricKey()
	sealSK := v4.NewAsymmetricSecretKey()
	sealPK := sealSK.Public()
	dataKey := v4.NewSymmetricKey()

	// PIE-wrapped wpk in footer
	wpkPIE, err := WrapLocalPIE(dataKey, kek)
	if err != nil {
		t.Fatal(err)
	}
	tokPIE := pase2go.NewToken()
	tokPIE.SetSubject("envelope-pie")
	tokPIE.SetExpiration(time.Now().UTC().Add(time.Hour))
	if err := tokPIE.SetFooterJSON(map[string]string{"wpk": wpkPIE}); err != nil {
		t.Fatal(err)
	}
	encPIE, err := tokPIE.V4Encrypt(dataKey, []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}

	parser := pase2go.NewParser()
	parsedPIE, err := parser.ParseLocalWithResolver(NewPIEEnvelopeResolver(kek), encPIE, []byte("ctx"))
	if err != nil {
		t.Fatalf("ParseLocalWithResolver(PIE): %v", err)
	}
	if sub, _ := parsedPIE.GetSubject(); sub != "envelope-pie" {
		t.Fatalf("sub = %q", sub)
	}

	// Seal-wrapped wpk in footer
	wpkSeal, err := Seal(dataKey, sealPK)
	if err != nil {
		t.Fatal(err)
	}
	tokSeal := pase2go.NewToken()
	tokSeal.SetSubject("envelope-seal")
	tokSeal.SetExpiration(time.Now().UTC().Add(time.Hour))
	if err := tokSeal.SetFooterJSON(map[string]string{"wpk": wpkSeal}); err != nil {
		t.Fatal(err)
	}
	encSeal, err := tokSeal.V4Encrypt(dataKey, nil)
	if err != nil {
		t.Fatal(err)
	}

	parsedSeal, err := parser.ParseLocalWithResolver(NewSealEnvelopeResolver(sealSK), encSeal, nil)
	if err != nil {
		t.Fatalf("ParseLocalWithResolver(Seal): %v", err)
	}
	if sub, _ := parsedSeal.GetSubject(); sub != "envelope-seal" {
		t.Fatalf("sub = %q", sub)
	}

	// Multi-key EnvelopeResolver with kid routing
	kekID, _ := LocalID(kek)
	sealID, _ := PublicID(sealPK)
	env := NewEnvelopeResolver()
	env.AddWrappingKey(kekID, kek)
	env.AddSealingKey(sealID, sealSK)

	tokMulti := pase2go.NewToken()
	tokMulti.SetSubject("envelope-multi")
	tokMulti.SetExpiration(time.Now().UTC().Add(time.Hour))
	_ = tokMulti.SetFooterJSON(map[string]string{"kid": kekID, "wpk": wpkPIE})
	encMulti, _ := tokMulti.V4Encrypt(dataKey, nil)
	if _, err := parser.ParseLocalWithResolver(env, encMulti, nil); err != nil {
		t.Fatalf("EnvelopeResolver multi-key PIE: %v", err)
	}
}
