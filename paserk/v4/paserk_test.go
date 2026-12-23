package paserk

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
	"golang.org/x/crypto/curve25519"
)

func TestBirationalMapEd25519ToX25519(t *testing.T) {
	for i := 0; i < 100; i++ {
		sk := v4.NewAsymmetricSecretKey()
		pk := sk.Public()

		xsk := ed25519PrivToX25519(sk.ExportBytes())
		wantXPK, err := curve25519.X25519(xsk[:], curve25519.Basepoint)
		if err != nil {
			t.Fatalf("curve25519.X25519 failed on iter %d: %v", i, err)
		}

		gotXPK, err := ed25519PubToX25519(pk.ExportBytes())
		if err != nil {
			t.Fatalf("ed25519PubToX25519 failed on iter %d: %v", i, err)
		}
		if !bytes.Equal(gotXPK[:], wantXPK) {
			t.Fatalf("iter %d: X25519 public key mismatch:\ngot:  %x\nwant: %x", i, gotXPK, wantXPK)
		}
	}
}

func TestBirationalMapRejectsInvalidPoints(t *testing.T) {
	// Identity point y = 1 (1 - y = 0)
	var idPt [32]byte
	idPt[0] = 1
	if _, err := ed25519PubToX25519(idPt[:]); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("identity point should fail with ErrInvalidKey, got %v", err)
	}

	// Non-canonical y = 2^255 - 19 = p
	var nonCanon [32]byte
	for i := range nonCanon {
		nonCanon[i] = 0xff
	}
	nonCanon[31] = 0x7f
	nonCanon[0] = 0xed // 2^255 - 19
	if _, err := ed25519PubToX25519(nonCanon[:]); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("non-canonical y >= p should fail with ErrInvalidKey, got %v", err)
	}

	// Off-curve y = 2: 2^2 - 1 = 3, d*4 + 1 -> let's test several small y values and ensure
	// Seal rejects off-curve keys.
	var offCurve [32]byte
	offCurve[0] = 2 // check if y=2 is off curve: y^2-1=3; d*4+1; actually let's test explicit non-square if needed
	if isValidEd25519Point(fe{2}) {
		// Find first small off-curve y
		found := false
		for v := uint64(3); v < 50; v++ {
			if !isValidEd25519Point(fe{v}) {
				offCurve[0] = byte(v)
				found = true
				break
			}
		}
		if !found {
			t.Fatal("could not find small off-curve y")
		}
	}
	pkBad, _ := v4.PublicKeyFromBytes(offCurve[:])
	if _, err := Seal(v4.NewSymmetricKey(), pkBad); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("off-curve public key should fail Seal, got %v", err)
	}

	// Low-order ephemeral key in k4.seal must fail Unseal.
	sk := v4.NewAsymmetricSecretKey()
	var lowOrder [sealPayloadSize]byte // epk = all zeros (order-4/identity low-order X25519 point)
	badSeal := SealHeader + encoding.Encode(lowOrder[:])
	if _, err := Unseal(badSeal, sk); err == nil {
		t.Fatal("Unseal with all-zero low-order epk unexpectedly succeeded")
	}
}

func TestIDFromPASERKAndValidation(t *testing.T) {
	sym := v4.NewSymmetricKey()
	sk := v4.NewAsymmetricSecretKey()
	pk := sk.Public()

	lid, err := LocalID(sym)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(lid, LIDHeader) || len(lid) != len(LIDHeader)+44 {
		t.Fatalf("unexpected lid format: %q", lid)
	}
	serLocal, _ := EncodeLocal(sym)
	if lid2, err := LocalIDFromPASERK(serLocal); err != nil || lid2 != lid {
		t.Fatalf("LocalIDFromPASERK(k4.local) = %q, %v", lid2, err)
	}

	wrappedLocal, _ := WrapLocalPIE(sym, v4.NewSymmetricKey())
	if lidWrap, err := LocalIDFromPASERK(wrappedLocal); err != nil || !strings.HasPrefix(lidWrap, LIDHeader) {
		t.Fatalf("LocalIDFromPASERK(k4.local-wrap.pie) = %q, %v", lidWrap, err)
	}

	pwLocal, _ := WrapLocalPW(sym, []byte("pw"), PasswordOptions{Memory: 64 * 1024, Time: 1, Parallelism: 1})
	if lidPW, err := LocalIDFromPASERK(pwLocal); err != nil || !strings.HasPrefix(lidPW, LIDHeader) {
		t.Fatalf("LocalIDFromPASERK(k4.local-pw) = %q, %v", lidPW, err)
	}

	sealed, _ := Seal(sym, pk)
	if lidSeal, err := LocalIDFromPASERK(sealed); err != nil || !strings.HasPrefix(lidSeal, LIDHeader) {
		t.Fatalf("LocalIDFromPASERK(k4.seal) = %q, %v", lidSeal, err)
	}

	pid, err := PublicID(pk)
	if err != nil {
		t.Fatal(err)
	}
	serPub, _ := EncodePublic(pk)
	if pid2, err := PublicIDFromPASERK(serPub); err != nil || pid2 != pid {
		t.Fatalf("PublicIDFromPASERK = %q, %v", pid2, err)
	}

	sid, err := SecretID(sk)
	if err != nil {
		t.Fatal(err)
	}
	serSec, _ := EncodeSecret(sk)
	if sid2, err := SecretIDFromPASERK(serSec); err != nil || sid2 != sid {
		t.Fatalf("SecretIDFromPASERK = %q, %v", sid2, err)
	}

	wrappedSec, _ := WrapSecretPIE(sk, v4.NewSymmetricKey())
	if sidWrap, err := SecretIDFromPASERK(wrappedSec); err != nil || !strings.HasPrefix(sidWrap, SIDHeader) {
		t.Fatalf("SecretIDFromPASERK(k4.secret-wrap.pie) = %q, %v", sidWrap, err)
	}

	pwSec, _ := WrapSecretPW(sk, []byte("pw"), PasswordOptions{Memory: 64 * 1024, Time: 1, Parallelism: 1})
	if sidPW, err := SecretIDFromPASERK(pwSec); err != nil || !strings.HasPrefix(sidPW, SIDHeader) {
		t.Fatalf("SecretIDFromPASERK(k4.secret-pw) = %q, %v", sidPW, err)
	}

	// Wrong headers must fail.
	if _, err := LocalIDFromPASERK(serPub); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("LocalIDFromPASERK(public) = %v", err)
	}
	if _, err := PublicIDFromPASERK(serLocal); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("PublicIDFromPASERK(local) = %v", err)
	}
	if _, err := SecretIDFromPASERK(serLocal); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("SecretIDFromPASERK(local) = %v", err)
	}
}

func TestPasswordLimitsAndOptionValidation(t *testing.T) {
	sym := v4.NewSymmetricKey()
	sk := v4.NewAsymmetricSecretKey()

	// Fast options round-trip & preset sanity check
	opts := PasswordOptions{Memory: 64 * 1024, Time: 1, Parallelism: 2}
	wrapped, err := WrapLocalPW(sym, []byte("secret"), opts)
	if err != nil {
		t.Fatalf("WrapLocalPW: %v", err)
	}

	// Strict memory cap should reject before running Argon2.
	if _, err := UnwrapLocalPWWithLimits(wrapped, []byte("secret"), PasswordLimits{MaxMemory: 32 * 1024, MaxTime: 10, MaxParallelism: 2}); err == nil {
		t.Fatal("expected PasswordLimits MaxMemory failure")
	}
	// Strict parallelism cap should reject before running Argon2.
	if _, err := UnwrapLocalPWWithLimits(wrapped, []byte("secret"), PasswordLimits{MaxMemory: 128 * 1024, MaxTime: 10, MaxParallelism: 1}); err == nil {
		t.Fatal("expected PasswordLimits MaxParallelism failure")
	}

	wrappedT2, err := WrapSecretPW(sk, []byte("secret"), PasswordOptions{Memory: 64 * 1024, Time: 2, Parallelism: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapSecretPWWithLimits(wrappedT2, []byte("secret"), PasswordLimits{MaxMemory: 128 * 1024, MaxTime: 1}); err == nil {
		t.Fatal("expected PasswordLimits MaxTime failure")
	}
	if gotSK, err := UnwrapSecretPWWithLimits(wrappedT2, []byte("secret"), PasswordLimits{MaxMemory: 128 * 1024, MaxTime: 5}); err != nil || !gotSK.Equal(sk) {
		t.Fatalf("UnwrapSecretPWWithLimits valid failed: %v", err)
	}

	// Invalid options
	for _, bad := range []PasswordOptions{
		{Memory: 64 * 1024, Time: 1, Parallelism: 0},
		{Memory: 64 * 1024, Time: 1, Parallelism: 256},
		{Memory: 64 * 1024, Time: 0, Parallelism: 1},
		{Memory: 1024, Time: 1, Parallelism: 1},        // < 8*1024*p
		{Memory: 64*1024 + 1, Time: 1, Parallelism: 1}, // not multiple of 1024
	} {
		if _, err := WrapLocalPW(sym, []byte("pw"), bad); err == nil {
			t.Fatalf("expected WrapLocalPW error for invalid opts %+v", bad)
		}
	}

	// Verify presets are valid
	for _, preset := range []PasswordOptions{
		DefaultPasswordOptions(),
		InteractivePasswordOptions(),
		ModeratePasswordOptions(),
		SensitivePasswordOptions(),
	} {
		if _, err := validatePasswordOptions(preset, DefaultPasswordLimits()); err != nil {
			t.Fatalf("preset %+v failed validation: %v", preset, err)
		}
	}

	// Crafted payload with huge memlimit must be rejected immediately by limits without OOM.
	var crafted [pwOverhead + v4.SymmetricKeySize]byte
	binary.BigEndian.PutUint64(crafted[16:24], 1<<40) // 1 TiB
	binary.BigEndian.PutUint32(crafted[24:28], 1)
	binary.BigEndian.PutUint32(crafted[28:32], 1)
	craftedStr := LocalPWHeader + encoding.Encode(crafted[:])
	if _, err := UnwrapLocalPW(craftedStr, []byte("pw")); err == nil {
		t.Fatal("expected crafted 1 TiB memlimit to be rejected")
	}
}

func TestUninitializedKeyErrorsPASERK(t *testing.T) {
	var zeroSym v4.SymmetricKey
	var zeroSK v4.SecretKey
	var zeroPK v4.PublicKey
	validSym := v4.NewSymmetricKey()
	validSK := v4.NewAsymmetricSecretKey()
	validPK := validSK.Public()

	for _, err := range []error{
		errOnly(EncodeLocal(zeroSym)),
		errOnly(EncodePublic(zeroPK)),
		errOnly(EncodeSecret(zeroSK)),
		errOnly(LocalID(zeroSym)),
		errOnly(PublicID(zeroPK)),
		errOnly(SecretID(zeroSK)),
		errOnly(WrapLocalPIE(zeroSym, validSym)),
		errOnly(WrapLocalPIE(validSym, zeroSym)),
		errOnly2(UnwrapLocalPIE("k4.local-wrap.pie.abc", zeroSym)),
		errOnly(WrapSecretPIE(zeroSK, validSym)),
		errOnly(WrapSecretPIE(validSK, zeroSym)),
		errOnly2(UnwrapSecretPIE("k4.secret-wrap.pie.abc", zeroSym)),
		errOnly(WrapLocalPW(zeroSym, []byte("p"), PasswordOptions{})),
		errOnly(WrapSecretPW(zeroSK, []byte("p"), PasswordOptions{})),
		errOnly(Seal(zeroSym, validPK)),
		errOnly(Seal(validSym, zeroPK)),
		errOnly2(Unseal("k4.seal.abc", zeroSK)),
	} {
		if !errors.Is(err, errs.ErrInvalidKey) {
			t.Fatalf("expected ErrInvalidKey, got %v", err)
		}
	}
}

func errOnly(_ string, err error) error    { return err }
func errOnly2[T any](_ T, err error) error { return err }
