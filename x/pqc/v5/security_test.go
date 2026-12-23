//go:build go1.27

package v5

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/alexno10/pase2go/internal/errs"
)

func TestV5CopyClearRedactionDeterministicAndPIE(t *testing.T) {
	// Value copy invalidation on Clear()
	sym := NewSymmetricKey()
	symCopy := sym
	sym.Clear()
	if _, err := symCopy.Encrypt([]byte("msg"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("copied v5 SymmetricKey.Encrypt after Clear = %v, want ErrInvalidKey", err)
	}

	sk, err := NewAsymmetricSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	skCopy := sk
	sk.Clear()
	if _, err := skCopy.Sign([]byte("msg"), nil, nil); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("copied v5 SecretKey.Sign after Clear = %v, want ErrInvalidKey", err)
	}
	if skCopy.Public().ExportBytes() != nil {
		t.Fatal("copied v5 SecretKey.Public() after Clear must be zero")
	}

	// Redacted formatting
	sym2 := NewSymmetricKey()
	sk2, _ := NewAsymmetricSecretKey()
	for _, s := range []string{fmt.Sprint(sym2), fmt.Sprintf("%#v", sym2), fmt.Sprint(sk2), fmt.Sprintf("%#v", sk2)} {
		if !strings.Contains(s, "REDACTED") {
			t.Fatalf("v5 secret key not redacted: %q", s)
		}
	}

	// Deterministic signing produces identical tokens
	d1, err := SignDeterministic(sk2, []byte(`{"sub":"det"}`), []byte("f"), []byte("i"))
	if err != nil {
		t.Fatalf("SignDeterministic 1: %v", err)
	}
	d2, err := SignDeterministic(sk2, []byte(`{"sub":"det"}`), []byte("f"), []byte("i"))
	if err != nil {
		t.Fatalf("SignDeterministic 2: %v", err)
	}
	if d1 != d2 {
		t.Fatal("SignDeterministic produced non-deterministic outputs")
	}
	payload, _, err := Verify(sk2.Public(), d1, []byte("i"))
	if err != nil {
		t.Fatalf("Verify deterministic token: %v", err)
	}
	if cap(payload) != len(payload) {
		t.Fatalf("v5 Verify payload capacity leak: cap=%d len=%d", cap(payload), len(payload))
	}

	// PIE wrapping for xk5
	kek := NewSymmetricKey()
	wrappedLoc, err := WrapLocalPIE(sym2, kek)
	if err != nil || !strings.HasPrefix(wrappedLoc, LocalWrapPIEHeader) {
		t.Fatalf("WrapLocalPIE = %q, %v", wrappedLoc, err)
	}
	unwrappedLoc, err := UnwrapLocalPIE(wrappedLoc, kek)
	if err != nil || !unwrappedLoc.Equal(sym2) {
		t.Fatalf("UnwrapLocalPIE mismatch: %v", err)
	}
	if _, err := UnwrapLocalPIE(wrappedLoc, NewSymmetricKey()); !errors.Is(err, errs.ErrInvalidMAC) {
		t.Fatalf("UnwrapLocalPIE wrong kek = %v, want ErrInvalidMAC", err)
	}

	wrappedSec, err := WrapSecretPIE(sk2, kek)
	if err != nil || !strings.HasPrefix(wrappedSec, SecretWrapPIEHeader) {
		t.Fatalf("WrapSecretPIE = %q, %v", wrappedSec, err)
	}
	unwrappedSec, err := UnwrapSecretPIE(wrappedSec, kek)
	if err != nil || !unwrappedSec.Equal(sk2) {
		t.Fatalf("UnwrapSecretPIE mismatch: %v", err)
	}

	// Concurrent Clear race safety
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_, _ = sym2.Encrypt([]byte("p"), nil, nil)
		}
	}()
	go func() {
		defer wg.Done()
		sym2.Clear()
	}()
	wg.Wait()
}
