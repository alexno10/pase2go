//go:build go1.27

package hybrid

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/alexno10/pase2go/internal/errs"
)

func TestHybridExpectedFooterIDsRedactionAndConcurrentClear(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.Public()

	for _, s := range []string{fmt.Sprint(sk), fmt.Sprintf("%#v", sk)} {
		if !strings.Contains(s, "REDACTED") {
			t.Fatalf("hybrid SecretKey not redacted: %q", s)
		}
	}

	pidMethod, err := pk.ID()
	if err != nil {
		t.Fatal(err)
	}
	pidFunc, err := PublicID(pk)
	if err != nil || pidFunc != pidMethod {
		t.Fatalf("PublicID = (%q, %v), want %q", pidFunc, err, pidMethod)
	}
	sid, err := SecretID(sk)
	if err != nil || !strings.HasPrefix(sid, SIDHeader) || len(sid) != len(SIDHeader)+44 {
		t.Fatalf("SecretID = (%q, %v)", sid, err)
	}

	signed, err := sk.Sign([]byte(`{"sub":"h"}`), []byte("ftr"), []byte("imp"))
	if err != nil {
		t.Fatal(err)
	}
	payload, _, err := pk.VerifyWithExpectedFooter(signed, []byte("ftr"), []byte("imp"))
	if err != nil {
		t.Fatalf("VerifyWithExpectedFooter match failed: %v", err)
	}
	if cap(payload) != len(payload) {
		t.Fatalf("hybrid Verify capacity leak: cap=%d len=%d", cap(payload), len(payload))
	}
	if _, _, err := pk.VerifyWithExpectedFooter(signed, []byte("wrong"), []byte("imp")); !errors.Is(err, errs.ErrInvalidToken) {
		t.Fatalf("VerifyWithExpectedFooter mismatch = %v, want ErrInvalidToken", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			_, _ = sk.Sign([]byte("p"), nil, nil)
		}
	}()
	go func() {
		defer wg.Done()
		sk.Clear()
	}()
	wg.Wait()
}
