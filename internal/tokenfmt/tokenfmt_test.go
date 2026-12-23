package tokenfmt

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
)

func TestFormatAndSplitRoundTrip(t *testing.T) {
	body := []byte("hello-body")
	footer := []byte(`{"kid":"k4.lid.test"}`)

	tok := Format("v4.local.", body, footer)
	gotBody, gotFooter, err := Split(tok, "v4.local.")
	if err != nil {
		t.Fatalf("Split error = %v", err)
	}
	if !bytes.Equal(gotBody, body) || !bytes.Equal(gotFooter, footer) {
		t.Fatalf("got (%q, %q), want (%q, %q)", gotBody, gotFooter, body, footer)
	}

	tokNoFooter := Format("v4.local.", body, nil)
	gotBody, gotFooter, err = Split(tokNoFooter, "v4.local.")
	if err != nil {
		t.Fatalf("Split no-footer error = %v", err)
	}
	if !bytes.Equal(gotBody, body) || len(gotFooter) != 0 {
		t.Fatalf("got (%q, %q), want (%q, nil)", gotBody, gotFooter, body)
	}
}

func TestSplitWithMaxSizeRejectsOversized(t *testing.T) {
	tok := Format("v4.local.", bytes.Repeat([]byte("a"), 100), nil)
	if _, _, err := SplitWithMaxSize(tok, "v4.local.", 32); !errors.Is(err, errs.ErrTokenTooLarge) {
		t.Fatalf("expected ErrTokenTooLarge, got %v", err)
	}
	if _, _, err := SplitWithMaxSize(tok, "v4.local.", len(tok)); err != nil {
		t.Fatalf("exact max size should succeed, got %v", err)
	}
}

func TestInspectExtractsHeaderAndFooter(t *testing.T) {
	footer := []byte(`{"kid":"k4.pid.abc"}`)
	tok := Format("v4.public.", []byte("payload-sig"), footer)

	ver, purpose, gotFooter, err := Inspect(tok, 4096)
	if err != nil {
		t.Fatalf("Inspect error = %v", err)
	}
	if ver != "v4" || purpose != "public" || !bytes.Equal(gotFooter, footer) {
		t.Fatalf("Inspect = (%q, %q, %q)", ver, purpose, gotFooter)
	}

	// Custom 3-part hybrid header (e.g. xpqc.ed25519-mldsa65.public.<body>.<footer_b64>)
	hybridTok := Format("xpqc.ed25519-mldsa65.public.", []byte("sig"), footer)
	ver, purpose, gotFooter, err = Inspect(hybridTok, 4096)
	if err != nil {
		t.Fatalf("Inspect hybrid error = %v", err)
	}
	if ver != "xpqc.ed25519-mldsa65" || purpose != "public" || !bytes.Equal(gotFooter, footer) {
		t.Fatalf("Inspect hybrid = (%q, %q, %q)", ver, purpose, gotFooter)
	}

	// Oversized token rejected before decoding
	if _, _, _, err := Inspect(tok, 10); !errors.Is(err, errs.ErrTokenTooLarge) {
		t.Fatalf("expected ErrTokenTooLarge, got %v", err)
	}

	// Invalid tokens
	for _, bad := range []string{
		"",
		"v4",
		"v4.local.",
		"v4.local.abc.",
		".local.abc",
		"v4..abc",
		"v4.local.abc.def.ghi",
		"v4.local.abc.====",
		"v4.local.abc.YW\nJj",
		"v4.local.abc." + encoding.Encode([]byte("x")) + ".extra",
	} {
		if _, _, _, err := Inspect(bad, 4096); err == nil {
			t.Fatalf("Inspect(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestDecodeKeyPayload(t *testing.T) {
	raw := []byte("0123456789abcdef")
	s := "k4.test." + encoding.Encode(raw)
	got, err := DecodeKeyPayload(s, "k4.test.", len(raw))
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("DecodeKeyPayload = (%q, %v)", got, err)
	}
	if _, err := DecodeKeyPayload(s, "k4.other.", len(raw)); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("wrong header = %v", err)
	}
	if _, err := DecodeKeyPayload(s, "k4.test.", 32); !errors.Is(err, errs.ErrInvalidKey) {
		t.Fatalf("wrong len = %v", err)
	}
	if _, err := DecodeKeyPayload("k4.test."+strings.Repeat("A", 4)+".extra", "k4.test.", -1); !errors.Is(err, errs.ErrInvalidToken) {
		t.Fatalf("extra dot = %v", err)
	}
}
