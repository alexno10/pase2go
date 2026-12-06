package encoding

import (
	"bytes"
	"errors"
	"testing"

	"github.com/alexno10/pase2go/internal/errs"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	lengths := []int{0, 1, 2, 3, 4, 32, 64, 127}
	for _, n := range lengths {
		src := make([]byte, n)
		for i := range src {
			src[i] = byte((i*37 + 11) & 0xff)
		}

		enc := Encode(src)
		dec, err := Decode(enc)
		if err != nil {
			t.Fatalf("Decode(len=%d) unexpected error: %v", n, err)
		}
		if !bytes.Equal(dec, src) {
			t.Fatalf("round-trip mismatch for len=%d: got %x, want %x", n, dec, src)
		}

		buf := make([]byte, EncodedLen(len(src)))
		bufOut := EncodeToBuf(buf, src)
		if string(bufOut) != enc {
			t.Fatalf("EncodeToBuf mismatch: got %q, want %q", bufOut, enc)
		}
	}
}

func TestDecodeRejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{name: "padding_single", input: "YWI="},
		{name: "padding_double", input: "YQ=="},
		{name: "trailing_bits_4", input: "Qh"},
		{name: "trailing_bits_4_short", input: "AB"},
		{name: "trailing_bits_2", input: "AAB"},
		{name: "trailing_bits_4_long", input: "AAABAB"},
		{name: "trailing_bits_2_long", input: "AAABAAB"},
		{name: "std_plus", input: "ab+d"},
		{name: "std_slash", input: "ab/d"},
		{name: "space", input: "YW Jj"},
		{name: "tab", input: "YW\tJj"},
		{name: "newline", input: "YW\nJj"},
		{name: "carriage_return", input: "YW\rJj"},
		{name: "crlf", input: "YWJj\r\n"},
		{name: "non_ascii", input: "YWJ\u00e9"},
		{name: "single_char", input: "A"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decode(tc.input)
			if err == nil {
				t.Fatalf("Decode(%q) unexpectedly succeeded", tc.input)
			}
			if !errors.Is(err, errs.ErrInvalidEncoding) {
				t.Fatalf("Decode(%q) error = %v, want ErrInvalidEncoding", tc.input, err)
			}
		})
	}
}

func TestZeroBytes(t *testing.T) {
	ZeroBytes(nil)
	ZeroBytes([]byte{})

	buf := []byte{1, 2, 3, 4, 5, 255}
	ZeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("buf[%d] = %d, want 0", i, b)
		}
	}
}

func TestConstantTimeEqual(t *testing.T) {
	if !ConstantTimeEqual(nil, nil) {
		t.Fatal("nil slices should be equal")
	}
	if !ConstantTimeEqual([]byte("abc"), []byte("abc")) {
		t.Fatal("equal slices returned false")
	}
	if ConstantTimeEqual([]byte("abc"), []byte("abd")) {
		t.Fatal("different contents returned true")
	}
	if ConstantTimeEqual([]byte("abc"), []byte("abcd")) {
		t.Fatal("different lengths returned true")
	}
}
