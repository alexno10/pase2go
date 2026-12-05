package pae

import (
	"bytes"
	"testing"
)

func TestEncodeSpecVectors(t *testing.T) {
	tests := []struct {
		name   string
		pieces [][]byte
		want   []byte
	}{
		{
			name:   "empty_array",
			pieces: nil,
			want:   []byte("\x00\x00\x00\x00\x00\x00\x00\x00"),
		},
		{
			name:   "single_empty_piece",
			pieces: [][]byte{{}},
			want:   []byte("\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
		},
		{
			name:   "single_test_piece",
			pieces: [][]byte{[]byte("test")},
			want:   []byte("\x01\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00test"),
		},
		{
			name:   "multi_piece",
			pieces: [][]byte{[]byte("v4.local."), []byte("ab"), {}, []byte("xyz")},
			want: []byte(
				"\x04\x00\x00\x00\x00\x00\x00\x00" +
					"\x09\x00\x00\x00\x00\x00\x00\x00v4.local." +
					"\x02\x00\x00\x00\x00\x00\x00\x00ab" +
					"\x00\x00\x00\x00\x00\x00\x00\x00" +
					"\x03\x00\x00\x00\x00\x00\x00\x00xyz",
			),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Encode(tc.pieces...)
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("Encode() = %x, want %x", got, tc.want)
			}

			var buf bytes.Buffer
			if err := WriteTo(&buf, tc.pieces...); err != nil {
				t.Fatalf("WriteTo() error = %v", err)
			}
			if !bytes.Equal(buf.Bytes(), tc.want) {
				t.Fatalf("WriteTo() = %x, want %x", buf.Bytes(), tc.want)
			}
		})
	}
}

func TestEncodeSingleAllocation(t *testing.T) {
	h := []byte("v4.local.")
	n := make([]byte, 32)
	c := make([]byte, 64)
	f := []byte("footer")
	i := []byte("implicit")

	allocs := testing.AllocsPerRun(100, func() {
		out := Encode(h, n, c, f, i)
		if len(out) == 0 {
			t.Fatal("unexpected empty output")
		}
	})
	if allocs != 1 {
		t.Fatalf("AllocsPerRun(Encode) = %v, want 1", allocs)
	}
}

func TestWriteToZeroAllocation(t *testing.T) {
	var buf bytes.Buffer
	buf.Grow(256)
	var scratch [8]byte
	h := []byte("v4.local.")
	n := make([]byte, 32)
	c := make([]byte, 64)
	f := []byte("footer")
	i := []byte("implicit")

	allocs := testing.AllocsPerRun(100, func() {
		buf.Reset()
		if err := WriteToWithScratch(&buf, &scratch, h, n, c, f, i); err != nil {
			t.Fatalf("WriteToWithScratch error: %v", err)
		}
	})
	if allocs != 0 {
		t.Fatalf("AllocsPerRun(WriteToWithScratch) = %v, want 0", allocs)
	}
}

func TestAppendEncodeZeroAllocation(t *testing.T) {
	var stack [256]byte
	h := []byte("v4.public.")
	m := make([]byte, 64)
	f := []byte("footer")
	i := []byte("implicit")

	want := Encode(h, m, f, i)
	got := AppendEncode(stack[:0], h, m, f, i)
	if !bytes.Equal(got, want) {
		t.Fatalf("AppendEncode mismatch: got %x, want %x", got, want)
	}

	allocs := testing.AllocsPerRun(100, func() {
		out := AppendEncode(stack[:0], h, m, f, i)
		if len(out) == 0 {
			t.Fatal("unexpected empty output")
		}
	})
	if allocs != 0 {
		t.Fatalf("AllocsPerRun(AppendEncode) = %v, want 0", allocs)
	}
}
