// Package pae implements Pre-Authentication Encoding (PAE) per the PASETO specification.
package pae

import (
	"encoding/binary"
	"io"
	"slices"
)

const msbClearMask = uint64(0x7fffffffffffffff)

func putLE64(dst []byte, n int) {
	binary.LittleEndian.PutUint64(dst, uint64(n)&msbClearMask)
}

func encodedSize(pieces [][]byte) int {
	total := 8 + len(pieces)*8
	for _, p := range pieces {
		total += len(p)
	}
	return total
}

func writeInto(dst []byte, pieces [][]byte) {
	putLE64(dst[:8], len(pieces))
	offset := 8
	for _, p := range pieces {
		putLE64(dst[offset:offset+8], len(p))
		offset += 8
		offset += copy(dst[offset:], p)
	}
}

// Encode encodes pieces using PASETO Pre-Authentication Encoding (PAE)
// into a single pre-sized byte slice.
func Encode(pieces ...[]byte) []byte {
	out := make([]byte, encodedSize(pieces))
	writeInto(out, pieces)
	return out
}

// AppendEncode appends the PAE encoding of pieces to dst and returns the extended slice.
// Providing a stack-allocated buffer (e.g. buf[:0]) avoids heap allocations when it fits.
func AppendEncode(dst []byte, pieces ...[]byte) []byte {
	total := encodedSize(pieces)
	start := len(dst)
	out := slices.Grow(dst, total)[:start+total]
	writeInto(out[start:], pieces)
	return out
}

// WriteTo streams the PAE encoding of pieces directly to w.
func WriteTo(w io.Writer, pieces ...[]byte) error {
	var scratch [8]byte
	return WriteToWithScratch(w, &scratch, pieces...)
}

// WriteToWithScratch streams the PAE encoding of pieces directly to w using
// caller-provided scratch space to avoid allocating per call.
func WriteToWithScratch(w io.Writer, scratch *[8]byte, pieces ...[]byte) error {
	putLE64(scratch[:], len(pieces))
	if _, err := w.Write(scratch[:]); err != nil {
		return err
	}
	for _, p := range pieces {
		putLE64(scratch[:], len(p))
		if _, err := w.Write(scratch[:]); err != nil {
			return err
		}
		if len(p) > 0 {
			if _, err := w.Write(p); err != nil {
				return err
			}
		}
	}
	return nil
}
