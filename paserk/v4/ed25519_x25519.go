package paserk

import (
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"math/bits"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
)

const mask51 = uint64((1 << 51) - 1)

// fe represents an element of GF(2^255 - 19) in 5x51-bit little-endian limbs.
type fe [5]uint64

// edwardsD is the twisted Edwards curve constant d = -121665 / 121666 mod (2^255 - 19).
var edwardsD = func() fe {
	num := fe{121665}
	den := fe{121666}
	return feSub(fe{}, feMul(num, feInvert(den)))
}()

func feOne() fe {
	return fe{1}
}

func feCarry(x fe) fe {
	c := x[0] >> 51
	x[0] &= mask51
	x[1] += c
	c = x[1] >> 51
	x[1] &= mask51
	x[2] += c
	c = x[2] >> 51
	x[2] &= mask51
	x[3] += c
	c = x[3] >> 51
	x[3] &= mask51
	x[4] += c
	c = x[4] >> 51
	x[4] &= mask51
	x[0] += c * 19
	c = x[0] >> 51
	x[0] &= mask51
	x[1] += c
	return x
}

func feAdd(a, b fe) fe {
	return feCarry(fe{
		a[0] + b[0],
		a[1] + b[1],
		a[2] + b[2],
		a[3] + b[3],
		a[4] + b[4],
	})
}

func feSub(a, b fe) fe {
	// Add 4*p so every limb subtraction stays non-negative for reduced inputs (< 2^52).
	const (
		fourP0 = 4 * ((1 << 51) - 19)
		fourPi = 4 * ((1 << 51) - 1)
	)
	return feCarry(fe{
		a[0] + fourP0 - b[0],
		a[1] + fourPi - b[1],
		a[2] + fourPi - b[2],
		a[3] + fourPi - b[3],
		a[4] + fourPi - b[4],
	})
}

func mac128(lo, hi *uint64, a, b uint64) {
	pHi, pLo := bits.Mul64(a, b)
	sLo, carry := bits.Add64(*lo, pLo, 0)
	*lo = sLo
	*hi += pHi + carry
}

func feMul(a, b fe) fe {
	b1_19 := b[1] * 19
	b2_19 := b[2] * 19
	b3_19 := b[3] * 19
	b4_19 := b[4] * 19

	var tLo, tHi [5]uint64

	mac128(&tLo[0], &tHi[0], a[0], b[0])
	mac128(&tLo[0], &tHi[0], a[1], b4_19)
	mac128(&tLo[0], &tHi[0], a[2], b3_19)
	mac128(&tLo[0], &tHi[0], a[3], b2_19)
	mac128(&tLo[0], &tHi[0], a[4], b1_19)

	mac128(&tLo[1], &tHi[1], a[0], b[1])
	mac128(&tLo[1], &tHi[1], a[1], b[0])
	mac128(&tLo[1], &tHi[1], a[2], b4_19)
	mac128(&tLo[1], &tHi[1], a[3], b3_19)
	mac128(&tLo[1], &tHi[1], a[4], b2_19)

	mac128(&tLo[2], &tHi[2], a[0], b[2])
	mac128(&tLo[2], &tHi[2], a[1], b[1])
	mac128(&tLo[2], &tHi[2], a[2], b[0])
	mac128(&tLo[2], &tHi[2], a[3], b4_19)
	mac128(&tLo[2], &tHi[2], a[4], b3_19)

	mac128(&tLo[3], &tHi[3], a[0], b[3])
	mac128(&tLo[3], &tHi[3], a[1], b[2])
	mac128(&tLo[3], &tHi[3], a[2], b[1])
	mac128(&tLo[3], &tHi[3], a[3], b[0])
	mac128(&tLo[3], &tHi[3], a[4], b4_19)

	mac128(&tLo[4], &tHi[4], a[0], b[4])
	mac128(&tLo[4], &tHi[4], a[1], b[3])
	mac128(&tLo[4], &tHi[4], a[2], b[2])
	mac128(&tLo[4], &tHi[4], a[3], b[1])
	mac128(&tLo[4], &tHi[4], a[4], b[0])

	var r fe
	c := (tHi[0] << 13) | (tLo[0] >> 51)
	r[0] = tLo[0] & mask51

	sumLo, carry := bits.Add64(tLo[1], c, 0)
	sumHi := tHi[1] + carry
	c = (sumHi << 13) | (sumLo >> 51)
	r[1] = sumLo & mask51

	sumLo, carry = bits.Add64(tLo[2], c, 0)
	sumHi = tHi[2] + carry
	c = (sumHi << 13) | (sumLo >> 51)
	r[2] = sumLo & mask51

	sumLo, carry = bits.Add64(tLo[3], c, 0)
	sumHi = tHi[3] + carry
	c = (sumHi << 13) | (sumLo >> 51)
	r[3] = sumLo & mask51

	sumLo, carry = bits.Add64(tLo[4], c, 0)
	sumHi = tHi[4] + carry
	c = (sumHi << 13) | (sumLo >> 51)
	r[4] = sumLo & mask51

	r[0] += c * 19
	c = r[0] >> 51
	r[0] &= mask51
	r[1] += c
	return r
}

func feSquare(a fe) fe {
	return feMul(a, a)
}

func fePowN(a fe, n int) fe {
	r := feSquare(a)
	for i := 1; i < n; i++ {
		r = feSquare(r)
	}
	return r
}

func fePow250(z fe) (z11, z250 fe) {
	z2 := feSquare(z)
	z9 := feMul(fePowN(z2, 2), z)
	z11 = feMul(z9, z2)
	z2_5_0 := feMul(feSquare(z11), z9)
	z2_10_0 := feMul(fePowN(z2_5_0, 5), z2_5_0)
	z2_20_0 := feMul(fePowN(z2_10_0, 10), z2_10_0)
	z2_40_0 := feMul(fePowN(z2_20_0, 20), z2_20_0)
	z2_50_0 := feMul(fePowN(z2_40_0, 10), z2_10_0)
	z2_100_0 := feMul(fePowN(z2_50_0, 50), z2_50_0)
	z2_200_0 := feMul(fePowN(z2_100_0, 100), z2_100_0)
	z250 = feMul(fePowN(z2_200_0, 50), z2_50_0)
	return z11, z250
}

// feInvert computes z^(p-2) mod p = z^(2^255-21) in constant time.
func feInvert(z fe) fe {
	z11, z250 := fePow250(z)
	return feMul(fePowN(z250, 5), z11)
}

// fePow22523 computes z^((p-5)/8) = z^(2^252-3) in constant time.
func fePow22523(z fe) fe {
	_, z250 := fePow250(z)
	return feMul(fePowN(z250, 2), z)
}

func feReduceCanonical(x fe) fe {
	x = feCarry(feCarry(x))
	c := (x[0] + 19) >> 51
	c = (x[1] + c) >> 51
	c = (x[2] + c) >> 51
	c = (x[3] + c) >> 51
	c = (x[4] + c) >> 51

	x[0] += 19 * c
	c = x[0] >> 51
	x[0] &= mask51
	x[1] += c
	c = x[1] >> 51
	x[1] &= mask51
	x[2] += c
	c = x[2] >> 51
	x[2] &= mask51
	x[3] += c
	c = x[3] >> 51
	x[3] &= mask51
	x[4] += c
	x[4] &= mask51
	return x
}

func feBytes(x fe) [32]byte {
	x = feReduceCanonical(x)
	var out [32]byte
	binary.LittleEndian.PutUint64(out[0:8], x[0]|(x[1]<<51))
	binary.LittleEndian.PutUint64(out[8:16], (x[1]>>13)|(x[2]<<38))
	binary.LittleEndian.PutUint64(out[16:24], (x[2]>>26)|(x[3]<<25))
	binary.LittleEndian.PutUint64(out[24:32], (x[3]>>39)|(x[4]<<12))
	return out
}

func feEqual(a, b fe) bool {
	ab := feBytes(a)
	bb := feBytes(b)
	return subtle.ConstantTimeCompare(ab[:], bb[:]) == 1
}

func feIsZero(a fe) bool {
	return feEqual(a, fe{})
}

// lowOrderX25519U lists all canonical non-identity Curve25519 Montgomery
// u-coordinates of low-order torsion points (orders 2, 4, and 8).
var lowOrderX25519U = [4][32]byte{
	// u = 0 (order 2, corresponds to Ed25519 (0, -1))
	{},
	// u = 1 (order 4, corresponds to Ed25519 (±sqrt(-1), 0))
	{1},
	// order 8 (little-endian canonical u-coordinates)
	{
		0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae,
		0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
		0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd,
		0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
	},
	{
		0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24,
		0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
		0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86,
		0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
	},
}

func isLowOrderX25519(u [32]byte) bool {
	var hit int
	for i := range lowOrderX25519U {
		hit |= subtle.ConstantTimeCompare(u[:], lowOrderX25519U[i][:])
	}
	return hit == 1
}

// ed25519YFromBytes decodes the 255-bit little-endian y-coordinate and x sign bit
// of an Ed25519 public key, validating in constant time that y < 2^255 - 19.
func ed25519YFromBytes(b []byte) (fe, byte, bool) {
	if len(b) != v4.PublicKeySize {
		return fe{}, 0, false
	}
	var buf [32]byte
	copy(buf[:], b)
	signBit := (buf[31] >> 7) & 1
	buf[31] &= 0x7f // clear x sign bit

	w0 := binary.LittleEndian.Uint64(buf[0:8])
	w1 := binary.LittleEndian.Uint64(buf[8:16])
	w2 := binary.LittleEndian.Uint64(buf[16:24])
	w3 := binary.LittleEndian.Uint64(buf[24:32])

	y := fe{
		w0 & mask51,
		((w0 >> 51) | (w1 << 13)) & mask51,
		((w1 >> 38) | (w2 << 26)) & mask51,
		((w2 >> 25) | (w3 << 39)) & mask51,
		(w3 >> 12) & mask51,
	}

	// y is already < 2^255; it is canonical (< 2^255 - 19) iff y + 19 < 2^255.
	c := (y[0] + 19) >> 51
	c = (y[1] + c) >> 51
	c = (y[2] + c) >> 51
	c = (y[3] + c) >> 51
	c = (y[4] + c) >> 51
	return y, signBit, subtle.ConstantTimeEq(int32(c), 0) == 1
}

func isValidEd25519Point(y fe) bool {
	one := feOne()
	if feIsZero(feSub(one, y)) {
		return false // identity point (0, 1) has pole at 1 - y = 0
	}
	y2 := feSquare(y)
	u := feSub(y2, one)                  // u = y^2 - 1
	v := feAdd(feMul(edwardsD, y2), one) // v = d*y^2 + 1
	v3 := feMul(feSquare(v), v)          // v^3
	v7 := feMul(feSquare(v3), v)         // v^7
	uv3 := feMul(u, v3)                  // u * v^3
	uv7 := feMul(u, v7)                  // u * v^7
	x := feMul(uv3, fePow22523(uv7))     // candidate sqrt(u/v)
	vx2 := feMul(v, feSquare(x))
	negU := feSub(fe{}, u)

	okPos := feEqual(vx2, u)
	okNeg := feEqual(vx2, negU)
	return okPos || okNeg
}

// ed25519PubToX25519 maps an Ed25519 public key to its birationally-equivalent
// X25519 Montgomery u-coordinate: u = (1 + y) / (1 - y) mod (2^255 - 19).
// It rejects non-canonical encodings (including x == 0 with signBit == 1),
// off-curve points, the identity point, and all low-order torsion points.
func ed25519PubToX25519(pk []byte) ([32]byte, error) {
	y, signBit, canonical := ed25519YFromBytes(pk)
	if !canonical || !isValidEd25519Point(y) {
		return [32]byte{}, fmt.Errorf("%w: invalid Ed25519 public key for X25519 conversion", errs.ErrInvalidKey)
	}
	one := feOne()
	// RFC 8032 Section 5.1.3: x == 0 (which happens when y == -1 mod p, i.e. 1+y == 0)
	// with signBit == 1 is non-canonical.
	num := feAdd(one, y)
	if feIsZero(num) && signBit != 0 {
		return [32]byte{}, fmt.Errorf("%w: non-canonical Ed25519 point encoding", errs.ErrInvalidKey)
	}
	den := feSub(one, y)
	u := feMul(num, feInvert(den))
	uBytes := feBytes(u)
	if isLowOrderX25519(uBytes) {
		return [32]byte{}, fmt.Errorf("%w: low-order Ed25519 public key rejected", errs.ErrInvalidKey)
	}
	return uBytes, nil
}

// ed25519PrivToX25519 derives the clamped X25519 scalar from a 64-byte Ed25519 private key.
func ed25519PrivToX25519(sk []byte) [32]byte {
	h := sha512.Sum512(sk[:v4.SeedSize])
	var xsk [32]byte
	copy(xsk[:], h[:32])
	encoding.ZeroBytes(h[:])
	xsk[0] &= 248
	xsk[31] &= 127
	xsk[31] |= 64
	return xsk
}
