//go:build go1.27

package v6

import (
	"crypto/rand"
	"fmt"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	"github.com/alexno10/pase2go/internal/tokenfmt"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20"
)

const (
	pieTagSize   = 32
	pieNonceSize = 32
	pieOverhead  = pieTagSize + pieNonceSize
	pieSplitSize = 56 // 32-byte Ek || 24-byte XChaCha20 nonce n2
)

// WrapLocalPIE wraps a v6.SymmetricKey using wrappingKey under the experimental
// Sodium-family PIE protocol (xk6.local-wrap.pie: XChaCha20 + BLAKE2b).
func WrapLocalPIE(key, wrappingKey SymmetricKey) (string, error) {
	var ptk, wk [SymmetricKeySize]byte
	if !key.copyBytes(&ptk) {
		return "", fmt.Errorf("%w: uninitialized target key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(ptk[:])
	if !wrappingKey.copyBytes(&wk) {
		return "", fmt.Errorf("%w: uninitialized wrapping key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(wk[:])
	return wrapPIE(LocalWrapPIEHeader, ptk[:], wk[:])
}

// UnwrapLocalPIE authenticates and unwraps an xk6.local-wrap.pie key string.
func UnwrapLocalPIE(s string, wrappingKey SymmetricKey) (SymmetricKey, error) {
	var wk [SymmetricKeySize]byte
	if !wrappingKey.copyBytes(&wk) {
		return SymmetricKey{}, fmt.Errorf("%w: uninitialized wrapping key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(wk[:])
	ptk, err := unwrapPIE(LocalWrapPIEHeader, s, wk[:], SymmetricKeySize)
	if err != nil {
		return SymmetricKey{}, err
	}
	defer encoding.ZeroBytes(ptk)
	return SymmetricKeyFromBytes(ptk)
}

// WrapSecretPIE wraps an ML-DSA-44 SecretKey seed under xk6.secret-wrap.pie.
func WrapSecretPIE(key SecretKey, wrappingKey SymmetricKey) (string, error) {
	var seed [SeedSize]byte
	if !key.copySeed(&seed) {
		return "", fmt.Errorf("%w: uninitialized secret key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(seed[:])
	var wk [SymmetricKeySize]byte
	if !wrappingKey.copyBytes(&wk) {
		return "", fmt.Errorf("%w: uninitialized wrapping key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(wk[:])
	return wrapPIE(SecretWrapPIEHeader, seed[:], wk[:])
}

// UnwrapSecretPIE authenticates and unwraps an xk6.secret-wrap.pie key string.
func UnwrapSecretPIE(s string, wrappingKey SymmetricKey) (SecretKey, error) {
	var wk [SymmetricKeySize]byte
	if !wrappingKey.copyBytes(&wk) {
		return SecretKey{}, fmt.Errorf("%w: uninitialized wrapping key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(wk[:])
	ptk, err := unwrapPIE(SecretWrapPIEHeader, s, wk[:], SeedSize)
	if err != nil {
		return SecretKey{}, err
	}
	defer encoding.ZeroBytes(ptk)
	return SecretKeyFromSeed(ptk)
}

func derivePIEEncryptKeys(wk, nonce []byte, dst *[pieSplitSize]byte) error {
	h, err := blake2b.New(pieSplitSize, wk)
	if err != nil {
		return fmt.Errorf("v6: blake2b init: %w", err)
	}
	_, _ = h.Write([]byte{0x80})
	_, _ = h.Write(nonce)
	h.Sum(dst[:0])
	return nil
}

func derivePIEAuthKey(wk, nonce []byte, dst *[32]byte) error {
	h, err := blake2b.New(32, wk)
	if err != nil {
		return fmt.Errorf("v6: blake2b init: %w", err)
	}
	_, _ = h.Write([]byte{0x81})
	_, _ = h.Write(nonce)
	h.Sum(dst[:0])
	return nil
}

func computePIETag(authKey []byte, header string, nonce, ciphertext []byte, dst *[pieTagSize]byte) error {
	h, err := blake2b.New(pieTagSize, authKey)
	if err != nil {
		return fmt.Errorf("v6: blake2b mac init: %w", err)
	}
	_, _ = h.Write([]byte(header))
	_, _ = h.Write(nonce)
	_, _ = h.Write(ciphertext)
	h.Sum(dst[:0])
	return nil
}

func wrapPIE(header string, ptk, wk []byte) (string, error) {
	var nonce [pieNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("v6: generate pie nonce: %w", err)
	}

	var encTmp [pieSplitSize]byte
	var authKey [32]byte
	defer encoding.ZeroBytes(encTmp[:])
	defer encoding.ZeroBytes(authKey[:])

	if err := derivePIEEncryptKeys(wk, nonce[:], &encTmp); err != nil {
		return "", err
	}
	if err := derivePIEAuthKey(wk, nonce[:], &authKey); err != nil {
		return "", err
	}

	out := make([]byte, pieOverhead+len(ptk))
	copy(out[pieTagSize:pieOverhead], nonce[:])
	ciphertext := out[pieOverhead:]

	c, err := chacha20.NewUnauthenticatedCipher(encTmp[:32], encTmp[32:pieSplitSize])
	if err != nil {
		return "", fmt.Errorf("v6: xchacha20 init: %w", err)
	}
	c.XORKeyStream(ciphertext, ptk)

	var tag [pieTagSize]byte
	if err := computePIETag(authKey[:], header, nonce[:], ciphertext, &tag); err != nil {
		return "", err
	}
	copy(out[:pieTagSize], tag[:])

	return header + encoding.Encode(out), nil
}

func unwrapPIE(header, s string, wk []byte, expectedKeyLen int) ([]byte, error) {
	raw, err := tokenfmt.DecodeKeyPayload(s, header, pieOverhead+expectedKeyLen)
	if err != nil {
		return nil, err
	}
	tag := raw[:pieTagSize]
	nonce := raw[pieTagSize:pieOverhead]
	ciphertext := raw[pieOverhead:]

	var authKey [32]byte
	defer encoding.ZeroBytes(authKey[:])
	if err := derivePIEAuthKey(wk, nonce, &authKey); err != nil {
		return nil, err
	}

	var expectedTag [pieTagSize]byte
	if err := computePIETag(authKey[:], header, nonce, ciphertext, &expectedTag); err != nil {
		return nil, err
	}
	if !encoding.ConstantTimeEqual(tag, expectedTag[:]) {
		return nil, errs.ErrInvalidMAC
	}

	var encTmp [pieSplitSize]byte
	defer encoding.ZeroBytes(encTmp[:])
	if err := derivePIEEncryptKeys(wk, nonce, &encTmp); err != nil {
		return nil, err
	}

	c, err := chacha20.NewUnauthenticatedCipher(encTmp[:32], encTmp[32:pieSplitSize])
	if err != nil {
		return nil, fmt.Errorf("v6: xchacha20 init: %w", err)
	}
	ptk := make([]byte, len(ciphertext))
	c.XORKeyStream(ptk, ciphertext)
	return ptk, nil
}
