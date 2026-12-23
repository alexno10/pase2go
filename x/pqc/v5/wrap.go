//go:build go1.27

package v5

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"fmt"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	"github.com/alexno10/pase2go/internal/tokenfmt"
)

const (
	pieTagSize   = 48 // HMAC-SHA384
	pieNonceSize = 32
	pieOverhead  = pieTagSize + pieNonceSize
)

// WrapLocalPIE wraps a v5.SymmetricKey using wrappingKey under the experimental
// NIST-family PIE protocol (xk5.local-wrap.pie: AES-256-CTR + HMAC-SHA384).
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

// UnwrapLocalPIE authenticates and unwraps an xk5.local-wrap.pie key string.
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

// WrapSecretPIE wraps an ML-DSA-87 SecretKey seed under xk5.secret-wrap.pie.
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

// UnwrapSecretPIE authenticates and unwraps an xk5.secret-wrap.pie key string.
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

func derivePIEHMAC(domain byte, wk, nonce []byte, dst *[48]byte) {
	mac := hmac.New(sha512.New384, wk)
	_, _ = mac.Write([]byte{domain})
	_, _ = mac.Write(nonce)
	mac.Sum(dst[:0])
}

func computePIETag(authKey []byte, header string, nonce, ciphertext []byte, dst *[pieTagSize]byte) {
	mac := hmac.New(sha512.New384, authKey)
	_, _ = mac.Write([]byte(header))
	_, _ = mac.Write(nonce)
	_, _ = mac.Write(ciphertext)
	mac.Sum(dst[:0])
}

func wrapPIE(header string, ptk, wk []byte) (string, error) {
	var nonce [pieNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("v5: generate pie nonce: %w", err)
	}

	var encTmp, authKey [48]byte
	defer encoding.ZeroBytes(encTmp[:])
	defer encoding.ZeroBytes(authKey[:])
	derivePIEHMAC(0x80, wk, nonce[:], &encTmp)
	derivePIEHMAC(0x81, wk, nonce[:], &authKey)

	block, err := aes.NewCipher(encTmp[:aesKeySize])
	if err != nil {
		return "", fmt.Errorf("v5: aes init: %w", err)
	}

	out := make([]byte, pieOverhead+len(ptk))
	copy(out[pieTagSize:pieOverhead], nonce[:])
	ciphertext := out[pieOverhead:]
	cipher.NewCTR(block, encTmp[aesKeySize:48]).XORKeyStream(ciphertext, ptk)

	var tag [pieTagSize]byte
	computePIETag(authKey[:], header, nonce[:], ciphertext, &tag)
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

	var authKey [48]byte
	defer encoding.ZeroBytes(authKey[:])
	derivePIEHMAC(0x81, wk, nonce, &authKey)

	var expectedTag [pieTagSize]byte
	computePIETag(authKey[:], header, nonce, ciphertext, &expectedTag)
	if !encoding.ConstantTimeEqual(tag, expectedTag[:]) {
		return nil, errs.ErrInvalidMAC
	}

	var encTmp [48]byte
	defer encoding.ZeroBytes(encTmp[:])
	derivePIEHMAC(0x80, wk, nonce, &encTmp)

	block, err := aes.NewCipher(encTmp[:aesKeySize])
	if err != nil {
		return nil, fmt.Errorf("v5: aes init: %w", err)
	}
	ptk := make([]byte, len(ciphertext))
	cipher.NewCTR(block, encTmp[aesKeySize:48]).XORKeyStream(ptk, ciphertext)
	return ptk, nil
}
