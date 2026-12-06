package paserk

import (
	"crypto/rand"
	"fmt"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20"
)

// PASERK v4 PIE symmetric key-wrapping headers.
const (
	LocalWrapPIEHeader  = "k4.local-wrap.pie."
	SecretWrapPIEHeader = "k4.secret-wrap.pie."
)

const (
	pieTagSize   = 32
	pieNonceSize = 32
	pieOverhead  = pieTagSize + pieNonceSize
	pieSplitSize = 56 // 32-byte Ek || 24-byte XChaCha20 nonce n2
)

// WrapLocalPIE wraps a v4.SymmetricKey using wrappingKey under the PIE protocol (k4.local-wrap.pie).
func WrapLocalPIE(key, wrappingKey v4.SymmetricKey) (string, error) {
	ptk := key.ExportBytes()
	if len(ptk) != v4.SymmetricKeySize {
		return "", fmt.Errorf("%w: target key must be %d bytes", errs.ErrInvalidKey, v4.SymmetricKeySize)
	}
	defer encoding.ZeroBytes(ptk)

	wk := wrappingKey.ExportBytes()
	if len(wk) != v4.SymmetricKeySize {
		return "", fmt.Errorf("%w: wrapping key must be %d bytes", errs.ErrInvalidKey, v4.SymmetricKeySize)
	}
	defer encoding.ZeroBytes(wk)

	return wrapPIE(LocalWrapPIEHeader, ptk, wk)
}

// UnwrapLocalPIE authenticates and unwraps a k4.local-wrap.pie PASERK string.
func UnwrapLocalPIE(s string, wrappingKey v4.SymmetricKey) (v4.SymmetricKey, error) {
	wk := wrappingKey.ExportBytes()
	if len(wk) != v4.SymmetricKeySize {
		return v4.SymmetricKey{}, fmt.Errorf("%w: wrapping key must be %d bytes", errs.ErrInvalidKey, v4.SymmetricKeySize)
	}
	defer encoding.ZeroBytes(wk)

	ptk, err := unwrapPIE(LocalWrapPIEHeader, s, wk, v4.SymmetricKeySize)
	if err != nil {
		return v4.SymmetricKey{}, err
	}
	defer encoding.ZeroBytes(ptk)
	return v4.SymmetricKeyFromBytes(ptk)
}

// WrapSecretPIE wraps an Ed25519 v4.SecretKey using wrappingKey under the PIE protocol (k4.secret-wrap.pie).
func WrapSecretPIE(key v4.SecretKey, wrappingKey v4.SymmetricKey) (string, error) {
	ptk := key.ExportBytes()
	if len(ptk) != v4.SecretKeySize {
		return "", fmt.Errorf("%w: target secret key must be %d bytes", errs.ErrInvalidKey, v4.SecretKeySize)
	}
	defer encoding.ZeroBytes(ptk)

	wk := wrappingKey.ExportBytes()
	if len(wk) != v4.SymmetricKeySize {
		return "", fmt.Errorf("%w: wrapping key must be %d bytes", errs.ErrInvalidKey, v4.SymmetricKeySize)
	}
	defer encoding.ZeroBytes(wk)

	return wrapPIE(SecretWrapPIEHeader, ptk, wk)
}

// UnwrapSecretPIE authenticates and unwraps a k4.secret-wrap.pie PASERK string.
func UnwrapSecretPIE(s string, wrappingKey v4.SymmetricKey) (v4.SecretKey, error) {
	wk := wrappingKey.ExportBytes()
	if len(wk) != v4.SymmetricKeySize {
		return v4.SecretKey{}, fmt.Errorf("%w: wrapping key must be %d bytes", errs.ErrInvalidKey, v4.SymmetricKeySize)
	}
	defer encoding.ZeroBytes(wk)

	ptk, err := unwrapPIE(SecretWrapPIEHeader, s, wk, v4.SecretKeySize)
	if err != nil {
		return v4.SecretKey{}, err
	}
	defer encoding.ZeroBytes(ptk)
	return v4.SecretKeyFromBytes(ptk)
}

func wrapPIE(header string, ptk, wk []byte) (string, error) {
	var nonce [pieNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("paserk: generate nonce: %w", err)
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

	cipher, err := chacha20.NewUnauthenticatedCipher(encTmp[:32], encTmp[32:pieSplitSize])
	if err != nil {
		return "", fmt.Errorf("paserk: xchacha20 init: %w", err)
	}
	cipher.XORKeyStream(ciphertext, ptk)

	var tag [pieTagSize]byte
	if err := computePIETag(authKey[:], header, nonce[:], ciphertext, &tag); err != nil {
		return "", err
	}
	copy(out[:pieTagSize], tag[:])

	return header + encoding.Encode(out), nil
}

func unwrapPIE(header, s string, wk []byte, expectedKeyLen int) ([]byte, error) {
	raw, err := decodeWithHeader(s, header, pieOverhead+expectedKeyLen)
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

	cipher, err := chacha20.NewUnauthenticatedCipher(encTmp[:32], encTmp[32:pieSplitSize])
	if err != nil {
		return nil, fmt.Errorf("paserk: xchacha20 init: %w", err)
	}
	ptk := make([]byte, len(ciphertext))
	cipher.XORKeyStream(ptk, ciphertext)
	return ptk, nil
}

func derivePIEEncryptKeys(wk, nonce []byte, dst *[pieSplitSize]byte) error {
	h, err := blake2b.New(pieSplitSize, wk)
	if err != nil {
		return fmt.Errorf("paserk: blake2b init: %w", err)
	}
	_, _ = h.Write([]byte{0x80})
	_, _ = h.Write(nonce)
	h.Sum(dst[:0])
	return nil
}

func derivePIEAuthKey(wk, nonce []byte, dst *[32]byte) error {
	h, err := blake2b.New(32, wk)
	if err != nil {
		return fmt.Errorf("paserk: blake2b init: %w", err)
	}
	_, _ = h.Write([]byte{0x81})
	_, _ = h.Write(nonce)
	h.Sum(dst[:0])
	return nil
}

func computePIETag(authKey []byte, header string, nonce, ciphertext []byte, dst *[pieTagSize]byte) error {
	h, err := blake2b.New(pieTagSize, authKey)
	if err != nil {
		return fmt.Errorf("paserk: blake2b mac init: %w", err)
	}
	_, _ = h.Write([]byte(header))
	_, _ = h.Write(nonce)
	_, _ = h.Write(ciphertext)
	h.Sum(dst[:0])
	return nil
}
