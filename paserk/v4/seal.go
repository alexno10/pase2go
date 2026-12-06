package paserk

import (
	"crypto/rand"
	"fmt"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/curve25519"
)

// SealHeader is the PASERK k4.seal header prefix.
const SealHeader = "k4.seal."

const (
	sealTagSize     = 32
	sealEPKSize     = 32
	sealEDKSize     = 32
	sealPayloadSize = sealTagSize + sealEPKSize + sealEDKSize // 96 bytes
	sealNonceSize   = 24
)

var sealHeaderBytes = []byte(SealHeader)

// Seal asymmetrically encrypts a v4.SymmetricKey (pdk) under a recipient's
// Ed25519 v4.PublicKey using birational X25519 PKE (k4.seal).
func Seal(pdk v4.SymmetricKey, pk v4.PublicKey) (string, error) {
	pdkBytes := pdk.ExportBytes()
	if len(pdkBytes) != v4.SymmetricKeySize {
		return "", fmt.Errorf("%w: symmetric key must be %d bytes", errs.ErrInvalidKey, v4.SymmetricKeySize)
	}
	defer encoding.ZeroBytes(pdkBytes)

	pkBytes := pk.ExportBytes()
	if len(pkBytes) != v4.PublicKeySize {
		return "", fmt.Errorf("%w: public key must be %d bytes", errs.ErrInvalidKey, v4.PublicKeySize)
	}

	xpk, err := ed25519PubToX25519(pkBytes)
	if err != nil {
		return "", err
	}

	var esk [32]byte
	defer encoding.ZeroBytes(esk[:])
	if _, err := rand.Read(esk[:]); err != nil {
		return "", fmt.Errorf("paserk: generate ephemeral key: %w", err)
	}

	epk, err := curve25519.X25519(esk[:], curve25519.Basepoint)
	if err != nil {
		return "", fmt.Errorf("paserk: ephemeral basepoint mult: %w", err)
	}
	xk, err := curve25519.X25519(esk[:], xpk[:])
	if err != nil {
		return "", fmt.Errorf("%w: x25519 shared secret failed", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(xk)

	var encKey, authKey [32]byte
	var nonce [sealNonceSize]byte
	defer encoding.ZeroBytes(encKey[:])
	defer encoding.ZeroBytes(authKey[:])

	if err := deriveSealKey(0x01, xk, epk, xpk[:], &encKey); err != nil {
		return "", err
	}
	if err := deriveSealKey(0x02, xk, epk, xpk[:], &authKey); err != nil {
		return "", err
	}
	if err := deriveSealNonce(epk, xpk[:], &nonce); err != nil {
		return "", err
	}

	out := make([]byte, sealPayloadSize)
	copy(out[sealTagSize:sealTagSize+sealEPKSize], epk)
	edk := out[sealTagSize+sealEPKSize:]

	cipher, err := chacha20.NewUnauthenticatedCipher(encKey[:], nonce[:])
	if err != nil {
		return "", fmt.Errorf("paserk: xchacha20 init: %w", err)
	}
	cipher.XORKeyStream(edk, pdkBytes)

	var tag [sealTagSize]byte
	if err := computeSealTag(authKey[:], epk, edk, &tag); err != nil {
		return "", err
	}
	copy(out[:sealTagSize], tag[:])

	return SealHeader + encoding.Encode(out), nil
}

// Unseal authenticates and unseals a k4.seal PASERK string using the recipient's
// Ed25519 v4.SecretKey.
func Unseal(s string, sk v4.SecretKey) (v4.SymmetricKey, error) {
	skBytes := sk.ExportBytes()
	if len(skBytes) != v4.SecretKeySize {
		return v4.SymmetricKey{}, fmt.Errorf("%w: secret key must be %d bytes", errs.ErrInvalidKey, v4.SecretKeySize)
	}
	defer encoding.ZeroBytes(skBytes)

	raw, err := decodeWithHeader(s, SealHeader, sealPayloadSize)
	if err != nil {
		return v4.SymmetricKey{}, err
	}

	tag := raw[:sealTagSize]
	epk := raw[sealTagSize : sealTagSize+sealEPKSize]
	edk := raw[sealTagSize+sealEPKSize:]

	xsk := ed25519PrivToX25519(skBytes)
	defer encoding.ZeroBytes(xsk[:])

	xpk, err := curve25519.X25519(xsk[:], curve25519.Basepoint)
	if err != nil {
		return v4.SymmetricKey{}, fmt.Errorf("%w: derive x25519 public key", errs.ErrInvalidKey)
	}
	xk, err := curve25519.X25519(xsk[:], epk)
	if err != nil {
		return v4.SymmetricKey{}, fmt.Errorf("%w: invalid ephemeral public key", errs.ErrInvalidToken)
	}
	defer encoding.ZeroBytes(xk)

	var authKey [32]byte
	defer encoding.ZeroBytes(authKey[:])
	if err := deriveSealKey(0x02, xk, epk, xpk, &authKey); err != nil {
		return v4.SymmetricKey{}, err
	}

	var expectedTag [sealTagSize]byte
	if err := computeSealTag(authKey[:], epk, edk, &expectedTag); err != nil {
		return v4.SymmetricKey{}, err
	}
	if !encoding.ConstantTimeEqual(tag, expectedTag[:]) {
		return v4.SymmetricKey{}, errs.ErrInvalidMAC
	}

	var encKey [32]byte
	var nonce [sealNonceSize]byte
	defer encoding.ZeroBytes(encKey[:])

	if err := deriveSealKey(0x01, xk, epk, xpk, &encKey); err != nil {
		return v4.SymmetricKey{}, err
	}
	if err := deriveSealNonce(epk, xpk, &nonce); err != nil {
		return v4.SymmetricKey{}, err
	}

	cipher, err := chacha20.NewUnauthenticatedCipher(encKey[:], nonce[:])
	if err != nil {
		return v4.SymmetricKey{}, fmt.Errorf("paserk: xchacha20 init: %w", err)
	}
	var pdk [v4.SymmetricKeySize]byte
	defer encoding.ZeroBytes(pdk[:])
	cipher.XORKeyStream(pdk[:], edk)

	return v4.SymmetricKeyFromBytes(pdk[:])
}

func deriveSealKey(prefix byte, xk, epk, xpk []byte, dst *[32]byte) error {
	h, err := blake2b.New(32, nil)
	if err != nil {
		return fmt.Errorf("paserk: blake2b init: %w", err)
	}
	_, _ = h.Write([]byte{prefix})
	_, _ = h.Write(sealHeaderBytes)
	_, _ = h.Write(xk)
	_, _ = h.Write(epk)
	_, _ = h.Write(xpk)
	h.Sum(dst[:0])
	return nil
}

func deriveSealNonce(epk, xpk []byte, dst *[sealNonceSize]byte) error {
	h, err := blake2b.New(sealNonceSize, nil)
	if err != nil {
		return fmt.Errorf("paserk: blake2b nonce init: %w", err)
	}
	_, _ = h.Write(epk)
	_, _ = h.Write(xpk)
	h.Sum(dst[:0])
	return nil
}

func computeSealTag(authKey, epk, edk []byte, dst *[sealTagSize]byte) error {
	h, err := blake2b.New(sealTagSize, authKey)
	if err != nil {
		return fmt.Errorf("paserk: blake2b mac init: %w", err)
	}
	_, _ = h.Write(sealHeaderBytes)
	_, _ = h.Write(epk)
	_, _ = h.Write(edk)
	h.Sum(dst[:0])
	return nil
}
