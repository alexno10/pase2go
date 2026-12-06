//go:build go1.27

package v5

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"fmt"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	"github.com/alexno10/pase2go/internal/pae"
)

// LocalHeader is the draft PASETO v5.local token header prefix.
const LocalHeader = "v5.local."

const (
	localNonceSize = 32
	localTagSize   = 48 // HMAC-SHA384
	splitKeySize   = 48 // 32-byte Ek || 16-byte AES-256-CTR initial counter block n2
	aesKeySize     = 32

	infoEncryptPrefix = "paseto-encryption-key"
	infoAuthPrefix    = "paseto-auth-key-for-aead"
)

var localHeaderBytes = []byte(LocalHeader)

// Encrypt encrypts payload with key, optional footer, and optional implicit
// assertion into a draft v5.local token string.
func Encrypt(key SymmetricKey, payload, footer, implicit []byte) (string, error) {
	if len(key.material) != SymmetricKeySize {
		return "", fmt.Errorf("%w: uninitialized symmetric key", errs.ErrInvalidKey)
	}
	var nonce [localNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("v5: generate nonce: %w", err)
	}
	return encryptWithNonce(key, payload, footer, implicit, nonce[:])
}

func encryptWithNonce(key SymmetricKey, payload, footer, implicit, nonce []byte) (string, error) {
	if len(key.material) != SymmetricKeySize {
		return "", fmt.Errorf("%w: uninitialized symmetric key", errs.ErrInvalidKey)
	}
	if len(nonce) != localNonceSize {
		return "", fmt.Errorf("%w: nonce must be %d bytes", errs.ErrInvalidToken, localNonceSize)
	}

	encTmp, err := hkdf.Key(sha512.New384, key.material, nil, infoEncryptPrefix+string(nonce), splitKeySize)
	if err != nil {
		return "", fmt.Errorf("v5: hkdf enc key: %w", err)
	}
	defer encoding.ZeroBytes(encTmp)

	authKey, err := hkdf.Key(sha512.New384, key.material, nil, infoAuthPrefix+string(nonce), splitKeySize)
	if err != nil {
		return "", fmt.Errorf("v5: hkdf auth key: %w", err)
	}
	defer encoding.ZeroBytes(authKey)

	block, err := aes.NewCipher(encTmp[:aesKeySize])
	if err != nil {
		return "", fmt.Errorf("v5: aes init: %w", err)
	}

	bodyLen := localNonceSize + len(payload) + localTagSize
	var stackBody [512]byte
	var body []byte
	if bodyLen <= len(stackBody) {
		body = stackBody[:bodyLen]
	} else {
		body = make([]byte, bodyLen)
	}
	copy(body[:localNonceSize], nonce)

	ciphertext := body[localNonceSize : localNonceSize+len(payload)]
	cipher.NewCTR(block, encTmp[aesKeySize:splitKeySize]).XORKeyStream(ciphertext, payload)

	var tag [localTagSize]byte
	if err := computeLocalMAC(authKey, nonce, ciphertext, footer, implicit, &tag); err != nil {
		return "", err
	}
	copy(body[localNonceSize+len(payload):], tag[:])

	return formatToken(LocalHeader, body, footer), nil
}

// Decrypt authenticates and decrypts a draft v5.local token.
func Decrypt(key SymmetricKey, token string, implicit []byte) (payload, footer []byte, err error) {
	return decryptInternal(key, token, nil, false, implicit)
}

// DecryptWithExpectedFooter authenticates and decrypts a draft v5.local token
// while enforcing a constant-time equality check against expectedFooter.
func DecryptWithExpectedFooter(key SymmetricKey, token string, expectedFooter, implicit []byte) (payload, footer []byte, err error) {
	return decryptInternal(key, token, expectedFooter, true, implicit)
}

func decryptInternal(key SymmetricKey, token string, expectedFooter []byte, checkFooter bool, implicit []byte) (payload, footer []byte, err error) {
	if len(key.material) != SymmetricKeySize {
		return nil, nil, fmt.Errorf("%w: uninitialized symmetric key", errs.ErrInvalidKey)
	}

	body, footer, err := splitToken(token, LocalHeader)
	if err != nil {
		return nil, nil, err
	}
	if checkFooter && !encoding.ConstantTimeEqual(footer, expectedFooter) {
		return nil, nil, fmt.Errorf("%w: footer mismatch", errs.ErrInvalidToken)
	}
	if len(body) < localNonceSize+localTagSize {
		return nil, nil, fmt.Errorf("%w: v5.local payload too short", errs.ErrInvalidToken)
	}

	nonce := body[:localNonceSize]
	ciphertext := body[localNonceSize : len(body)-localTagSize]
	tag := body[len(body)-localTagSize:]

	authKey, err := hkdf.Key(sha512.New384, key.material, nil, infoAuthPrefix+string(nonce), splitKeySize)
	if err != nil {
		return nil, nil, fmt.Errorf("v5: hkdf auth key: %w", err)
	}
	defer encoding.ZeroBytes(authKey)

	var expectedTag [localTagSize]byte
	if err := computeLocalMAC(authKey, nonce, ciphertext, footer, implicit, &expectedTag); err != nil {
		return nil, nil, err
	}
	if !encoding.ConstantTimeEqual(tag, expectedTag[:]) {
		return nil, nil, errs.ErrInvalidMAC
	}

	encTmp, err := hkdf.Key(sha512.New384, key.material, nil, infoEncryptPrefix+string(nonce), splitKeySize)
	if err != nil {
		return nil, nil, fmt.Errorf("v5: hkdf enc key: %w", err)
	}
	defer encoding.ZeroBytes(encTmp)

	block, err := aes.NewCipher(encTmp[:aesKeySize])
	if err != nil {
		return nil, nil, fmt.Errorf("v5: aes init: %w", err)
	}
	cipher.NewCTR(block, encTmp[aesKeySize:splitKeySize]).XORKeyStream(ciphertext, ciphertext)
	return ciphertext, footer, nil
}

func computeLocalMAC(authKey, nonce, ciphertext, footer, implicit []byte, dst *[localTagSize]byte) error {
	mac := hmac.New(sha512.New384, authKey)
	var scratch [8]byte
	if err := pae.WriteToWithScratch(mac, &scratch, localHeaderBytes, nonce, ciphertext, footer, implicit); err != nil {
		return fmt.Errorf("v5: pae mac write: %w", err)
	}
	mac.Sum(dst[:0])
	return nil
}
