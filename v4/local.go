package v4

import (
	"crypto/rand"
	"fmt"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	"github.com/alexno10/pase2go/internal/pae"
	"github.com/alexno10/pase2go/internal/tokenfmt"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20"
)

// LocalHeader is the PASETO v4.local token header prefix.
const LocalHeader = "v4.local."

const (
	localNonceSize = 32
	localTagSize   = 32
	splitKeySize   = 56 // 32-byte Ek || 24-byte XChaCha20 nonce n2
)

var (
	localHeaderBytes  = []byte(LocalHeader)
	domainEncryptKey  = []byte("paseto-encryption-key")
	domainAuthKeyAEAD = []byte("paseto-auth-key-for-aead")
)

// Encrypt encrypts payload with key, optional footer, and optional implicit
// assertion into a v4.local token string.
func Encrypt(key SymmetricKey, payload, footer, implicit []byte) (string, error) {
	var rawKey [SymmetricKeySize]byte
	if !key.copyBytes(&rawKey) {
		return "", fmt.Errorf("%w: uninitialized symmetric key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(rawKey[:])

	var nonce [localNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("v4: generate nonce: %w", err)
	}
	return encryptRawWithNonce(rawKey[:], payload, footer, implicit, nonce[:])
}

func encryptWithNonce(key SymmetricKey, payload, footer, implicit, nonce []byte) (string, error) {
	var rawKey [SymmetricKeySize]byte
	if !key.copyBytes(&rawKey) {
		return "", fmt.Errorf("%w: uninitialized symmetric key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(rawKey[:])
	return encryptRawWithNonce(rawKey[:], payload, footer, implicit, nonce)
}

func encryptRawWithNonce(rawKey, payload, footer, implicit, nonce []byte) (string, error) {
	if len(nonce) != localNonceSize {
		return "", fmt.Errorf("%w: nonce must be %d bytes", errs.ErrInvalidToken, localNonceSize)
	}

	var encTmp [splitKeySize]byte
	var authKey [32]byte
	defer encoding.ZeroBytes(encTmp[:])
	defer encoding.ZeroBytes(authKey[:])

	if err := deriveEncryptKeys(rawKey, nonce, &encTmp); err != nil {
		return "", err
	}
	if err := deriveAuthKey(rawKey, nonce, &authKey); err != nil {
		return "", err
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
	cipher, err := chacha20.NewUnauthenticatedCipher(encTmp[:32], encTmp[32:splitKeySize])
	if err != nil {
		return "", fmt.Errorf("v4: xchacha20 init: %w", err)
	}
	cipher.XORKeyStream(ciphertext, payload)

	var tag [localTagSize]byte
	if err := computeLocalMAC(authKey[:], nonce, ciphertext, footer, implicit, &tag); err != nil {
		return "", err
	}
	copy(body[localNonceSize+len(payload):], tag[:])

	return tokenfmt.Format(LocalHeader, body, footer), nil
}

// Decrypt authenticates and decrypts a v4.local token using key and optional implicit assertion.
func Decrypt(key SymmetricKey, token string, implicit []byte) (payload, footer []byte, err error) {
	return decryptInternal(key, token, nil, false, implicit)
}

// DecryptWithExpectedFooter authenticates and decrypts a v4.local token while
// enforcing a constant-time equality check against expectedFooter.
func DecryptWithExpectedFooter(key SymmetricKey, token string, expectedFooter, implicit []byte) (payload, footer []byte, err error) {
	return decryptInternal(key, token, expectedFooter, true, implicit)
}

func decryptInternal(key SymmetricKey, token string, expectedFooter []byte, checkFooter bool, implicit []byte) (payload, footer []byte, err error) {
	var rawKey [SymmetricKeySize]byte
	if !key.copyBytes(&rawKey) {
		return nil, nil, fmt.Errorf("%w: uninitialized symmetric key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(rawKey[:])

	body, footer, err := tokenfmt.Split(token, LocalHeader)
	if err != nil {
		return nil, nil, err
	}
	if checkFooter && !encoding.ConstantTimeEqual(footer, expectedFooter) {
		return nil, nil, fmt.Errorf("%w: footer mismatch", errs.ErrInvalidToken)
	}
	if len(body) < localNonceSize+localTagSize {
		return nil, nil, fmt.Errorf("%w: v4.local payload too short", errs.ErrInvalidToken)
	}

	nonce := body[:localNonceSize]
	ciphertext := body[localNonceSize : len(body)-localTagSize]
	tag := body[len(body)-localTagSize:]

	var authKey [32]byte
	defer encoding.ZeroBytes(authKey[:])
	if err := deriveAuthKey(rawKey[:], nonce, &authKey); err != nil {
		return nil, nil, err
	}

	var expectedTag [localTagSize]byte
	if err := computeLocalMAC(authKey[:], nonce, ciphertext, footer, implicit, &expectedTag); err != nil {
		return nil, nil, err
	}
	if !encoding.ConstantTimeEqual(tag, expectedTag[:]) {
		return nil, nil, errs.ErrInvalidMAC
	}

	var encTmp [splitKeySize]byte
	defer encoding.ZeroBytes(encTmp[:])
	if err := deriveEncryptKeys(rawKey[:], nonce, &encTmp); err != nil {
		return nil, nil, err
	}

	cipher, err := chacha20.NewUnauthenticatedCipher(encTmp[:32], encTmp[32:splitKeySize])
	if err != nil {
		return nil, nil, fmt.Errorf("v4: xchacha20 init: %w", err)
	}
	// Decrypt in-place; cap the returned slice to prevent exposing the trailing MAC tag.
	cipher.XORKeyStream(ciphertext, ciphertext)
	return ciphertext[:len(ciphertext):len(ciphertext)], footer, nil
}

func deriveEncryptKeys(key, nonce []byte, dst *[splitKeySize]byte) error {
	h, err := blake2b.New(splitKeySize, key)
	if err != nil {
		return fmt.Errorf("v4: blake2b init: %w", err)
	}
	_, _ = h.Write(domainEncryptKey)
	_, _ = h.Write(nonce)
	h.Sum(dst[:0])
	return nil
}

func deriveAuthKey(key, nonce []byte, dst *[32]byte) error {
	h, err := blake2b.New(32, key)
	if err != nil {
		return fmt.Errorf("v4: blake2b init: %w", err)
	}
	_, _ = h.Write(domainAuthKeyAEAD)
	_, _ = h.Write(nonce)
	h.Sum(dst[:0])
	return nil
}

func computeLocalMAC(authKey, nonce, ciphertext, footer, implicit []byte, dst *[localTagSize]byte) error {
	h, err := blake2b.New(localTagSize, authKey)
	if err != nil {
		return fmt.Errorf("v4: blake2b mac init: %w", err)
	}
	var scratch [8]byte
	if err := pae.WriteToWithScratch(h, &scratch, localHeaderBytes, nonce, ciphertext, footer, implicit); err != nil {
		return fmt.Errorf("v4: pae mac write: %w", err)
	}
	h.Sum(dst[:0])
	return nil
}
