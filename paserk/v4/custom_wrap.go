package paserk

import (
	"fmt"
	"strings"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
)

// PASERK v4 generic wrapping prefixes (used by custom KMS/HSM wrapping protocols).
const (
	LocalWrapPrefix  = "k4.local-wrap."
	SecretWrapPrefix = "k4.secret-wrap."
)

// CustomWrapper integrates an external wrapping protocol (such as AWS KMS,
// GCP Cloud KMS, or HashiCorp Vault) into PASERK k4.local-wrap.<protocol> and
// k4.secret-wrap.<protocol> per the PASERK Wrap specification.
type CustomWrapper interface {
	// Protocol returns the lowercase ASCII protocol identifier (e.g. "aws-kms").
	// Must contain only [a-z0-9-] and must not be "pie".
	Protocol() string
	// Wrap encrypts or wraps plaintextKey and returns raw wrapped bytes.
	Wrap(plaintextKey []byte) ([]byte, error)
	// Unwrap decrypts or unwraps wrappedKey and returns the plaintext key bytes.
	Unwrap(wrappedKey []byte) ([]byte, error)
}

func validateCustomProtocol(proto string) error {
	if proto == "" || proto == "pie" {
		return fmt.Errorf("%w: invalid custom wrap protocol %q", errs.ErrInvalidOptions, proto)
	}
	for i := 0; i < len(proto); i++ {
		c := proto[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return fmt.Errorf("%w: invalid custom wrap protocol %q", errs.ErrInvalidOptions, proto)
		}
	}
	return nil
}

func parseCustomWrapString(s, prefix string) (proto string, raw []byte, err error) {
	if !strings.HasPrefix(s, prefix) {
		return "", nil, errs.ErrInvalidHeader
	}
	rest := s[len(prefix):]
	dot := strings.IndexByte(rest, '.')
	if dot <= 0 {
		return "", nil, errs.ErrInvalidToken
	}
	proto = rest[:dot]
	if err := validateCustomProtocol(proto); err != nil {
		return "", nil, errs.ErrInvalidHeader
	}
	enc := rest[dot+1:]
	if enc == "" || strings.IndexByte(enc, '.') >= 0 {
		return "", nil, errs.ErrInvalidToken
	}
	raw, err = encoding.Decode(enc)
	if err != nil {
		return "", nil, err
	}
	if len(raw) == 0 {
		return "", nil, errs.ErrInvalidToken
	}
	return proto, raw, nil
}

// WrapLocalCustom wraps a v4.SymmetricKey using a CustomWrapper under k4.local-wrap.<protocol>.
func WrapLocalCustom(key v4.SymmetricKey, w CustomWrapper) (string, error) {
	if w == nil {
		return "", fmt.Errorf("%w: nil custom wrapper", errs.ErrInvalidOptions)
	}
	proto := w.Protocol()
	if err := validateCustomProtocol(proto); err != nil {
		return "", err
	}
	ptk := key.ExportBytes()
	if len(ptk) != v4.SymmetricKeySize {
		return "", fmt.Errorf("%w: symmetric key must be %d bytes", errs.ErrInvalidKey, v4.SymmetricKeySize)
	}
	defer encoding.ZeroBytes(ptk)

	wrapped, err := w.Wrap(ptk)
	if err != nil {
		return "", fmt.Errorf("paserk: custom wrap (%s): %w", proto, err)
	}
	if len(wrapped) == 0 {
		return "", fmt.Errorf("%w: custom wrapper returned empty ciphertext", errs.ErrInvalidToken)
	}
	return LocalWrapPrefix + proto + "." + encoding.Encode(wrapped), nil
}

// UnwrapLocalCustom unwraps a k4.local-wrap.<protocol> string using w.
func UnwrapLocalCustom(s string, w CustomWrapper) (v4.SymmetricKey, error) {
	if w == nil {
		return v4.SymmetricKey{}, fmt.Errorf("%w: nil custom wrapper", errs.ErrInvalidOptions)
	}
	proto := w.Protocol()
	if err := validateCustomProtocol(proto); err != nil {
		return v4.SymmetricKey{}, err
	}
	header := LocalWrapPrefix + proto + "."
	raw, err := decodeWithHeader(s, header, -1)
	if err != nil {
		return v4.SymmetricKey{}, err
	}
	if len(raw) == 0 {
		return v4.SymmetricKey{}, errs.ErrInvalidToken
	}
	ptk, err := w.Unwrap(raw)
	if err != nil {
		return v4.SymmetricKey{}, fmt.Errorf("paserk: custom unwrap (%s): %w", proto, err)
	}
	defer encoding.ZeroBytes(ptk)
	return v4.SymmetricKeyFromBytes(ptk)
}

// WrapSecretCustom wraps a v4.SecretKey using a CustomWrapper under k4.secret-wrap.<protocol>.
func WrapSecretCustom(key v4.SecretKey, w CustomWrapper) (string, error) {
	if w == nil {
		return "", fmt.Errorf("%w: nil custom wrapper", errs.ErrInvalidOptions)
	}
	proto := w.Protocol()
	if err := validateCustomProtocol(proto); err != nil {
		return "", err
	}
	ptk := key.ExportBytes()
	if len(ptk) != v4.SecretKeySize {
		return "", fmt.Errorf("%w: secret key must be %d bytes", errs.ErrInvalidKey, v4.SecretKeySize)
	}
	defer encoding.ZeroBytes(ptk)

	wrapped, err := w.Wrap(ptk)
	if err != nil {
		return "", fmt.Errorf("paserk: custom wrap (%s): %w", proto, err)
	}
	if len(wrapped) == 0 {
		return "", fmt.Errorf("%w: custom wrapper returned empty ciphertext", errs.ErrInvalidToken)
	}
	return SecretWrapPrefix + proto + "." + encoding.Encode(wrapped), nil
}

// UnwrapSecretCustom unwraps a k4.secret-wrap.<protocol> string using w.
func UnwrapSecretCustom(s string, w CustomWrapper) (v4.SecretKey, error) {
	if w == nil {
		return v4.SecretKey{}, fmt.Errorf("%w: nil custom wrapper", errs.ErrInvalidOptions)
	}
	proto := w.Protocol()
	if err := validateCustomProtocol(proto); err != nil {
		return v4.SecretKey{}, err
	}
	header := SecretWrapPrefix + proto + "."
	raw, err := decodeWithHeader(s, header, -1)
	if err != nil {
		return v4.SecretKey{}, err
	}
	if len(raw) == 0 {
		return v4.SecretKey{}, errs.ErrInvalidToken
	}
	ptk, err := w.Unwrap(raw)
	if err != nil {
		return v4.SecretKey{}, fmt.Errorf("paserk: custom unwrap (%s): %w", proto, err)
	}
	defer encoding.ZeroBytes(ptk)
	return v4.SecretKeyFromBytes(ptk)
}
