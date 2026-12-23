package v4

import (
	"crypto/ed25519"
	"fmt"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	"github.com/alexno10/pase2go/internal/pae"
	"github.com/alexno10/pase2go/internal/tokenfmt"
)

// PublicHeader is the PASETO v4.public token header prefix.
const PublicHeader = "v4.public."

var publicHeaderBytes = []byte(PublicHeader)

// Sign signs payload with Ed25519 key, optional footer, and optional implicit
// assertion into a v4.public token string.
func Sign(key SecretKey, payload, footer, implicit []byte) (string, error) {
	var rawSK [SecretKeySize]byte
	if !key.copyBytes(&rawSK) {
		return "", fmt.Errorf("%w: uninitialized secret key", errs.ErrInvalidKey)
	}
	defer encoding.ZeroBytes(rawSK[:])

	var stackPAE [512]byte
	m2 := pae.AppendEncode(stackPAE[:0], publicHeaderBytes, payload, footer, implicit)
	sig := ed25519.Sign(ed25519.PrivateKey(rawSK[:]), m2)

	bodyLen := len(payload) + ed25519.SignatureSize
	var stackBody [512]byte
	var body []byte
	if bodyLen <= len(stackBody) {
		body = stackBody[:bodyLen]
	} else {
		body = make([]byte, bodyLen)
	}
	copy(body, payload)
	copy(body[len(payload):], sig)

	return tokenfmt.Format(PublicHeader, body, footer), nil
}

// Verify verifies a v4.public token using key and optional implicit assertion,
// returning the decoded payload and optional footer.
func Verify(key PublicKey, token string, implicit []byte) (payload, footer []byte, err error) {
	return verifyInternal(key, token, nil, false, implicit)
}

// VerifyWithExpectedFooter verifies a v4.public token while enforcing a
// constant-time equality check against expectedFooter.
func VerifyWithExpectedFooter(key PublicKey, token string, expectedFooter, implicit []byte) (payload, footer []byte, err error) {
	return verifyInternal(key, token, expectedFooter, true, implicit)
}

func verifyInternal(key PublicKey, token string, expectedFooter []byte, checkFooter bool, implicit []byte) (payload, footer []byte, err error) {
	if len(key.material) != PublicKeySize {
		return nil, nil, fmt.Errorf("%w: uninitialized public key", errs.ErrInvalidKey)
	}

	body, footer, err := tokenfmt.Split(token, PublicHeader)
	if err != nil {
		return nil, nil, err
	}
	if checkFooter && !encoding.ConstantTimeEqual(footer, expectedFooter) {
		return nil, nil, fmt.Errorf("%w: footer mismatch", errs.ErrInvalidToken)
	}
	if len(body) < ed25519.SignatureSize {
		return nil, nil, fmt.Errorf("%w: v4.public payload too short", errs.ErrInvalidToken)
	}

	msg := body[:len(body)-ed25519.SignatureSize]
	sig := body[len(body)-ed25519.SignatureSize:]

	var stackPAE [512]byte
	m2 := pae.AppendEncode(stackPAE[:0], publicHeaderBytes, msg, footer, implicit)
	if !ed25519.Verify(ed25519.PublicKey(key.material), m2, sig) {
		return nil, nil, errs.ErrInvalidSignature
	}
	// Cap slice capacity so callers appending to payload cannot read or overwrite sig.
	return msg[:len(msg):len(msg)], footer, nil
}
