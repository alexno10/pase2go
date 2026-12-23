//go:build go1.27

package v6

import (
	"crypto/mldsa"
	"crypto/rand"
	"fmt"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	"github.com/alexno10/pase2go/internal/pae"
	"github.com/alexno10/pase2go/internal/tokenfmt"
)

// PublicHeader is the draft PASETO v6.public token header prefix.
const PublicHeader = "v6.public."

var publicHeaderBytes = []byte(PublicHeader)

// Sign signs payload with an ML-DSA-44 SecretKey (hedged signing per FIPS 204),
// optional footer, and optional implicit assertion into a draft v6.public token string,
// binding the public key in PAE.
func Sign(key SecretKey, payload, footer, implicit []byte) (string, error) {
	return signInternal(key, payload, footer, implicit, false)
}

// SignDeterministic produces a deterministic ML-DSA-44 signature (useful for
// Known Answer Tests and reproducible test vectors).
func SignDeterministic(key SecretKey, payload, footer, implicit []byte) (string, error) {
	return signInternal(key, payload, footer, implicit, true)
}

func signInternal(key SecretKey, payload, footer, implicit []byte, deterministic bool) (string, error) {
	sk, pkBytes, ok := key.snapshot()
	if !ok {
		return "", fmt.Errorf("%w: uninitialized secret key", errs.ErrInvalidKey)
	}

	m2 := pae.Encode(pkBytes, publicHeaderBytes, payload, footer, implicit)
	var (
		sig []byte
		err error
	)
	if deterministic {
		sig, err = sk.SignDeterministic(m2, nil)
	} else {
		sig, err = sk.Sign(rand.Reader, m2, nil)
	}
	if err != nil {
		return "", fmt.Errorf("v6: ML-DSA-44 sign: %w", err)
	}
	if len(sig) != SignatureSize {
		return "", fmt.Errorf("v6: unexpected ML-DSA-44 signature length %d", len(sig))
	}

	body := make([]byte, len(payload)+SignatureSize)
	copy(body, payload)
	copy(body[len(payload):], sig)

	return tokenfmt.Format(PublicHeader, body, footer), nil
}

// Verify verifies a draft v6.public token using an ML-DSA-44 PublicKey and
// optional implicit assertion.
func Verify(key PublicKey, token string, implicit []byte) (payload, footer []byte, err error) {
	return verifyInternal(key, token, nil, false, implicit)
}

// VerifyWithExpectedFooter verifies a draft v6.public token while enforcing a
// constant-time equality check against expectedFooter.
func VerifyWithExpectedFooter(key PublicKey, token string, expectedFooter, implicit []byte) (payload, footer []byte, err error) {
	return verifyInternal(key, token, expectedFooter, true, implicit)
}

func verifyInternal(key PublicKey, token string, expectedFooter []byte, checkFooter bool, implicit []byte) (payload, footer []byte, err error) {
	if key.pk == nil || len(key.raw) != PublicKeySize {
		return nil, nil, fmt.Errorf("%w: uninitialized public key", errs.ErrInvalidKey)
	}

	body, footer, err := tokenfmt.Split(token, PublicHeader)
	if err != nil {
		return nil, nil, err
	}
	if checkFooter && !encoding.ConstantTimeEqual(footer, expectedFooter) {
		return nil, nil, fmt.Errorf("%w: footer mismatch", errs.ErrInvalidToken)
	}
	if len(body) < SignatureSize {
		return nil, nil, fmt.Errorf("%w: v6.public payload too short", errs.ErrInvalidToken)
	}

	msg := body[:len(body)-SignatureSize]
	sig := body[len(body)-SignatureSize:]

	m2 := pae.Encode(key.raw, publicHeaderBytes, msg, footer, implicit)
	if err := mldsa.Verify(key.pk, m2, sig, nil); err != nil {
		return nil, nil, errs.ErrInvalidSignature
	}
	return msg[:len(msg):len(msg)], footer, nil
}
