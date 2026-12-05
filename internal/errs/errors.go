// Package errs defines canonical sentinel errors shared across paseto packages.
package errs

import "errors"

var (
	// ErrInvalidToken indicates the token or serialized key format is structurally invalid.
	ErrInvalidToken = errors.New("paseto: invalid token")
	// ErrInvalidHeader indicates an unexpected or unsupported protocol version/purpose header.
	ErrInvalidHeader = errors.New("paseto: invalid header")
	// ErrInvalidSignature indicates asymmetric signature verification failed.
	ErrInvalidSignature = errors.New("paseto: invalid signature")
	// ErrInvalidMAC indicates symmetric authentication tag verification failed.
	ErrInvalidMAC = errors.New("paseto: invalid MAC")
	// ErrInvalidEncoding indicates invalid or non-canonical Base64url encoding.
	ErrInvalidEncoding = errors.New("paseto: invalid encoding")
	// ErrTokenExpired indicates the token has passed its expiration time.
	ErrTokenExpired = errors.New("paseto: token expired")
	// ErrTokenNotValidYet indicates the token is not valid at the checked timestamp.
	ErrTokenNotValidYet = errors.New("paseto: token not valid yet")
	// ErrRuleFailed indicates a parser validation rule rejected the token.
	ErrRuleFailed = errors.New("paseto: validation rule failed")
	// ErrInvalidKey indicates key material is missing, malformed, or of the wrong size or type.
	ErrInvalidKey = errors.New("paseto: invalid key")
)
