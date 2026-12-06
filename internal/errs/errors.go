// Package errs defines canonical sentinel errors shared across pase2go packages.
package errs

import "errors"

var (
	// ErrInvalidToken indicates the token or serialized key format is structurally invalid.
	ErrInvalidToken = errors.New("pase2go: invalid token")
	// ErrInvalidHeader indicates an unexpected or unsupported protocol version/purpose header.
	ErrInvalidHeader = errors.New("pase2go: invalid header")
	// ErrInvalidSignature indicates asymmetric signature verification failed.
	ErrInvalidSignature = errors.New("pase2go: invalid signature")
	// ErrInvalidMAC indicates symmetric authentication tag verification failed.
	ErrInvalidMAC = errors.New("pase2go: invalid MAC")
	// ErrInvalidEncoding indicates invalid or non-canonical Base64url encoding.
	ErrInvalidEncoding = errors.New("pase2go: invalid encoding")
	// ErrTokenExpired indicates the token has passed its expiration time.
	ErrTokenExpired = errors.New("pase2go: token expired")
	// ErrTokenNotValidYet indicates the token is not valid at the checked timestamp.
	ErrTokenNotValidYet = errors.New("pase2go: token not valid yet")
	// ErrRuleFailed indicates a parser validation rule rejected the token.
	ErrRuleFailed = errors.New("pase2go: validation rule failed")
	// ErrInvalidKey indicates key material is missing, malformed, or of the wrong size or type.
	ErrInvalidKey = errors.New("pase2go: invalid key")
)
