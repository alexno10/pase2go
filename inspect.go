package pase2go

import (
	"fmt"

	"github.com/alexno10/pase2go/internal/tokenfmt"
)

// TokenInfo holds unverified structural metadata extracted from a serialized
// PASETO token before decryption or signature verification.
//
// SECURITY WARNING: TokenInfo fields (including Footer) are UNVERIFIED until
// the token passes cryptographic decryption or signature verification. Use them
// only for key routing (e.g. reading "kid" or "wpk"), never for authorization.
type TokenInfo struct {
	Version string
	Purpose string
	Header  string
	Footer  []byte
}

// Inspect extracts unverified version, purpose, and strictly-decoded footer
// from token while enforcing DefaultMaxTokenSize.
func Inspect(token string) (TokenInfo, error) {
	return InspectWithMaxSize(token, DefaultMaxTokenSize)
}

// InspectWithMaxSize extracts unverified metadata from token while enforcing
// maxSize bytes (0 disables the size cap).
func InspectWithMaxSize(token string, maxSize int) (TokenInfo, error) {
	if maxSize < 0 {
		return TokenInfo{}, &TokenError{Op: "inspect", Err: fmt.Errorf("%w: max token size must be non-negative", ErrInvalidOptions)}
	}
	ver, purpose, footer, err := tokenfmt.Inspect(token, maxSize)
	if err != nil {
		return TokenInfo{}, err
	}
	return TokenInfo{
		Version: ver,
		Purpose: purpose,
		Header:  ver + "." + purpose + ".",
		Footer:  footer,
	}, nil
}

// PeekFooter extracts the unverified, strictly Base64url-decoded footer from
// token (or nil if the token has no footer), enforcing DefaultMaxTokenSize.
// Never trust the returned bytes for authorization before verifying the token.
func PeekFooter(token string) ([]byte, error) {
	info, err := Inspect(token)
	if err != nil {
		return nil, err
	}
	return info.Footer, nil
}

// PeekFooterJSON extracts and JSON-decodes the unverified footer from token
// into dst (e.g., to read a "kid" or "wpk" field for key selection).
func PeekFooterJSON(token string, dst any) error {
	footer, err := PeekFooter(token)
	if err != nil {
		return err
	}
	if len(footer) == 0 {
		return &TokenError{Op: "peek footer", Err: ErrInvalidToken}
	}
	if err := (JSONCodec{}).Unmarshal(footer, dst); err != nil {
		return &TokenError{Op: "peek footer", Err: fmt.Errorf("%w: %w", ErrInvalidToken, err)}
	}
	return nil
}
