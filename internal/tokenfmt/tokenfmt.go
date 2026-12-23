// Package tokenfmt implements shared PASETO/PASERK token splitting, formatting,
// size-bounded parsing, and unverified header/footer inspection.
package tokenfmt

import (
	"fmt"
	"strings"
	"unsafe"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
)

// Split parses a PASETO token with the exact expectedHeader prefix and strictly
// Base64url-decodes its body and optional footer.
func Split(token, expectedHeader string) (body, footer []byte, err error) {
	return SplitWithMaxSize(token, expectedHeader, 0)
}

// SplitWithMaxSize behaves like Split while rejecting tokens longer than maxSize
// bytes (when maxSize > 0) before performing any Base64url allocation.
func SplitWithMaxSize(token, expectedHeader string, maxSize int) (body, footer []byte, err error) {
	if maxSize > 0 && len(token) > maxSize {
		return nil, nil, fmt.Errorf("%w: token length %d exceeds limit %d", errs.ErrTokenTooLarge, len(token), maxSize)
	}
	if !strings.HasPrefix(token, expectedHeader) {
		return nil, nil, errs.ErrInvalidHeader
	}
	rest := token[len(expectedHeader):]
	var encBody, encFooter string
	if idx := strings.IndexByte(rest, '.'); idx >= 0 {
		encBody = rest[:idx]
		encFooter = rest[idx+1:]
		if encFooter == "" || strings.IndexByte(encFooter, '.') >= 0 {
			return nil, nil, errs.ErrInvalidToken
		}
	} else {
		encBody = rest
	}
	if encBody == "" {
		return nil, nil, errs.ErrInvalidToken
	}

	body, err = encoding.Decode(encBody)
	if err != nil {
		return nil, nil, err
	}
	if encFooter != "" {
		footer, err = encoding.Decode(encFooter)
		if err != nil {
			return nil, nil, err
		}
		if len(footer) == 0 {
			return nil, nil, errs.ErrInvalidToken
		}
	}
	return body, footer, nil
}

// Format serializes a PASETO token from header, body, and optional footer using
// strict unpadded Base64url with a single allocation.
func Format(header string, body, footer []byte) string {
	bodyEncLen := encoding.EncodedLen(len(body))
	total := len(header) + bodyEncLen
	var footerEncLen int
	if len(footer) > 0 {
		footerEncLen = encoding.EncodedLen(len(footer))
		total += 1 + footerEncLen
	}

	out := make([]byte, total)
	n := copy(out, header)
	encoding.EncodeToBuf(out[n:n+bodyEncLen], body)
	n += bodyEncLen
	if len(footer) > 0 {
		out[n] = '.'
		n++
		encoding.EncodeToBuf(out[n:n+footerEncLen], footer)
	}
	return unsafe.String(unsafe.SliceData(out), len(out))
}

// DecodeKeyPayload strips expectedHeader, verifies no extra dot separators exist,
// strictly Base64url-decodes the payload, and (when wantLen >= 0) enforces exact length.
func DecodeKeyPayload(s, expectedHeader string, wantLen int) ([]byte, error) {
	if !strings.HasPrefix(s, expectedHeader) {
		return nil, errs.ErrInvalidHeader
	}
	rest := s[len(expectedHeader):]
	if rest == "" || strings.IndexByte(rest, '.') >= 0 {
		return nil, errs.ErrInvalidToken
	}
	raw, err := encoding.Decode(rest)
	if err != nil {
		return nil, err
	}
	if wantLen >= 0 && len(raw) != wantLen {
		encoding.ZeroBytes(raw)
		return nil, fmt.Errorf("%w: unexpected decoded key length", errs.ErrInvalidKey)
	}
	return raw, nil
}

// Inspect extracts unverified version, purpose, and optional strictly-decoded footer
// from a PASETO (or xpqc.<scheme>.<purpose>.) token without decoding the body.
// If maxSize > 0 and len(token) > maxSize, ErrTokenTooLarge is returned before parsing.
func Inspect(token string, maxSize int) (version, purpose string, footer []byte, err error) {
	if maxSize > 0 && len(token) > maxSize {
		return "", "", nil, fmt.Errorf("%w: token length %d exceeds limit %d", errs.ErrTokenTooLarge, len(token), maxSize)
	}
	if token == "" {
		return "", "", nil, errs.ErrInvalidToken
	}

	var rest string
	if strings.HasPrefix(token, "xpqc.") {
		// Experimental 3-part header: xpqc.<scheme>.<purpose>.<body>[.<footer_b64>]
		afterPrefix := token[len("xpqc."):]
		dot1 := strings.IndexByte(afterPrefix, '.')
		if dot1 <= 0 {
			return "", "", nil, errs.ErrInvalidHeader
		}
		scheme := afterPrefix[:dot1]
		afterScheme := afterPrefix[dot1+1:]
		dot2 := strings.IndexByte(afterScheme, '.')
		if dot2 <= 0 {
			return "", "", nil, errs.ErrInvalidHeader
		}
		version = "xpqc." + scheme
		purpose = afterScheme[:dot2]
		rest = afterScheme[dot2+1:]
		if !isHeaderSegment(scheme) || !isHeaderSegment(purpose) {
			return "", "", nil, errs.ErrInvalidHeader
		}
	} else {
		// Standard 2-part header: <version>.<purpose>.<body>[.<footer_b64>]
		dot1 := strings.IndexByte(token, '.')
		if dot1 <= 0 {
			return "", "", nil, errs.ErrInvalidHeader
		}
		version = token[:dot1]
		afterVer := token[dot1+1:]
		dot2 := strings.IndexByte(afterVer, '.')
		if dot2 <= 0 {
			return "", "", nil, errs.ErrInvalidHeader
		}
		purpose = afterVer[:dot2]
		rest = afterVer[dot2+1:]
		if !isHeaderSegment(version) || !isHeaderSegment(purpose) {
			return "", "", nil, errs.ErrInvalidHeader
		}
	}

	var encBody, encFooter string
	if idx := strings.IndexByte(rest, '.'); idx >= 0 {
		encBody = rest[:idx]
		encFooter = rest[idx+1:]
		if encFooter == "" || strings.IndexByte(encFooter, '.') >= 0 {
			return "", "", nil, errs.ErrInvalidToken
		}
	} else {
		encBody = rest
	}
	if encBody == "" {
		return "", "", nil, errs.ErrInvalidToken
	}

	if encFooter != "" {
		footer, err = encoding.Decode(encFooter)
		if err != nil {
			return "", "", nil, err
		}
		if len(footer) == 0 {
			return "", "", nil, errs.ErrInvalidToken
		}
	}
	return version, purpose, footer, nil
}

func isHeaderSegment(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}
