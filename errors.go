package paseto

import (
	"fmt"

	"github.com/alexno10/paseto/internal/errs"
)

// Sentinel errors returned by paseto, v4, and paserk/v4 operations.
var (
	ErrInvalidToken     = errs.ErrInvalidToken
	ErrInvalidHeader    = errs.ErrInvalidHeader
	ErrInvalidSignature = errs.ErrInvalidSignature
	ErrInvalidMAC       = errs.ErrInvalidMAC
	ErrInvalidEncoding  = errs.ErrInvalidEncoding
	ErrTokenExpired     = errs.ErrTokenExpired
	ErrTokenNotValidYet = errs.ErrTokenNotValidYet
	ErrRuleFailed       = errs.ErrRuleFailed
	ErrInvalidKey       = errs.ErrInvalidKey
)

// RuleError describes why a validation Rule rejected a Token.
// It always matches ErrRuleFailed via errors.Is, and also wraps Err when set.
type RuleError struct {
	Rule   string
	Reason string
	Err    error
}

// Error returns a human-readable description of the validation failure.
func (e *RuleError) Error() string {
	if e == nil {
		return ErrRuleFailed.Error()
	}
	switch {
	case e.Rule != "" && e.Reason != "":
		return fmt.Sprintf("paseto: rule %s failed: %s", e.Rule, e.Reason)
	case e.Reason != "":
		return fmt.Sprintf("paseto: rule failed: %s", e.Reason)
	case e.Rule != "":
		return fmt.Sprintf("paseto: rule %s failed", e.Rule)
	default:
		return ErrRuleFailed.Error()
	}
}

// Unwrap returns ErrRuleFailed and, when non-nil, the underlying sentinel error.
func (e *RuleError) Unwrap() []error {
	if e == nil || e.Err == nil {
		return []error{ErrRuleFailed}
	}
	return []error{ErrRuleFailed, e.Err}
}

// TokenError wraps an error occurring during token creation, encoding, or parsing.
type TokenError struct {
	Op  string
	Err error
}

// Error returns a formatted error message without exposing secret values.
func (e *TokenError) Error() string {
	if e == nil {
		return ErrInvalidToken.Error()
	}
	if e.Op == "" {
		if e.Err == nil {
			return ErrInvalidToken.Error()
		}
		return e.Err.Error()
	}
	if e.Err == nil {
		return fmt.Sprintf("paseto: %s failed", e.Op)
	}
	return fmt.Sprintf("paseto: %s: %v", e.Op, e.Err)
}

// Unwrap returns the underlying error.
func (e *TokenError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}
