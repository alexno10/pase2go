package pase2go

import (
	"fmt"
	"time"

	v4 "github.com/alexno10/pase2go/v4"
)

// Rule validates a parsed Token and returns a non-nil error if validation fails.
type Rule func(Token) error

// ParserOption configures a Parser constructed with NewParser or NewParserWithoutExpiryCheck.
type ParserOption func(*Parser)

// WithCodec sets the Codec used when decoding decrypted or verified token payloads.
func WithCodec(c Codec) ParserOption {
	return func(p *Parser) {
		if c != nil {
			p.codec = c
		}
	}
}

// WithRules appends validation rules to the Parser.
func WithRules(rules ...Rule) ParserOption {
	return func(p *Parser) {
		for _, r := range rules {
			if r != nil {
				p.rules = append(p.rules, r)
			}
		}
	}
}

// WithClock overrides the clock used by NewParser's default NotExpired check.
func WithClock(now func() time.Time) ParserOption {
	return func(p *Parser) {
		if now != nil {
			p.now = now
		}
	}
}

// Parser parses and validates PASETO tokens according to configured Rules.
type Parser struct {
	rules []Rule
	codec Codec
	now   func() time.Time
}

// NewParser creates a Parser configured with a default NotExpired rule plus opts.
func NewParser(opts ...ParserOption) Parser {
	p := Parser{
		codec: JSONCodec{},
		now:   time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&p)
		}
	}
	defaultRule := func(tok Token) error {
		return checkNotExpired(tok, p.now())
	}
	combined := make([]Rule, 0, 1+len(p.rules))
	combined = append(combined, defaultRule)
	combined = append(combined, p.rules...)
	p.rules = combined
	return p
}

// NewParserWithoutExpiryCheck creates a Parser with no default expiry rule.
func NewParserWithoutExpiryCheck(opts ...ParserOption) Parser {
	p := Parser{
		codec: JSONCodec{},
		now:   time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&p)
		}
	}
	return p
}

// AddRule appends rule to the Parser's validation rules.
func (p *Parser) AddRule(rule Rule) {
	if rule != nil {
		p.rules = append(p.rules, rule)
	}
}

// SetRules replaces the Parser's validation rules.
func (p *Parser) SetRules(rules []Rule) {
	p.rules = make([]Rule, 0, len(rules))
	for _, r := range rules {
		if r != nil {
			p.rules = append(p.rules, r)
		}
	}
}

func (p Parser) activeCodec() Codec {
	if p.codec != nil {
		return p.codec
	}
	return JSONCodec{}
}

// Validate runs all configured Rules sequentially against token.
func (p Parser) Validate(token Token) error {
	for _, rule := range p.rules {
		if rule == nil {
			continue
		}
		if err := rule(token); err != nil {
			return err
		}
	}
	return nil
}

// ParseLocal decrypts token using dec, decodes its payload, and runs all validation rules.
func (p Parser) ParseLocal(dec LocalDecryptor, token string, implicit []byte) (*Token, error) {
	if dec == nil {
		return nil, &TokenError{Op: "parse local", Err: ErrInvalidKey}
	}
	payload, footer, err := dec.Decrypt(token, implicit)
	if err != nil {
		return nil, err
	}
	tok, err := NewTokenFromBytes(payload, footer, WithTokenCodec(p.activeCodec()))
	if err != nil {
		return nil, err
	}
	if err := p.Validate(*tok); err != nil {
		return nil, err
	}
	return tok, nil
}

// ParsePublic verifies token using ver, decodes its payload, and runs all validation rules.
func (p Parser) ParsePublic(ver PublicVerifier, token string, implicit []byte) (*Token, error) {
	if ver == nil {
		return nil, &TokenError{Op: "parse public", Err: ErrInvalidKey}
	}
	payload, footer, err := ver.Verify(token, implicit)
	if err != nil {
		return nil, err
	}
	tok, err := NewTokenFromBytes(payload, footer, WithTokenCodec(p.activeCodec()))
	if err != nil {
		return nil, err
	}
	if err := p.Validate(*tok); err != nil {
		return nil, err
	}
	return tok, nil
}

// ParseV4Local decrypts, decodes, and validates a PASETO v4.local token.
func (p Parser) ParseV4Local(key v4.SymmetricKey, token string, implicit []byte) (*Token, error) {
	return p.ParseLocal(key, token, implicit)
}

// ParseV4Public verifies, decodes, and validates a PASETO v4.public token.
func (p Parser) ParseV4Public(key v4.PublicKey, token string, implicit []byte) (*Token, error) {
	return p.ParsePublic(key, token, implicit)
}

func checkNotExpired(tok Token, now time.Time) error {
	exp, err := tok.GetExpiration()
	if err != nil {
		return &RuleError{Rule: "NotExpired", Reason: err.Error()}
	}
	if now.After(exp) {
		return &RuleError{Rule: "NotExpired", Reason: "token is expired", Err: ErrTokenExpired}
	}
	return nil
}

// NotExpired requires an "exp" claim whose timestamp is not in the past relative to time.Now().
func NotExpired() Rule {
	return func(tok Token) error {
		return checkNotExpired(tok, time.Now())
	}
}

// ValidAt checks any present "iat", "nbf", and "exp" claims against t,
// optionally allowing a single non-negative clock-skew leeway duration.
func ValidAt(t time.Time, leeway ...time.Duration) Rule {
	if len(leeway) > 1 {
		return func(Token) error {
			return &RuleError{Rule: "ValidAt", Reason: "at most one leeway duration may be provided"}
		}
	}
	var skew time.Duration
	if len(leeway) == 1 && leeway[0] > 0 {
		skew = leeway[0]
	}

	return func(tok Token) error {
		if tok.hasClaim(ClaimIssuedAt) {
			iat, err := tok.GetIssuedAt()
			if err != nil {
				return &RuleError{Rule: "ValidAt", Reason: err.Error()}
			}
			if t.Add(skew).Before(iat) {
				return &RuleError{Rule: "ValidAt", Reason: "token issued in the future", Err: ErrTokenNotValidYet}
			}
		}
		if tok.hasClaim(ClaimNotBefore) {
			nbf, err := tok.GetNotBefore()
			if err != nil {
				return &RuleError{Rule: "ValidAt", Reason: err.Error()}
			}
			if t.Add(skew).Before(nbf) {
				return &RuleError{Rule: "ValidAt", Reason: "token is not valid yet", Err: ErrTokenNotValidYet}
			}
		}
		if tok.hasClaim(ClaimExpiration) {
			exp, err := tok.GetExpiration()
			if err != nil {
				return &RuleError{Rule: "ValidAt", Reason: err.Error()}
			}
			if t.Add(-skew).After(exp) {
				return &RuleError{Rule: "ValidAt", Reason: "token is expired", Err: ErrTokenExpired}
			}
		}
		return nil
	}
}

func (t Token) hasClaim(key string) bool {
	if t.claims == nil {
		return false
	}
	_, ok := t.claims[key]
	return ok
}

func requireStringClaim(ruleName, claimKey, expected string) Rule {
	return func(tok Token) error {
		actual, err := tok.GetString(claimKey)
		if err != nil {
			return &RuleError{Rule: ruleName, Reason: err.Error()}
		}
		if actual != expected {
			return &RuleError{
				Rule:   ruleName,
				Reason: fmt.Sprintf("claim %q mismatch", claimKey),
			}
		}
		return nil
	}
}

// IssuedBy requires the "iss" claim to equal iss.
func IssuedBy(iss string) Rule {
	return requireStringClaim("IssuedBy", ClaimIssuer, iss)
}

// ForAudience requires the "aud" claim to equal aud.
func ForAudience(aud string) Rule {
	return requireStringClaim("ForAudience", ClaimAudience, aud)
}

// Subject requires the "sub" claim to equal sub.
func Subject(sub string) Rule {
	return requireStringClaim("Subject", ClaimSubject, sub)
}

// IdentifiedBy requires the "jti" claim to equal jti.
func IdentifiedBy(jti string) Rule {
	return requireStringClaim("IdentifiedBy", ClaimJTI, jti)
}
