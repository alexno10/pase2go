package pase2go

import (
	"bytes"
	"fmt"
	"reflect"
	"time"

	"github.com/alexno10/pase2go/internal/encoding"
	v4 "github.com/alexno10/pase2go/v4"
)

// DefaultMaxTokenSize is the default maximum serialized token length in bytes
// enforced by Parser before decoding/verifying untrusted tokens (64 KiB).
const DefaultMaxTokenSize = 64 * 1024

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

// WithClock overrides the clock used by NewParser's default time validation check.
func WithClock(now func() time.Time) ParserOption {
	return func(p *Parser) {
		if now != nil {
			p.now = now
		}
	}
}

// WithLeeway configures a non-negative clock-skew leeway applied by NewParser's
// default "exp" and optional "nbf" checks.
func WithLeeway(leeway time.Duration) ParserOption {
	return func(p *Parser) {
		if leeway < 0 {
			p.configErr = &RuleError{Rule: "WithLeeway", Reason: "leeway must be non-negative", Err: ErrInvalidOptions}
			return
		}
		p.leeway = leeway
	}
}

// WithMaxTokenSize sets the maximum accepted serialized token length in bytes.
// Pass 0 to disable the size limit. Negative values fail validation with ErrInvalidOptions.
func WithMaxTokenSize(maxBytes int) ParserOption {
	return func(p *Parser) {
		if maxBytes < 0 {
			p.configErr = &TokenError{Op: "configure parser", Err: fmt.Errorf("%w: max token size must be non-negative", ErrInvalidOptions)}
			return
		}
		p.maxTokenSize = maxBytes
	}
}

// WithExpectedFooter requires parsed tokens to carry an exact (constant-time
// compared) footer matching expected.
func WithExpectedFooter(expected []byte) ParserOption {
	cloned := bytes.Clone(expected)
	return func(p *Parser) {
		p.rules = append(p.rules, FooterEquals(cloned))
	}
}

// Parser parses and validates PASETO tokens according to configured Rules.
type Parser struct {
	rules        []Rule
	codec        Codec
	now          func() time.Time
	leeway       time.Duration
	maxTokenSize int
	configErr    error
}

// NewParser creates a Parser configured with a default expiration ("exp") and
// optional not-before ("nbf") check (respecting WithClock and WithLeeway),
// DefaultMaxTokenSize, plus opts.
func NewParser(opts ...ParserOption) Parser {
	p := Parser{
		codec:        JSONCodec{},
		now:          time.Now,
		maxTokenSize: DefaultMaxTokenSize,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&p)
		}
	}
	clock := p.now
	leeway := p.leeway
	defaultRule := func(tok Token) error {
		now := clock()
		if err := checkNotExpiredWithLeeway(tok, now, leeway); err != nil {
			return err
		}
		if tok.Has(ClaimNotBefore) {
			nbf, err := tok.GetNotBefore()
			if err != nil {
				return &RuleError{Rule: "NotBefore", Reason: err.Error()}
			}
			if now.Add(leeway).Before(nbf) {
				return &RuleError{Rule: "NotBefore", Reason: "token is not valid yet", Err: ErrTokenNotValidYet}
			}
		}
		return nil
	}
	combined := make([]Rule, 0, 1+len(p.rules))
	combined = append(combined, defaultRule)
	combined = append(combined, p.rules...)
	p.rules = combined[:len(combined):len(combined)]
	return p
}

// NewParserWithoutExpiryCheck creates a Parser with no default expiry/nbf rule
// and DefaultMaxTokenSize.
func NewParserWithoutExpiryCheck(opts ...ParserOption) Parser {
	p := Parser{
		codec:        JSONCodec{},
		now:          time.Now,
		maxTokenSize: DefaultMaxTokenSize,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&p)
		}
	}
	if len(p.rules) > 0 {
		p.rules = p.rules[:len(p.rules):len(p.rules)]
	}
	return p
}

// AddRule appends rule to the Parser's validation rules without mutating any
// backing array shared with copies of Parser.
func (p *Parser) AddRule(rule Rule) {
	if rule != nil {
		// Copy-on-append via full slice expression so value copies never alias.
		n := len(p.rules)
		p.rules = append(p.rules[:n:n], rule)
	}
}

// SetRules replaces the Parser's validation rules (including any default expiry rule).
func (p *Parser) SetRules(rules []Rule) {
	next := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if r != nil {
			next = append(next, r)
		}
	}
	p.rules = next[:len(next):len(next)]
}

func (p Parser) activeCodec() Codec {
	if p.codec != nil {
		return p.codec
	}
	return JSONCodec{}
}

func (p Parser) checkTokenSize(token string) error {
	if p.configErr != nil {
		return p.configErr
	}
	if p.maxTokenSize > 0 && len(token) > p.maxTokenSize {
		return &TokenError{
			Op:  "check token size",
			Err: fmt.Errorf("%w: token length %d exceeds limit %d", ErrTokenTooLarge, len(token), p.maxTokenSize),
		}
	}
	return nil
}

// Validate runs all configured Rules sequentially against token.
func (p Parser) Validate(token Token) error {
	if p.configErr != nil {
		return p.configErr
	}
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
	if err := p.checkTokenSize(token); err != nil {
		return nil, err
	}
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
	if err := p.checkTokenSize(token); err != nil {
		return nil, err
	}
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

// ParseLocalWithResolver inspects the unverified token header/footer, resolves the
// matching LocalDecryptor via resolver, decrypts, decodes, and validates the token.
func (p Parser) ParseLocalWithResolver(resolver LocalKeyResolver, token string, implicit []byte) (*Token, error) {
	if err := p.checkTokenSize(token); err != nil {
		return nil, err
	}
	if resolver == nil {
		return nil, &TokenError{Op: "resolve local key", Err: ErrInvalidKey}
	}
	info, err := InspectWithMaxSize(token, p.maxTokenSize)
	if err != nil {
		return nil, err
	}
	dec, err := resolver.ResolveLocal(info)
	if err != nil {
		return nil, err
	}
	return p.ParseLocal(dec, token, implicit)
}

// ParsePublicWithResolver inspects the unverified token header/footer, resolves the
// matching PublicVerifier via resolver, verifies, decodes, and validates the token.
func (p Parser) ParsePublicWithResolver(resolver PublicKeyResolver, token string, implicit []byte) (*Token, error) {
	if err := p.checkTokenSize(token); err != nil {
		return nil, err
	}
	if resolver == nil {
		return nil, &TokenError{Op: "resolve public key", Err: ErrInvalidKey}
	}
	info, err := InspectWithMaxSize(token, p.maxTokenSize)
	if err != nil {
		return nil, err
	}
	ver, err := resolver.ResolvePublic(info)
	if err != nil {
		return nil, err
	}
	return p.ParsePublic(ver, token, implicit)
}

// ParseV4Local decrypts, decodes, and validates a PASETO v4.local token.
func (p Parser) ParseV4Local(key v4.SymmetricKey, token string, implicit []byte) (*Token, error) {
	return p.ParseLocal(key, token, implicit)
}

// ParseV4Public verifies, decodes, and validates a PASETO v4.public token.
func (p Parser) ParseV4Public(key v4.PublicKey, token string, implicit []byte) (*Token, error) {
	return p.ParsePublic(key, token, implicit)
}

func parseLeeway(ruleName string, leeway []time.Duration) (time.Duration, error) {
	if len(leeway) > 1 {
		return 0, &RuleError{Rule: ruleName, Reason: "at most one leeway duration may be provided", Err: ErrInvalidOptions}
	}
	if len(leeway) == 1 {
		if leeway[0] < 0 {
			return 0, &RuleError{Rule: ruleName, Reason: "leeway must be non-negative", Err: ErrInvalidOptions}
		}
		return leeway[0], nil
	}
	return 0, nil
}

func checkNotExpiredWithLeeway(tok Token, now time.Time, leeway time.Duration) error {
	exp, err := tok.GetExpiration()
	if err != nil {
		return &RuleError{Rule: "NotExpired", Reason: err.Error()}
	}
	if now.Add(-leeway).After(exp) {
		return &RuleError{Rule: "NotExpired", Reason: "token is expired", Err: ErrTokenExpired}
	}
	return nil
}

func checkValidAt(ruleName string, tok Token, t time.Time, skew time.Duration) error {
	if tok.Has(ClaimIssuedAt) {
		iat, err := tok.GetIssuedAt()
		if err != nil {
			return &RuleError{Rule: ruleName, Reason: err.Error()}
		}
		if t.Add(skew).Before(iat) {
			return &RuleError{Rule: ruleName, Reason: "token issued in the future", Err: ErrTokenNotValidYet}
		}
	}
	if tok.Has(ClaimNotBefore) {
		nbf, err := tok.GetNotBefore()
		if err != nil {
			return &RuleError{Rule: ruleName, Reason: err.Error()}
		}
		if t.Add(skew).Before(nbf) {
			return &RuleError{Rule: ruleName, Reason: "token is not valid yet", Err: ErrTokenNotValidYet}
		}
	}
	if tok.Has(ClaimExpiration) {
		exp, err := tok.GetExpiration()
		if err != nil {
			return &RuleError{Rule: ruleName, Reason: err.Error()}
		}
		if t.Add(-skew).After(exp) {
			return &RuleError{Rule: ruleName, Reason: "token is expired", Err: ErrTokenExpired}
		}
	}
	return nil
}

// NotExpired requires an "exp" claim whose timestamp is not in the past relative
// to time.Now(), optionally allowing a single non-negative clock-skew leeway.
func NotExpired(leeway ...time.Duration) Rule {
	skew, optErr := parseLeeway("NotExpired", leeway)
	if optErr != nil {
		return func(Token) error { return optErr }
	}
	return func(tok Token) error {
		return checkNotExpiredWithLeeway(tok, time.Now(), skew)
	}
}

// NotBefore requires that any present "nbf" claim is not in the future relative
// to time.Now(), optionally allowing a single non-negative clock-skew leeway.
func NotBefore(leeway ...time.Duration) Rule {
	skew, optErr := parseLeeway("NotBefore", leeway)
	if optErr != nil {
		return func(Token) error { return optErr }
	}
	return func(tok Token) error {
		if !tok.Has(ClaimNotBefore) {
			return nil
		}
		nbf, err := tok.GetNotBefore()
		if err != nil {
			return &RuleError{Rule: "NotBefore", Reason: err.Error()}
		}
		if time.Now().Add(skew).Before(nbf) {
			return &RuleError{Rule: "NotBefore", Reason: "token is not valid yet", Err: ErrTokenNotValidYet}
		}
		return nil
	}
}

// ValidAt checks any present "iat", "nbf", and "exp" claims against a fixed timestamp t,
// optionally allowing a single non-negative clock-skew leeway duration.
// For long-lived Parsers validating against the current time, use ValidNow or ValidAtClock.
func ValidAt(t time.Time, leeway ...time.Duration) Rule {
	skew, optErr := parseLeeway("ValidAt", leeway)
	if optErr != nil {
		return func(Token) error { return optErr }
	}
	return func(tok Token) error {
		return checkValidAt("ValidAt", tok, t, skew)
	}
}

// ValidNow dynamically checks any present "iat", "nbf", and "exp" claims against
// time.Now() on every Parse/Validate call, with optional non-negative clock-skew leeway.
func ValidNow(leeway ...time.Duration) Rule {
	return ValidAtClock(time.Now, leeway...)
}

// ValidAtClock dynamically checks any present "iat", "nbf", and "exp" claims
// against now() on every Parse/Validate call, with optional non-negative leeway.
func ValidAtClock(now func() time.Time, leeway ...time.Duration) Rule {
	if now == nil {
		now = time.Now
	}
	skew, optErr := parseLeeway("ValidAtClock", leeway)
	if optErr != nil {
		return func(Token) error { return optErr }
	}
	return func(tok Token) error {
		return checkValidAt("ValidAtClock", tok, now(), skew)
	}
}

// MaxAge requires an "iat" claim that is no older than maxAge relative to time.Now(),
// optionally allowing a single non-negative clock-skew leeway.
func MaxAge(maxAge time.Duration, leeway ...time.Duration) Rule {
	if maxAge < 0 {
		return func(Token) error {
			return &RuleError{Rule: "MaxAge", Reason: "maxAge must be non-negative", Err: ErrInvalidOptions}
		}
	}
	skew, optErr := parseLeeway("MaxAge", leeway)
	if optErr != nil {
		return func(Token) error { return optErr }
	}
	return func(tok Token) error {
		iat, err := tok.GetIssuedAt()
		if err != nil {
			return &RuleError{Rule: "MaxAge", Reason: err.Error()}
		}
		if time.Now().Add(-skew).Sub(iat) > maxAge {
			return &RuleError{Rule: "MaxAge", Reason: "token exceeds maximum age", Err: ErrTokenExpired}
		}
		return nil
	}
}

// FooterEquals requires the token's authenticated footer to equal expected in constant time.
func FooterEquals(expected []byte) Rule {
	want := bytes.Clone(expected)
	return func(tok Token) error {
		if !encoding.ConstantTimeEqual(tok.footer, want) {
			return &RuleError{Rule: "FooterEquals", Reason: "footer mismatch"}
		}
		return nil
	}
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

// ForAnyAudience requires the "aud" claim to match at least one value in audiences.
func ForAnyAudience(audiences ...string) Rule {
	allowed := append([]string(nil), audiences...)
	return func(tok Token) error {
		if len(allowed) == 0 {
			return &RuleError{Rule: "ForAnyAudience", Reason: "no allowed audiences configured", Err: ErrInvalidOptions}
		}
		actual, err := tok.GetAudience()
		if err != nil {
			return &RuleError{Rule: "ForAnyAudience", Reason: err.Error()}
		}
		for _, aud := range allowed {
			if actual == aud {
				return nil
			}
		}
		return &RuleError{Rule: "ForAnyAudience", Reason: `claim "aud" mismatch`}
	}
}

// Subject requires the "sub" claim to equal sub.
func Subject(sub string) Rule {
	return requireStringClaim("Subject", ClaimSubject, sub)
}

// IdentifiedBy requires the "jti" claim to equal jti.
func IdentifiedBy(jti string) Rule {
	return requireStringClaim("IdentifiedBy", ClaimJTI, jti)
}

// HasClaim requires key to exist on the token.
func HasClaim(key string) Rule {
	return func(tok Token) error {
		if !tok.Has(key) {
			return &RuleError{Rule: "HasClaim", Reason: fmt.Sprintf("claim %q missing", key), Err: ErrClaimNotFound}
		}
		return nil
	}
}

// RequireClaim requires key to exist and decode to a value deeply equal to expected.
func RequireClaim(key string, expected any) Rule {
	return func(tok Token) error {
		if !tok.Has(key) {
			return &RuleError{Rule: "RequireClaim", Reason: fmt.Sprintf("claim %q missing", key), Err: ErrClaimNotFound}
		}
		if expected == nil {
			if tok.claims[key] != nil {
				return &RuleError{Rule: "RequireClaim", Reason: fmt.Sprintf("claim %q mismatch", key)}
			}
			return nil
		}
		dst := reflect.New(reflect.TypeOf(expected))
		if err := tok.Get(key, dst.Interface()); err != nil {
			return &RuleError{Rule: "RequireClaim", Reason: err.Error()}
		}
		if !reflect.DeepEqual(dst.Elem().Interface(), expected) {
			return &RuleError{Rule: "RequireClaim", Reason: fmt.Sprintf("claim %q mismatch", key)}
		}
		return nil
	}
}
