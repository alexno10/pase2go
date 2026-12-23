package pase2go

import (
	"fmt"
	"sync"
)

// LocalKeyResolver selects a LocalDecryptor for an incoming token based on its
// unverified TokenInfo (such as a "kid" or "wpk" JSON footer field).
type LocalKeyResolver interface {
	ResolveLocal(info TokenInfo) (LocalDecryptor, error)
}

// PublicKeyResolver selects a PublicVerifier for an incoming token based on its
// unverified TokenInfo (such as a "kid" JSON footer field).
type PublicKeyResolver interface {
	ResolvePublic(info TokenInfo) (PublicVerifier, error)
}

// LocalKeyResolverFunc adapts an ordinary function to LocalKeyResolver.
type LocalKeyResolverFunc func(info TokenInfo) (LocalDecryptor, error)

// ResolveLocal calls f(info).
func (f LocalKeyResolverFunc) ResolveLocal(info TokenInfo) (LocalDecryptor, error) {
	return f(info)
}

// PublicKeyResolverFunc adapts an ordinary function to PublicKeyResolver.
type PublicKeyResolverFunc func(info TokenInfo) (PublicVerifier, error)

// ResolvePublic calls f(info).
func (f PublicKeyResolverFunc) ResolvePublic(info TokenInfo) (PublicVerifier, error) {
	return f(info)
}

// Keyring is a concurrency-safe in-memory key store supporting multi-key lookup
// and key rotation by JSON footer "kid" claim.
type Keyring struct {
	mu            sync.RWMutex
	localKeys     map[string]LocalDecryptor
	publicKeys    map[string]PublicVerifier
	defaultLocal  string
	defaultPublic string
}

// NewKeyring returns an empty Keyring ready for concurrent use.
func NewKeyring() *Keyring {
	return &Keyring{
		localKeys:  make(map[string]LocalDecryptor),
		publicKeys: make(map[string]PublicVerifier),
	}
}

// AddLocal registers a LocalDecryptor under kid.
func (k *Keyring) AddLocal(kid string, dec LocalDecryptor) {
	if k == nil || kid == "" || dec == nil {
		return
	}
	k.mu.Lock()
	if k.localKeys == nil {
		k.localKeys = make(map[string]LocalDecryptor)
	}
	k.localKeys[kid] = dec
	k.mu.Unlock()
}

// RemoveLocal removes the LocalDecryptor registered under kid.
func (k *Keyring) RemoveLocal(kid string) {
	if k == nil {
		return
	}
	k.mu.Lock()
	delete(k.localKeys, kid)
	if k.defaultLocal == kid {
		k.defaultLocal = ""
	}
	k.mu.Unlock()
}

// SetDefaultLocal sets the fallback kid used when a token has no footer "kid".
func (k *Keyring) SetDefaultLocal(kid string) {
	if k == nil {
		return
	}
	k.mu.Lock()
	k.defaultLocal = kid
	k.mu.Unlock()
}

// AddPublic registers a PublicVerifier under kid.
func (k *Keyring) AddPublic(kid string, ver PublicVerifier) {
	if k == nil || kid == "" || ver == nil {
		return
	}
	k.mu.Lock()
	if k.publicKeys == nil {
		k.publicKeys = make(map[string]PublicVerifier)
	}
	k.publicKeys[kid] = ver
	k.mu.Unlock()
}

// RemovePublic removes the PublicVerifier registered under kid.
func (k *Keyring) RemovePublic(kid string) {
	if k == nil {
		return
	}
	k.mu.Lock()
	delete(k.publicKeys, kid)
	if k.defaultPublic == kid {
		k.defaultPublic = ""
	}
	k.mu.Unlock()
}

// SetDefaultPublic sets the fallback kid used when a token has no footer "kid".
func (k *Keyring) SetDefaultPublic(kid string) {
	if k == nil {
		return
	}
	k.mu.Lock()
	k.defaultPublic = kid
	k.mu.Unlock()
}

func extractFooterKID(footer []byte) (string, error) {
	if len(footer) == 0 {
		return "", nil
	}
	var doc struct {
		KID string `json:"kid"`
	}
	if err := (JSONCodec{}).Unmarshal(footer, &doc); err != nil {
		return "", fmt.Errorf("%w: footer is not valid JSON", ErrInvalidToken)
	}
	return doc.KID, nil
}

// ResolveLocal selects the LocalDecryptor matching the token's JSON footer "kid",
// falling back to the configured default local key if no "kid" is present.
func (k *Keyring) ResolveLocal(info TokenInfo) (LocalDecryptor, error) {
	if k == nil {
		return nil, ErrKeyNotFound
	}
	kid, err := extractFooterKID(info.Footer)
	if err != nil {
		return nil, err
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if kid == "" {
		kid = k.defaultLocal
	}
	if kid == "" {
		return nil, fmt.Errorf("%w: missing footer kid", ErrKeyNotFound)
	}
	dec, ok := k.localKeys[kid]
	if !ok {
		return nil, fmt.Errorf("%w: local kid %q", ErrKeyNotFound, kid)
	}
	return dec, nil
}

// ResolvePublic selects the PublicVerifier matching the token's JSON footer "kid",
// falling back to the configured default public key if no "kid" is present.
func (k *Keyring) ResolvePublic(info TokenInfo) (PublicVerifier, error) {
	if k == nil {
		return nil, ErrKeyNotFound
	}
	kid, err := extractFooterKID(info.Footer)
	if err != nil {
		return nil, err
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if kid == "" {
		kid = k.defaultPublic
	}
	if kid == "" {
		return nil, fmt.Errorf("%w: missing footer kid", ErrKeyNotFound)
	}
	ver, ok := k.publicKeys[kid]
	if !ok {
		return nil, fmt.Errorf("%w: public kid %q", ErrKeyNotFound, kid)
	}
	return ver, nil
}
