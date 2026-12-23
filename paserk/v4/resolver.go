package paserk

import (
	"fmt"
	"strings"
	"sync"

	"github.com/alexno10/pase2go"
	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
)

// ephemeralLocalDecryptor decrypts a single v4.local token with an unwrapped
// data key and wipes the ephemeral key immediately after Decrypt completes.
type ephemeralLocalDecryptor struct {
	key v4.SymmetricKey
}

func (d ephemeralLocalDecryptor) Decrypt(token string, implicit []byte) ([]byte, []byte, error) {
	defer d.key.Clear()
	return v4.Decrypt(d.key, token, implicit)
}

// EnvelopeResolver implements pase2go.LocalKeyResolver for PASETO v4.local
// tokens carrying a PASERK wrapped key ("wpk") in their JSON footer
// (k4.local-wrap.pie, k4.seal, or custom k4.local-wrap.<protocol>).
// Unwrapped ephemeral data keys are automatically cleared after decryption.
type EnvelopeResolver struct {
	mu              sync.RWMutex
	wrappingKeys    map[string]v4.SymmetricKey
	defaultWrapping string
	sealingKeys     map[string]v4.SecretKey
	defaultSealing  string
	customWrappers  map[string]CustomWrapper
}

// NewEnvelopeResolver returns a concurrency-safe EnvelopeResolver.
func NewEnvelopeResolver() *EnvelopeResolver {
	return &EnvelopeResolver{
		wrappingKeys:   make(map[string]v4.SymmetricKey),
		sealingKeys:    make(map[string]v4.SecretKey),
		customWrappers: make(map[string]CustomWrapper),
	}
}

// NewPIEEnvelopeResolver returns a LocalKeyResolver that unwraps "wpk"
// (k4.local-wrap.pie) footer keys using a single wrapping key.
func NewPIEEnvelopeResolver(kek v4.SymmetricKey) *EnvelopeResolver {
	r := NewEnvelopeResolver()
	r.AddWrappingKey("default", kek)
	r.SetDefaultWrappingKey("default")
	return r
}

// NewSealEnvelopeResolver returns a LocalKeyResolver that unseals "wpk"
// (k4.seal) footer keys using a single Ed25519 recipient secret key.
func NewSealEnvelopeResolver(sk v4.SecretKey) *EnvelopeResolver {
	r := NewEnvelopeResolver()
	r.AddSealingKey("default", sk)
	r.SetDefaultSealingKey("default")
	return r
}

// AddWrappingKey registers a PIE wrapping key (KEK) under kid.
func (r *EnvelopeResolver) AddWrappingKey(kid string, kek v4.SymmetricKey) {
	if r == nil || kid == "" {
		return
	}
	r.mu.Lock()
	r.wrappingKeys[kid] = kek
	r.mu.Unlock()
}

// SetDefaultWrappingKey sets the fallback KEK kid when footer has no "kid".
func (r *EnvelopeResolver) SetDefaultWrappingKey(kid string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.defaultWrapping = kid
	r.mu.Unlock()
}

// AddSealingKey registers a k4.seal recipient SecretKey under kid.
func (r *EnvelopeResolver) AddSealingKey(kid string, sk v4.SecretKey) {
	if r == nil || kid == "" {
		return
	}
	r.mu.Lock()
	r.sealingKeys[kid] = sk
	r.mu.Unlock()
}

// SetDefaultSealingKey sets the fallback sealing SecretKey kid when footer has no "kid".
func (r *EnvelopeResolver) SetDefaultSealingKey(kid string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.defaultSealing = kid
	r.mu.Unlock()
}

// AddCustomWrapper registers a CustomWrapper for k4.local-wrap.<protocol>.
func (r *EnvelopeResolver) AddCustomWrapper(w CustomWrapper) {
	if r == nil || w == nil {
		return
	}
	proto := w.Protocol()
	if err := validateCustomProtocol(proto); err != nil {
		return
	}
	r.mu.Lock()
	r.customWrappers[proto] = w
	r.mu.Unlock()
}

// ResolveLocal extracts {"wpk", "kid"} from info.Footer, unwraps or unseals the
// v4.SymmetricKey, and returns a self-clearing LocalDecryptor.
func (r *EnvelopeResolver) ResolveLocal(info pase2go.TokenInfo) (pase2go.LocalDecryptor, error) {
	if r == nil {
		return nil, errs.ErrKeyNotFound
	}
	if len(info.Footer) == 0 {
		return nil, fmt.Errorf("%w: missing footer wpk", errs.ErrInvalidToken)
	}
	var footerDoc struct {
		KID string `json:"kid"`
		WPK string `json:"wpk"`
	}
	if err := (pase2go.JSONCodec{}).Unmarshal(info.Footer, &footerDoc); err != nil {
		return nil, fmt.Errorf("%w: invalid JSON footer", errs.ErrInvalidToken)
	}
	if footerDoc.WPK == "" {
		return nil, fmt.Errorf("%w: missing wpk in footer", errs.ErrKeyNotFound)
	}

	switch {
	case strings.HasPrefix(footerDoc.WPK, LocalWrapPIEHeader):
		r.mu.RLock()
		kid := footerDoc.KID
		if kid == "" {
			kid = r.defaultWrapping
		}
		kek, ok := r.wrappingKeys[kid]
		r.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("%w: wrapping key %q", errs.ErrKeyNotFound, kid)
		}
		dataKey, err := UnwrapLocalPIE(footerDoc.WPK, kek)
		if err != nil {
			return nil, err
		}
		return ephemeralLocalDecryptor{key: dataKey}, nil

	case strings.HasPrefix(footerDoc.WPK, SealHeader):
		r.mu.RLock()
		kid := footerDoc.KID
		if kid == "" {
			kid = r.defaultSealing
		}
		sk, ok := r.sealingKeys[kid]
		r.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("%w: sealing key %q", errs.ErrKeyNotFound, kid)
		}
		dataKey, err := Unseal(footerDoc.WPK, sk)
		if err != nil {
			return nil, err
		}
		return ephemeralLocalDecryptor{key: dataKey}, nil

	case strings.HasPrefix(footerDoc.WPK, LocalWrapPrefix):
		proto, _, err := parseCustomWrapString(footerDoc.WPK, LocalWrapPrefix)
		if err != nil {
			return nil, err
		}
		r.mu.RLock()
		w, ok := r.customWrappers[proto]
		r.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("%w: custom wrapper %q", errs.ErrKeyNotFound, proto)
		}
		dataKey, err := UnwrapLocalCustom(footerDoc.WPK, w)
		if err != nil {
			return nil, err
		}
		return ephemeralLocalDecryptor{key: dataKey}, nil

	default:
		return nil, errs.ErrInvalidHeader
	}
}
