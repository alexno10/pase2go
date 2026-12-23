package paserk

import (
	"strings"

	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
)

// Type identifies a validated PASERK v4 (k4) string format.
type Type uint8

const (
	TypeUnknown Type = iota
	TypeLocal
	TypePublic
	TypeSecret
	TypeLID
	TypePID
	TypeSID
	TypeLocalWrapPIE
	TypeSecretWrapPIE
	TypeLocalWrapCustom
	TypeSecretWrapCustom
	TypeLocalPW
	TypeSecretPW
	TypeSeal
)

// String returns the canonical PASERK v4 type name (e.g. "k4.local", "k4.seal").
func (t Type) String() string {
	switch t {
	case TypeLocal:
		return "k4.local"
	case TypePublic:
		return "k4.public"
	case TypeSecret:
		return "k4.secret"
	case TypeLID:
		return "k4.lid"
	case TypePID:
		return "k4.pid"
	case TypeSID:
		return "k4.sid"
	case TypeLocalWrapPIE:
		return "k4.local-wrap.pie"
	case TypeSecretWrapPIE:
		return "k4.secret-wrap.pie"
	case TypeLocalWrapCustom:
		return "k4.local-wrap.<custom>"
	case TypeSecretWrapCustom:
		return "k4.secret-wrap.<custom>"
	case TypeLocalPW:
		return "k4.local-pw"
	case TypeSecretPW:
		return "k4.secret-pw"
	case TypeSeal:
		return "k4.seal"
	default:
		return "unknown"
	}
}

// Inspect validates the structural format and strict Base64url encoding of s
// and returns its PASERK v4 Type without performing cryptographic decryption.
func Inspect(s string) (Type, error) {
	switch {
	case strings.HasPrefix(s, LocalHeader):
		if err := validateEncodedLen(s, LocalHeader, v4.SymmetricKeySize); err != nil {
			return TypeUnknown, err
		}
		return TypeLocal, nil
	case strings.HasPrefix(s, PublicHeader):
		if err := validateEncodedLen(s, PublicHeader, v4.PublicKeySize); err != nil {
			return TypeUnknown, err
		}
		return TypePublic, nil
	case strings.HasPrefix(s, SecretHeader):
		if err := validateEncodedLen(s, SecretHeader, v4.SecretKeySize); err != nil {
			return TypeUnknown, err
		}
		return TypeSecret, nil
	case strings.HasPrefix(s, LIDHeader):
		if err := validateEncodedLen(s, LIDHeader, idDigestSize); err != nil {
			return TypeUnknown, err
		}
		return TypeLID, nil
	case strings.HasPrefix(s, PIDHeader):
		if err := validateEncodedLen(s, PIDHeader, idDigestSize); err != nil {
			return TypeUnknown, err
		}
		return TypePID, nil
	case strings.HasPrefix(s, SIDHeader):
		if err := validateEncodedLen(s, SIDHeader, idDigestSize); err != nil {
			return TypeUnknown, err
		}
		return TypeSID, nil
	case strings.HasPrefix(s, LocalWrapPIEHeader):
		if err := validateEncodedLen(s, LocalWrapPIEHeader, pieOverhead+v4.SymmetricKeySize); err != nil {
			return TypeUnknown, err
		}
		return TypeLocalWrapPIE, nil
	case strings.HasPrefix(s, SecretWrapPIEHeader):
		if err := validateEncodedLen(s, SecretWrapPIEHeader, pieOverhead+v4.SecretKeySize); err != nil {
			return TypeUnknown, err
		}
		return TypeSecretWrapPIE, nil
	case strings.HasPrefix(s, LocalWrapPrefix):
		if _, _, err := parseCustomWrapString(s, LocalWrapPrefix); err != nil {
			return TypeUnknown, err
		}
		return TypeLocalWrapCustom, nil
	case strings.HasPrefix(s, SecretWrapPrefix):
		if _, _, err := parseCustomWrapString(s, SecretWrapPrefix); err != nil {
			return TypeUnknown, err
		}
		return TypeSecretWrapCustom, nil
	case strings.HasPrefix(s, LocalPWHeader):
		if err := validateEncodedLen(s, LocalPWHeader, pwOverhead+v4.SymmetricKeySize); err != nil {
			return TypeUnknown, err
		}
		return TypeLocalPW, nil
	case strings.HasPrefix(s, SecretPWHeader):
		if err := validateEncodedLen(s, SecretPWHeader, pwOverhead+v4.SecretKeySize); err != nil {
			return TypeUnknown, err
		}
		return TypeSecretPW, nil
	case strings.HasPrefix(s, SealHeader):
		if err := validateEncodedLen(s, SealHeader, sealPayloadSize); err != nil {
			return TypeUnknown, err
		}
		return TypeSeal, nil
	default:
		return TypeUnknown, errs.ErrInvalidHeader
	}
}
