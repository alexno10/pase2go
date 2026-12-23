package paserk

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"

	"github.com/alexno10/pase2go/internal/encoding"
	"github.com/alexno10/pase2go/internal/errs"
	v4 "github.com/alexno10/pase2go/v4"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20"
)

// PASERK v4 password-based key-wrapping headers.
const (
	LocalPWHeader  = "k4.local-pw."
	SecretPWHeader = "k4.secret-pw."
)

const (
	pwSaltSize   = 16
	pwParamsSize = 16 // uint64BE(mem) || uint32BE(time) || uint32BE(para)
	pwNonceSize  = 24
	pwTagSize    = 32
	pwOverhead   = pwSaltSize + pwParamsSize + pwNonceSize + pwTagSize // 88 bytes

	// DefaultMaxMemory bounds Argon2id unwrap memory (1 GiB for SensitivePasswordOptions).
	// For untrusted network endpoints, prefer InteractivePasswordLimits().
	DefaultMaxMemory uint64 = 1024 * 1024 * 1024
	// DefaultMaxTime bounds Argon2id iterations during unwrapping.
	DefaultMaxTime uint32 = 10
	// DefaultMaxParallelism bounds Argon2id threads/goroutines during unwrapping.
	DefaultMaxParallelism uint32 = 4
)

// PasswordOptions configures Argon2id parameters for k4.local-pw and k4.secret-pw.
// Memory is specified in bytes (matching the PASERK wire format) and must be a
// multiple of 1024 bytes.
type PasswordOptions struct {
	Memory      uint64
	Time        uint32
	Parallelism uint32
}

// PasswordLimits caps the maximum Argon2id cost accepted when unwrapping a
// password-wrapped key from potentially untrusted input. Any zero field falls
// back to the corresponding DefaultPasswordLimits() bound.
type PasswordLimits struct {
	MaxMemory      uint64
	MaxTime        uint32
	MaxParallelism uint32
}

// DefaultPasswordOptions returns interactive-strength Argon2id parameters
// (64 MiB, 2 iterations, parallelism 1).
func DefaultPasswordOptions() PasswordOptions {
	return InteractivePasswordOptions()
}

// InteractivePasswordOptions returns interactive-strength Argon2id parameters
// (64 MiB, 2 iterations, parallelism 1).
func InteractivePasswordOptions() PasswordOptions {
	return PasswordOptions{
		Memory:      64 * 1024 * 1024,
		Time:        2,
		Parallelism: 1,
	}
}

// ModeratePasswordOptions returns moderate-strength Argon2id parameters
// (256 MiB, 3 iterations, parallelism 1).
func ModeratePasswordOptions() PasswordOptions {
	return PasswordOptions{
		Memory:      256 * 1024 * 1024,
		Time:        3,
		Parallelism: 1,
	}
}

// SensitivePasswordOptions returns high-security Argon2id parameters
// (1 GiB, 4 iterations, parallelism 1).
func SensitivePasswordOptions() PasswordOptions {
	return PasswordOptions{
		Memory:      1024 * 1024 * 1024,
		Time:        4,
		Parallelism: 1,
	}
}

// DefaultPasswordLimits returns the default resource bounds enforced by
// UnwrapLocalPW and UnwrapSecretPW.
func DefaultPasswordLimits() PasswordLimits {
	return PasswordLimits{
		MaxMemory:      DefaultMaxMemory,
		MaxTime:        DefaultMaxTime,
		MaxParallelism: DefaultMaxParallelism,
	}
}

// InteractivePasswordLimits returns stricter DoS-resistant Argon2id unwrap
// bounds (256 MiB, 4 iterations, parallelism 2) suitable for network services.
func InteractivePasswordLimits() PasswordLimits {
	return PasswordLimits{
		MaxMemory:      256 * 1024 * 1024,
		MaxTime:        4,
		MaxParallelism: 2,
	}
}

func normalizePasswordLimits(limits PasswordLimits) PasswordLimits {
	def := DefaultPasswordLimits()
	if limits.MaxMemory == 0 {
		limits.MaxMemory = def.MaxMemory
	}
	if limits.MaxTime == 0 {
		limits.MaxTime = def.MaxTime
	}
	if limits.MaxParallelism == 0 {
		limits.MaxParallelism = def.MaxParallelism
	}
	return limits
}

// WrapLocalPW wraps key with password using Argon2id and XChaCha20 (k4.local-pw).
// If opts is zero, DefaultPasswordOptions() is used.
func WrapLocalPW(key v4.SymmetricKey, password []byte, opts PasswordOptions) (string, error) {
	ptk := key.ExportBytes()
	if len(ptk) != v4.SymmetricKeySize {
		return "", fmt.Errorf("%w: symmetric key must be %d bytes", errs.ErrInvalidKey, v4.SymmetricKeySize)
	}
	defer encoding.ZeroBytes(ptk)
	return wrapPW(LocalPWHeader, ptk, password, opts)
}

// UnwrapLocalPW unwraps a k4.local-pw string using password and DefaultPasswordLimits().
func UnwrapLocalPW(s string, password []byte) (v4.SymmetricKey, error) {
	return UnwrapLocalPWWithLimits(s, password, DefaultPasswordLimits())
}

// UnwrapLocalPWWithLimits unwraps a k4.local-pw string while enforcing limits on Argon2id parameters.
// Any zero field in limits defaults to DefaultPasswordLimits().
func UnwrapLocalPWWithLimits(s string, password []byte, limits PasswordLimits) (v4.SymmetricKey, error) {
	ptk, err := unwrapPW(LocalPWHeader, s, password, v4.SymmetricKeySize, normalizePasswordLimits(limits))
	if err != nil {
		return v4.SymmetricKey{}, err
	}
	defer encoding.ZeroBytes(ptk)
	return v4.SymmetricKeyFromBytes(ptk)
}

// WrapSecretPW wraps an Ed25519 secret key with password using Argon2id and XChaCha20 (k4.secret-pw).
// If opts is zero, DefaultPasswordOptions() is used.
func WrapSecretPW(key v4.SecretKey, password []byte, opts PasswordOptions) (string, error) {
	ptk := key.ExportBytes()
	if len(ptk) != v4.SecretKeySize {
		return "", fmt.Errorf("%w: secret key must be %d bytes", errs.ErrInvalidKey, v4.SecretKeySize)
	}
	defer encoding.ZeroBytes(ptk)
	return wrapPW(SecretPWHeader, ptk, password, opts)
}

// UnwrapSecretPW unwraps a k4.secret-pw string using password and DefaultPasswordLimits().
func UnwrapSecretPW(s string, password []byte) (v4.SecretKey, error) {
	return UnwrapSecretPWWithLimits(s, password, DefaultPasswordLimits())
}

// UnwrapSecretPWWithLimits unwraps a k4.secret-pw string while enforcing limits on Argon2id parameters.
// Any zero field in limits defaults to DefaultPasswordLimits().
func UnwrapSecretPWWithLimits(s string, password []byte, limits PasswordLimits) (v4.SecretKey, error) {
	ptk, err := unwrapPW(SecretPWHeader, s, password, v4.SecretKeySize, normalizePasswordLimits(limits))
	if err != nil {
		return v4.SecretKey{}, err
	}
	defer encoding.ZeroBytes(ptk)
	return v4.SecretKeyFromBytes(ptk)
}

func validatePasswordOptions(opts PasswordOptions, limits PasswordLimits) (uint32, error) {
	return validatePasswordOptionsWithErr(opts, limits, errs.ErrInvalidToken)
}

func validatePasswordOptionsWithErr(opts PasswordOptions, limits PasswordLimits, baseErr error) (uint32, error) {
	if opts.Parallelism < 1 || opts.Parallelism > 255 {
		return 0, fmt.Errorf("%w: invalid argon2 parallelism", baseErr)
	}
	if limits.MaxParallelism > 0 && opts.Parallelism > limits.MaxParallelism {
		return 0, fmt.Errorf("%w: argon2 parallelism exceeds limit", baseErr)
	}
	if opts.Time < 1 || (limits.MaxTime > 0 && opts.Time > limits.MaxTime) {
		return 0, fmt.Errorf("%w: invalid argon2 time cost", baseErr)
	}
	minMem := uint64(8) * 1024 * uint64(opts.Parallelism)
	if opts.Memory < minMem || opts.Memory%1024 != 0 {
		return 0, fmt.Errorf("%w: invalid argon2 memory cost", baseErr)
	}
	if limits.MaxMemory > 0 && opts.Memory > limits.MaxMemory {
		return 0, fmt.Errorf("%w: argon2 memory cost exceeds limit", baseErr)
	}
	memKiB := opts.Memory / 1024
	if memKiB > math.MaxUint32 {
		return 0, fmt.Errorf("%w: argon2 memory cost overflow", baseErr)
	}
	return uint32(memKiB), nil
}

func wrapPW(header string, ptk, password []byte, opts PasswordOptions) (string, error) {
	if opts == (PasswordOptions{}) {
		opts = DefaultPasswordOptions()
	}
	memKiB, err := validatePasswordOptionsWithErr(opts, PasswordLimits{}, errs.ErrInvalidOptions)
	if err != nil {
		return "", err
	}

	out := make([]byte, pwOverhead+len(ptk))
	salt := out[:pwSaltSize]
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("paserk: generate salt: %w", err)
	}
	binary.BigEndian.PutUint64(out[16:24], opts.Memory)
	binary.BigEndian.PutUint32(out[24:28], opts.Time)
	binary.BigEndian.PutUint32(out[28:32], opts.Parallelism)

	nonce := out[32 : 32+pwNonceSize]
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("paserk: generate nonce: %w", err)
	}

	preKey := argon2.IDKey(password, salt, opts.Time, memKiB, uint8(opts.Parallelism), 32)
	defer encoding.ZeroBytes(preKey)

	var encKey, authKey [32]byte
	defer encoding.ZeroBytes(encKey[:])
	defer encoding.ZeroBytes(authKey[:])

	if err := derivePWSubkey(0xFF, preKey, &encKey); err != nil {
		return "", err
	}
	if err := derivePWSubkey(0xFE, preKey, &authKey); err != nil {
		return "", err
	}

	edkOffset := pwSaltSize + pwParamsSize + pwNonceSize
	edk := out[edkOffset : edkOffset+len(ptk)]
	cipher, err := chacha20.NewUnauthenticatedCipher(encKey[:], nonce)
	if err != nil {
		return "", fmt.Errorf("paserk: xchacha20 init: %w", err)
	}
	cipher.XORKeyStream(edk, ptk)

	var tag [pwTagSize]byte
	if err := computePWTag(authKey[:], header, out[:edkOffset+len(ptk)], &tag); err != nil {
		return "", err
	}
	copy(out[edkOffset+len(ptk):], tag[:])

	return header + encoding.Encode(out), nil
}

func unwrapPW(header, s string, password []byte, expectedKeyLen int, limits PasswordLimits) ([]byte, error) {
	raw, err := decodeWithHeader(s, header, pwOverhead+expectedKeyLen)
	if err != nil {
		return nil, err
	}

	salt := raw[:pwSaltSize]
	opts := PasswordOptions{
		Memory:      binary.BigEndian.Uint64(raw[16:24]),
		Time:        binary.BigEndian.Uint32(raw[24:28]),
		Parallelism: binary.BigEndian.Uint32(raw[28:32]),
	}
	memKiB, err := validatePasswordOptionsWithErr(opts, limits, errs.ErrInvalidToken)
	if err != nil {
		return nil, err
	}

	edkOffset := pwSaltSize + pwParamsSize + pwNonceSize
	nonce := raw[32:edkOffset]
	edk := raw[edkOffset : edkOffset+expectedKeyLen]
	tag := raw[edkOffset+expectedKeyLen:]

	preKey := argon2.IDKey(password, salt, opts.Time, memKiB, uint8(opts.Parallelism), 32)
	defer encoding.ZeroBytes(preKey)

	var authKey [32]byte
	defer encoding.ZeroBytes(authKey[:])
	if err := derivePWSubkey(0xFE, preKey, &authKey); err != nil {
		return nil, err
	}

	var expectedTag [pwTagSize]byte
	if err := computePWTag(authKey[:], header, raw[:edkOffset+expectedKeyLen], &expectedTag); err != nil {
		return nil, err
	}
	if !encoding.ConstantTimeEqual(tag, expectedTag[:]) {
		return nil, errs.ErrInvalidMAC
	}

	var encKey [32]byte
	defer encoding.ZeroBytes(encKey[:])
	if err := derivePWSubkey(0xFF, preKey, &encKey); err != nil {
		return nil, err
	}

	cipher, err := chacha20.NewUnauthenticatedCipher(encKey[:], nonce)
	if err != nil {
		return nil, fmt.Errorf("paserk: xchacha20 init: %w", err)
	}
	ptk := make([]byte, len(edk))
	cipher.XORKeyStream(ptk, edk)
	return ptk, nil
}

func derivePWSubkey(prefix byte, preKey []byte, dst *[32]byte) error {
	h, err := blake2b.New(32, nil)
	if err != nil {
		return fmt.Errorf("paserk: blake2b init: %w", err)
	}
	_, _ = h.Write([]byte{prefix})
	_, _ = h.Write(preKey)
	h.Sum(dst[:0])
	return nil
}

func computePWTag(authKey []byte, header string, bodyWithoutTag []byte, dst *[pwTagSize]byte) error {
	h, err := blake2b.New(pwTagSize, authKey)
	if err != nil {
		return fmt.Errorf("paserk: blake2b mac init: %w", err)
	}
	_, _ = h.Write([]byte(header))
	_, _ = h.Write(bodyWithoutTag)
	h.Sum(dst[:0])
	return nil
}
