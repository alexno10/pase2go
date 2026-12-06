//go:build go1.27

// Package pqc is EXPERIMENTAL - DO NOT USE IN PRODUCTION.
//
// It organizes experimental Post-Quantum Cryptography (PQC) and hybrid
// extensions built on top of github.com/alexno10/pase2go's version-agnostic
// core (Token, Parser, LocalEncryptor, LocalDecryptor, PublicSigner,
// PublicVerifier):
//
//   - github.com/alexno10/pase2go/x/pqc/v5: Official PASETO v5 draft (AES-256-CTR + HMAC-SHA384, ML-DSA-87)
//   - github.com/alexno10/pase2go/x/pqc/v6: Official PASETO v6 draft (XChaCha20 + BLAKE2b, ML-DSA-44)
//   - github.com/alexno10/pase2go/x/pqc/hybrid: Hybrid Ed25519 + ML-DSA-65 signatures
//   - github.com/alexno10/pase2go/x/pqc/seal: Post-quantum & hybrid symmetric key sealing via crypto/hpke
//
// None of the subpackages under x/pqc carry API stability or production
// security guarantees.
package pqc
