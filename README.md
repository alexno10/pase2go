# Pure Go PASETO — v4, PASERK & Post-Quantum

[![CI](https://github.com/alexno10/paseto/actions/workflows/ci.yml/badge.svg)](https://github.com/alexno10/paseto/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/alexno10/paseto.svg)](https://pkg.go.dev/github.com/alexno10/paseto)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A **100% Pure Go** (zero-CGO), idiomatic, high-performance **PASETO & PASERK** library built around a version-agnostic token/parser core:
- **Production Core (`v4`, `paserk/v4`):** Complete, vector-verified **PASETO v4** and **PASERK v4** (`k4.*`).
- **Post-Quantum & Hybrid Suite (`x/pqc`):** Experimental **PASETO v5/v6 drafts** (`ML-DSA-87`, `ML-DSA-44`), composite **Ed25519 + ML-DSA-65** hybrid signatures, and **ML-KEM / HPKE** symmetric key sealing using Go 1.27's standard library (`crypto/mldsa`, `crypto/mlkem`, `crypto/hpke`).

## Packages & Stability

| Package | Scope | Status | Min Go |
|---|---|---|---|
| `github.com/alexno10/paseto` | Version-agnostic `Token`, `Parser`, `Codec`, validation `Rule`s | Stable (`v0.x`) | `1.26+` |
| `github.com/alexno10/paseto/v4` | `v4.local` (XChaCha20 + BLAKE2b) & `v4.public` (Ed25519) | Stable (`v0.x`) | `1.26+` |
| `github.com/alexno10/paseto/paserk/v4` | Full PASERK v4 (`local`/`public`/`secret`, `lid`/`pid`/`sid`, `pie`, `pw`, `seal`) | Stable (`v0.x`) | `1.26+` |
| `github.com/alexno10/paseto/x/pqc/v5` | Draft PASETO v5 (`v5.local` AES-256-CTR+HMAC-SHA384, `v5.public` ML-DSA-87) | Experimental | `1.27+` |
| `github.com/alexno10/paseto/x/pqc/v6` | Draft PASETO v6 (`v6.local` XChaCha20+BLAKE2b, `v6.public` ML-DSA-44) | Experimental | `1.27+` |
| `github.com/alexno10/paseto/x/pqc/hybrid` | Composite **Ed25519 + ML-DSA-65** signatures (defense-in-depth) | Experimental | `1.27+` |
| `github.com/alexno10/paseto/x/pqc/seal` | RFC 9180 HPKE key sealing (`X25519+ML-KEM-768`, `ML-KEM-1024`) | Experimental | `1.27+` |

## Features & Security Properties

- **Pure Go / Zero CGO:** Built exclusively on the Go standard library and `golang.org/x/crypto`.
- **Clean Modern Scope:** Implements **PASETO v4** + **PASERK v4** as the production baseline alongside the **`x/pqc`** post-quantum/hybrid suite; legacy versions (`v1`–`v3`) are intentionally excluded to minimize attack surface.
- **Strict Base64url:** Uses `base64.RawURLEncoding.Strict()` and rejects padding (`=`), non-canonical trailing bits, and whitespace (including `\r` and `\n`).
- **Constant-Time Verification:** All MAC/tag comparisons use `crypto/subtle.ConstantTimeCompare` and verify authentication tags **before** decrypting ciphertexts.
- **Constant-Time Ed25519 → X25519 Map:** `k4.seal` converts Ed25519 keys to X25519 using constant-time 5×51-bit $\mathbb{F}_{2^{255}-19}$ field arithmetic with full canonical and curve-membership validation.
- **Memory Hygiene:** Sensitive key types expose `.Clear()` to zero underlying buffers, and internal temporary key/nonce arrays are wiped after use.
- **Official Vector Compliance:** Verified against 100% of official `paseto-standard/test-vectors` for `v4.json` and all 11 `PASERK/k4.*.json` suites.
- **Post-Quantum & Hybrid Ready:** `Token` and `Parser` operate over `Codec`, `LocalEncryptor`, `LocalDecryptor`, `PublicSigner`, and `PublicVerifier` interfaces, allowing seamless switching between `v4`, `v5`, `v6`, and `hybrid`.

## Installation

```bash
go get github.com/alexno10/paseto@v0.2.0
```

- **Go 1.26+** for the production core (`paseto`, `v4`, `paserk/v4`).
- **Go 1.27+** to build and use the experimental `x/pqc/...` packages backed by stdlib `crypto/mldsa`, `crypto/mlkem`, and `crypto/hpke`.

---

## Quickstart

### 1. Symmetric Tokens (`v4.local`)

```go
package main

import (
	"fmt"
	"log"
	"time"

	"github.com/alexno10/paseto"
	v4 "github.com/alexno10/paseto/v4"
)

func main() {
	key := v4.NewSymmetricKey()
	defer key.Clear()

	tok := paseto.NewToken()
	tok.SetIssuer("auth.example.com")
	tok.SetSubject("user-42")
	tok.SetAudience("api.example.com")
	tok.SetExpiration(time.Now().Add(15 * time.Minute))
	tok.Set("role", "admin")
	tok.SetFooter([]byte(`{"kid":"k4.lid.example"}`))

	implicit := []byte("tenant=acme")

	encrypted, err := tok.V4Encrypt(key, implicit)
	if err != nil {
		log.Fatal(err)
	}

	// NewParser() automatically enforces NotExpired() alongside custom rules.
	parser := paseto.NewParser(
		paseto.WithRules(
			paseto.IssuedBy("auth.example.com"),
			paseto.ForAudience("api.example.com"),
			paseto.ValidAt(time.Now(), 30*time.Second),
		),
	)

	parsed, err := parser.ParseV4Local(key, encrypted, implicit)
	if err != nil {
		log.Fatal(err)
	}

	var role string
	_ = parsed.Get("role", &role)
	fmt.Println("role:", role, "footer:", string(parsed.Footer()))
}
```

### 2. Asymmetric Signed Tokens (`v4.public`) & PEM Keys

```go
sk := v4.NewAsymmetricSecretKey()
defer sk.Clear()
pk := sk.Public()

tok := paseto.NewToken()
tok.SetSubject("service-a")
tok.SetExpiration(time.Now().Add(time.Hour))

signed, err := tok.V4Sign(sk, nil)
if err != nil {
	log.Fatal(err)
}

// Export and re-import Ed25519 keys via PEM (PKCS#8 / PKIX)
pkPEM, _ := pk.ExportPEM()
pkReloaded, _ := v4.PublicKeyFromPEM(pkPEM)

parsed, err := paseto.NewParser().ParseV4Public(pkReloaded, signed, nil)
if err != nil {
	log.Fatal(err)
}
sub, _ := parsed.GetSubject()
fmt.Println("subject:", sub)
```

### 3. PASERK v4 (`paserk/v4`)

```go
package main

import (
	"fmt"
	"log"

	paserk "github.com/alexno10/paseto/paserk/v4"
	v4 "github.com/alexno10/paseto/v4"
)

func main() {
	sym := v4.NewSymmetricKey()
	wrappingKey := v4.NewSymmetricKey()
	sk := v4.NewAsymmetricSecretKey()
	pk := sk.Public()

	// Plaintext serialization (k4.local, k4.public, k4.secret)
	k4Local, _ := paserk.EncodeLocal(sym)
	k4Public, _ := paserk.EncodePublic(pk)
	k4Secret, _ := paserk.EncodeSecret(sk)

	// Key Identifiers (k4.lid, k4.pid, k4.sid)
	lid, _ := paserk.LocalID(sym)
	pid, _ := paserk.PublicID(pk)
	sid, _ := paserk.SecretID(sk)
	fmt.Println(k4Local, k4Public, k4Secret, lid, pid, sid)

	// Symmetric PIE wrapping (k4.local-wrap.pie, k4.secret-wrap.pie)
	wrappedLocal, _ := paserk.WrapLocalPIE(sym, wrappingKey)
	unwrappedLocal, err := paserk.UnwrapLocalPIE(wrappedLocal, wrappingKey)
	if err != nil || !unwrappedLocal.Equal(sym) {
		log.Fatal("PIE unwrap failed")
	}

	// Password-based wrapping with Argon2id (k4.local-pw, k4.secret-pw)
	pwWrapped, _ := paserk.WrapLocalPW(sym, []byte("correct horse battery staple"), paserk.DefaultPasswordOptions())
	pwUnwrapped, err := paserk.UnwrapLocalPW(pwWrapped, []byte("correct horse battery staple"))
	if err != nil || !pwUnwrapped.Equal(sym) {
		log.Fatal("password unwrap failed")
	}

	// Asymmetric sealing to an Ed25519 public key (k4.seal)
	sealed, _ := paserk.Seal(sym, pk)
	unsealed, err := paserk.Unseal(sealed, sk)
	if err != nil || !unsealed.Equal(sym) {
		log.Fatal("seal round-trip failed")
	}
}
```

### 4. Custom `Codec` Injection

Implement `paseto.Codec` (`Marshal(any) ([]byte, error)` and `Unmarshal([]byte, any) error`) to serialize payloads in CBOR, MessagePack, or any custom format:

```go
tok := paseto.NewToken(paseto.WithTokenCodec(myCodec))
tok.Set("sub", "user-1")
tok.SetExpiration(time.Now().Add(time.Minute))

signed, _ := tok.V4Sign(sk, nil)
parser := paseto.NewParser(paseto.WithCodec(myCodec))
parsed, _ := parser.ParseV4Public(pk, signed, nil)
```

---

## Post-Quantum & Hybrid Suite (`x/pqc`)

> **WARNING: `x/pqc` IS EXPERIMENTAL — DO NOT USE IN PRODUCTION.**
> Subpackages under `x/pqc/` require Go 1.27+ (`//go:build go1.27`). Draft specifications (`v5`, `v6`) and experimental prefixes (`xk5.`, `xk6.`, `xpqc.`) carry no wire-stability guarantees.

- **Draft PASETO v5 ([`x/pqc/v5`](x/pqc/v5)) & v6 ([`x/pqc/v6`](x/pqc/v6)):**
  ```go
  // Draft v5 (ML-DSA-87) or v6 (ML-DSA-44) — both bind public key in PAE
  sk, _ := v5.NewAsymmetricSecretKey() // or v6.NewAsymmetricSecretKey()
  defer sk.Clear()

  signed, _ := tok.SignWith(sk, implicit)
  parsed, _ := paseto.NewParser().ParsePublic(sk.Public(), signed, implicit)
  ```
- **Hybrid Signatures ([`x/pqc/hybrid`](x/pqc/hybrid)) — `Ed25519 + ML-DSA-65`:**
  ```go
  // Both Ed25519 and ML-DSA-65 signatures must verify
  sk, _ := hybrid.GenerateKey()
  defer sk.Clear()

  signed, _ := tok.SignWith(sk, implicit)
  parsed, _ := paseto.NewParser().ParsePublic(sk.Public(), signed, implicit)
  ```
- **PQ & Hybrid Key Sealing ([`x/pqc/seal`](x/pqc/seal)) — `crypto/hpke`:**
  ```go
  recipientSK, _ := seal.GenerateKey(seal.SuiteX25519MLKEM768) // or seal.SuiteMLKEM1024
  defer recipientSK.Clear()

  sealed, _ := seal.SealV4(v4.NewSymmetricKey(), recipientSK.Public())
  unsealed, _ := seal.UnsealV4(sealed, recipientSK)
  ```

See [`x/pqc/README.md`](x/pqc/README.md) for full details and comparative token-size/latency benchmarks across `v4`, `v5`, `v6`, `hybrid`, and `seal`.

---

## Verification

- **Official Test Vectors:** All vectors in `v4/testdata/v4.json` and all 11 `paserk/v4/testdata/k4.*.json` suites pass under `go test -race ./...`.
- **CI Matrix:** GitHub Actions runs `go vet ./...` and `go test -race -count=1 ./...` across Go `1.26` and `1.27` (Linux + Windows).
- **Fuzz Testing (9 targets, zero panics):**
  - Core: `FuzzParseV4Local`, `FuzzParseV4Public`, `FuzzPASERKDecode` (30s each).
  - Experimental `x/pqc`: `FuzzV5LocalDecrypt`, `FuzzV5PublicVerify`, `FuzzV6LocalDecrypt`, `FuzzV6PublicVerify`, `FuzzHybridVerify`, `FuzzSealUnseal` (15s each).

## License

This project is licensed under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) for vulnerability reporting guidelines.
