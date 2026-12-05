# Pure Go PASETO v4 & PASERK v4

[![CI](https://github.com/alexno10/paseto/actions/workflows/ci.yml/badge.svg)](https://github.com/alexno10/paseto/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/alexno10/paseto.svg)](https://pkg.go.dev/github.com/alexno10/paseto)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A **100% Pure Go** (zero-CGO), idiomatic, high-performance implementation of **PASETO v4** (Platform-Agnostic Security Tokens) and **PASERK v4** (Platform-Agnostic Serialized Keys), with a version-agnostic core designed to accommodate future Post-Quantum Cryptography (PQC) versions.

## Features & Security Properties

- **Pure Go / Zero CGO:** Built exclusively on the Go standard library and `golang.org/x/crypto`.
- **Focused Attack Surface:** Implements only **PASETO v4** (`v4.local` and `v4.public`) and **PASERK v4** (`k4.*`). Legacy versions (`v1`–`v3`) are intentionally excluded.
- **Strict Base64url:** Uses `base64.RawURLEncoding.Strict()` and rejects padding (`=`), non-canonical trailing bits, and whitespace (including `\r` and `\n`).
- **Constant-Time Verification:** All MAC/tag comparisons use `crypto/subtle.ConstantTimeCompare` and verify authentication tags **before** decrypting ciphertexts.
- **Constant-Time Ed25519 → X25519 Map:** `k4.seal` converts Ed25519 keys to X25519 using constant-time 5×51-bit $\mathbb{F}_{2^{255}-19}$ field arithmetic with full canonical and curve-membership validation.
- **Memory Hygiene:** Sensitive key types expose `.Clear()` to zero underlying buffers, and internal temporary key/nonce arrays are wiped after use.
- **Official Vector Compliance:** Verified against 100% of official `paseto-standard/test-vectors` for `v4.json` and all 11 `PASERK/k4.*.json` suites.
- **Extensible Core:** `Token` and `Parser` operate over `Codec`, `LocalEncryptor`, `LocalDecryptor`, `PublicSigner`, and `PublicVerifier` interfaces.

## Installation

```bash
go get github.com/alexno10/paseto
```

Requires **Go 1.26+** (Go 1.27+ to build the optional `x/pqc` package using stdlib `crypto/mldsa`).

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

## Experimental Post-Quantum Suite (`x/pqc`)

> **WARNING: `x/pqc` IS EXPERIMENTAL — DO NOT USE IN PRODUCTION.**
> All subpackages under `x/pqc/` require Go 1.27+ (`//go:build go1.27`) and validate that `paseto.Token` and `paseto.Parser` extend seamlessly to post-quantum and hybrid cryptography without altering the stable v4 API:
>
> - [`x/pqc/v5`](x/pqc/v5): Draft PASETO v5 (`v5.local` AES-256-CTR + HMAC-SHA384, `v5.public` ML-DSA-87)
> - [`x/pqc/v6`](x/pqc/v6): Draft PASETO v6 (`v6.local` XChaCha20 + BLAKE2b, `v6.public` ML-DSA-44)
> - [`x/pqc/hybrid`](x/pqc/hybrid): Composite **Ed25519 + ML-DSA-65** signatures (both must verify)
> - [`x/pqc/seal`](x/pqc/seal): PQ & hybrid key sealing via `crypto/hpke` (`ML-KEM-768+X25519`, `ML-KEM-1024`)

See [`x/pqc/README.md`](x/pqc/README.md) for quickstarts and measured benchmarks.

```go
// Requires Go 1.27+ (//go:build go1.27)
sk, _ := hybrid.GenerateKey() // or v5.NewAsymmetricSecretKey(), v6.NewAsymmetricSecretKey()
pk := sk.Public()

signed, _ := tok.SignWith(sk, implicit)
parsed, _ := paseto.NewParser().ParsePublic(pk, signed, implicit)
```

---

## Verification

- **Official Test Vectors:** All vectors in `v4/testdata/v4.json` and `paserk/v4/testdata/k4.*.json` pass under `go test -race ./...`.
- **Fuzz Testing:** Native Go fuzzers `FuzzParseV4Local`, `FuzzParseV4Public`, and `FuzzPASERKDecode` ran for 30s each with zero panics or failures.
- **Static Analysis:** Verified with `go vet ./...`.

## License

This project is licensed under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) for vulnerability reporting guidelines.
