# pase2go

**Modern Platform-Agnostic Security Tokens implementation in Go.**

[![CI](https://github.com/alexno10/pase2go/actions/workflows/ci.yml/badge.svg)](https://github.com/alexno10/pase2go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/alexno10/pase2go.svg)](https://pkg.go.dev/github.com/alexno10/pase2go)
[![GitHub Release](https://img.shields.io/github/v/release/alexno10/pase2go)](https://github.com/alexno10/pase2go/releases/tag/v1.1.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`pase2go` is a **100% Pure Go** (zero-CGO), idiomatic, high-performance **PASETO & PASERK** library built around a version-agnostic token and parser core:

- **Production Core (`v1.1.0`):** Complete, specification-compliant **PASETO v4** (`v4.local`, `v4.public`), **PASERK v4** (`k4.*`), **RFC 8037 JWK/JWKS**, and a lightweight CLI.
- **Post-Quantum & Hybrid Suite (`x/pqc`):** Experimental **PASETO v5/v6 drafts** (`ML-DSA-87`, `ML-DSA-44`), composite **Ed25519 + ML-DSA-65** signatures, and **ML-KEM / HPKE** symmetric key sealing using Go 1.27's standard library (`crypto/mldsa`, `crypto/mlkem`, `crypto/hpke`).

---

## Packages & Stability

| Import Path | Scope | Stability | Min Go |
|---|---|---|---|
| `github.com/alexno10/pase2go` | Version-agnostic `Token`, `Parser`, `Codec`, `Inspect`, `Keyring`, validation `Rule`s | **Stable (`v1.x`)** | `1.26+` |
| `github.com/alexno10/pase2go/v4` | `v4.local` (XChaCha20 + BLAKE2b), `v4.public` (Ed25519), `crypto.Signer` adapter | **Stable (`v1.x`)** | `1.26+` |
| `github.com/alexno10/pase2go/paserk/v4` | Full PASERK v4 (`local`/`public`/`secret`, `lid`/`pid`/`sid`, `pie`, `pw`, `seal`, custom wrap, `Inspect`, `EnvelopeResolver`) | **Stable (`v1.x`)** | `1.26+` |
| `github.com/alexno10/pase2go/jwk` | RFC 8037 OKP Ed25519 JWK / JWKS conversion & `Keyring` loader | **Stable (`v1.x`)** | `1.26+` |
| `github.com/alexno10/pase2go/cmd/pase2go` | Lightweight CLI for keygen, encrypt/decrypt, sign/verify, inspect, and PASERK ops | **Stable (`v1.x`)** | `1.26+` |
| `github.com/alexno10/pase2go/x/pqc/v5` | Draft PASETO v5 (`v5.local` AES-256-CTR+HMAC-SHA384, `v5.public` ML-DSA-87) | Experimental | `1.27+` |
| `github.com/alexno10/pase2go/x/pqc/v6` | Draft PASETO v6 (`v6.local` XChaCha20+BLAKE2b, `v6.public` ML-DSA-44) | Experimental | `1.27+` |
| `github.com/alexno10/pase2go/x/pqc/hybrid` | Composite **Ed25519 + ML-DSA-65** signatures (defense-in-depth) | Experimental | `1.27+` |
| `github.com/alexno10/pase2go/x/pqc/seal` | RFC 9180 HPKE key sealing (`X25519+ML-KEM-768`, `ML-KEM-1024`) | Experimental | `1.27+` |

---

## Key Features & Security Guarantees

- **100% Pure Go / Zero CGO:** Relies strictly on the Go standard library and `golang.org/x/crypto`.
- **Clean Modern Scope:** Production-ready **PASETO v4** + **PASERK v4** alongside the **`x/pqc`** post-quantum/hybrid suite; legacy versions (`v1`–`v3`) are excluded to keep the attack surface minimal.
- **Strict Base64url:** Uses `base64.RawURLEncoding.Strict()` and rejects padding (`=`), non-canonical trailing bits, and whitespace (including `\r` and `\n`).
- **Constant-Time Verification:** All MAC and tag checks use `crypto/subtle.ConstantTimeCompare` and authenticate ciphertexts **before** decrypting.
- **Constant-Time Ed25519 → X25519 Conversion:** `k4.seal` performs birational curve mapping in constant-time 5×51-bit $\mathbb{F}_{2^{255}-19}$ arithmetic with canonical, on-curve, and low-order torsion point validation.
- **Memory Hygiene & Safe Lifecycle:** Sensitive key types redact secrets in `fmt` (`String`/`GoString`), expose atomic race-free `.Clear()` that wipes backing bytes and permanently invalidates all copies, and avoid secret heap strings when computing `lid`/`sid`.
- **DoS Protection Built In:** `Parser` enforces `DefaultMaxTokenSize` (64 KiB, configurable via `WithMaxTokenSize`) and `paserk/v4` bounds Argon2id memory, iterations, and parallelism (`DefaultPasswordLimits` / `InteractivePasswordLimits`).
- **Official Vector Compliance:** Verified against 100% of official `paseto-standard/test-vectors` (`v4.json` and all 11 `PASERK/k4.*.json` suites).
- **Extensible Abstractions:** `Token` and `Parser` operate over `Codec` (including `JSONCodec` with `UseNumber()` and Go 1.27 `JSONv2Codec`), `LocalEncryptor`, `LocalDecryptor`, `PublicSigner`, `PublicVerifier`, and `KeyResolver` interfaces.

---

## Installation

```bash
go get github.com/alexno10/pase2go@v1.1.0
```

- **Go 1.26+** for the stable core (`pase2go`, `v4`, `paserk/v4`, `jwk`, `cmd/pase2go`).
- **Go 1.27+** for `JSONv2Codec` and the experimental `x/pqc/...` packages backed by stdlib `crypto/mldsa`, `crypto/mlkem`, and `crypto/hpke`.

---

## Quickstart

### 1. Symmetric Tokens (`v4.local`)

```go
package main

import (
	"fmt"
	"log"
	"time"

	"github.com/alexno10/pase2go"
	v4 "github.com/alexno10/pase2go/v4"
)

func main() {
	key := v4.NewSymmetricKey()
	defer key.Clear()

	tok := pase2go.NewToken()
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

	// NewParser() enforces exp and optional nbf by default (with optional WithLeeway).
	parser := pase2go.NewParser(
		pase2go.WithLeeway(30*time.Second),
		pase2go.WithRules(
			pase2go.IssuedBy("auth.example.com"),
			pase2go.ForAudience("api.example.com"),
			pase2go.ValidNow(30*time.Second),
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

tok := pase2go.NewToken()
tok.SetSubject("service-a")
tok.SetExpiration(time.Now().Add(time.Hour))

signed, err := tok.V4Sign(sk, nil)
if err != nil {
	log.Fatal(err)
}

// Export and reload Ed25519 keys via PEM (PKCS#8 / PKIX)
pkPEM, _ := pk.ExportPEM()
pkReloaded, _ := v4.PublicKeyFromPEM(pkPEM)

parsed, err := pase2go.NewParser().ParseV4Public(pkReloaded, signed, nil)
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

	paserk "github.com/alexno10/pase2go/paserk/v4"
	v4 "github.com/alexno10/pase2go/v4"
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

	// Key identifiers (k4.lid, k4.pid, k4.sid)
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

### 4. Key Rotation (`Inspect`, `Keyring`, PASERK Envelopes, JWK & `crypto.Signer`)

```go
// Multi-key rotation by JSON footer "kid"
ring := pase2go.NewKeyring()
ring.AddLocal("k4.lid.old", oldKey)
ring.AddLocal("k4.lid.new", newKey)

// Safely peek unverified header/footer metadata before decryption
info, _ := pase2go.Inspect(tokenStr)
parsed, err := pase2go.NewParser().ParseLocalWithResolver(ring, tokenStr, nil)

// PASERK Envelope tokens carrying {"wpk":"k4.local-wrap.pie...."} or {"wpk":"k4.seal...."}
env := paserk.NewPIEEnvelopeResolver(wrappingKey)
parsedEnv, err := pase2go.NewParser().ParseLocalWithResolver(env, envelopeToken, nil)

// Sign v4.public tokens with an external Ed25519 crypto.Signer (KMS / HSM / TPM)
hsmSigner, _ := v4.NewSigner(myEd25519CryptoSigner)
signed, _ := tok.SignWith(hsmSigner, nil)

// Load Ed25519 public keys from an RFC 8037 JWKS directly into a Keyring
set, _ := jwk.ParseSet(jwksBytes)
jwksRing, _ := set.ToKeyring()
```

### 5. Custom `Codec` Injection & Go 1.27 `JSONv2Codec`

Implement `pase2go.Codec` (`Marshal(any) ([]byte, error)` and `Unmarshal([]byte, any) error`) to serialize payloads in CBOR, MessagePack, or any custom encoding. On Go 1.27+, `pase2go.JSONv2Codec{}` provides RFC 8259 duplicate-key rejection via stdlib `encoding/json/v2`:

```go
tok := pase2go.NewToken(pase2go.WithTokenCodec(myCodec))
tok.Set("sub", "user-1")
tok.SetExpiration(time.Now().Add(time.Minute))

signed, _ := tok.V4Sign(sk, nil)
parser := pase2go.NewParser(pase2go.WithCodec(myCodec))
parsed, _ := parser.ParseV4Public(pk, signed, nil)
```

### 6. CLI (`cmd/pase2go`)

```bash
go install github.com/alexno10/pase2go/cmd/pase2go@latest
pase2go keygen local
pase2go keygen asymmetric
pase2go encrypt -key k4.local.... -sub alice -ttl 15m
pase2go inspect <token-or-paserk>
```

---

## Post-Quantum & Hybrid Suite (`x/pqc`)

> **WARNING: `x/pqc` IS EXPERIMENTAL. DO NOT USE IN PRODUCTION.**
> Subpackages under `x/pqc/` require Go 1.27+ (`//go:build go1.27`). Draft specifications (`v5`, `v6`) and experimental prefixes (`xk5.`, `xk6.`, `xpqc.`) carry no wire-stability guarantees.

- **Draft PASETO v5 ([`x/pqc/v5`](x/pqc/v5)) & v6 ([`x/pqc/v6`](x/pqc/v6)):**
  ```go
  // Draft v5 (ML-DSA-87) or v6 (ML-DSA-44); both bind public key in PAE
  sk, _ := v5.NewAsymmetricSecretKey() // or v6.NewAsymmetricSecretKey()
  defer sk.Clear()

  signed, _ := tok.SignWith(sk, implicit)
  parsed, _ := pase2go.NewParser().ParsePublic(sk.Public(), signed, implicit)
  ```
- **Hybrid Signatures ([`x/pqc/hybrid`](x/pqc/hybrid), `Ed25519 + ML-DSA-65`):**
  ```go
  // Both Ed25519 and ML-DSA-65 signatures must verify
  sk, _ := hybrid.GenerateKey()
  defer sk.Clear()

  signed, _ := tok.SignWith(sk, implicit)
  parsed, _ := pase2go.NewParser().ParsePublic(sk.Public(), signed, implicit)
  ```
- **PQ & Hybrid Key Sealing ([`x/pqc/seal`](x/pqc/seal), `crypto/hpke`):**
  ```go
  recipientSK, _ := seal.GenerateKey(seal.SuiteX25519MLKEM768) // or seal.SuiteMLKEM1024
  defer recipientSK.Clear()

  sealed, _ := seal.SealV4(v4.NewSymmetricKey(), recipientSK.Public())
  unsealed, _ := seal.UnsealV4(sealed, recipientSK)
  ```

See [`x/pqc/README.md`](x/pqc/README.md) for quickstarts and full benchmark numbers across `v4`, `v5`, `v6`, `hybrid`, and `seal`.

---

## Verification & Benchmarks

- **Official Test Vectors:** All vectors in [`v4/testdata/v4.json`](v4/testdata/v4.json) and all 11 [`paserk/v4/testdata`](paserk/v4/testdata) (`k4.*.json`) suites pass under `go test -race ./...`.
- **CI Matrix:** GitHub Actions runs `go mod verify`, `go vet ./...`, `go build ./cmd/pase2go`, `go test -race -count=1 ./...`, and fuzz smoke tests across Go `1.26` and `1.27` (Linux + Windows).
- **Fuzz Testing (9 targets, zero panics):**
  - Core: `FuzzParseV4Local`, `FuzzParseV4Public`, `FuzzPASERKDecode` (30s each).
  - Experimental `x/pqc`: `FuzzV5LocalDecrypt`, `FuzzV5PublicVerify`, `FuzzV6LocalDecrypt`, `FuzzV6PublicVerify`, `FuzzHybridVerify`, `FuzzSealUnseal` (15s each).
- **Representative Throughput (Windows amd64, Go 1.27.4):**
  - `v4.local`: ~1.6 µs encrypt / ~1.6 µs decrypt (`288 B` token)
  - `v4.public` (Ed25519): ~17.2 µs sign (`1 alloc`) / ~37.8 µs verify (`289 B` token)
  - `v6.public` (ML-DSA-44) / `hybrid` (Ed25519+ML-DSA-65) / `v5.public` (ML-DSA-87): `3,430 B` / `4,719 B` / `6,373 B`

---

## License & Security

Licensed under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) for private vulnerability reporting instructions.
