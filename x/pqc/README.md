# Experimental Post-Quantum Cryptography (`x/pqc`)

> **WARNING: `x/pqc` IS EXPERIMENTAL. DO NOT USE IN PRODUCTION.**
>
> All packages under `x/pqc/...` carry `//go:build go1.27` and depend on Go 1.27+ standard-library primitives (`crypto/mldsa`, `crypto/mlkem`, `crypto/hpke`, `crypto/hkdf`). Draft specifications (`v5`, `v6`) and custom experimental prefixes (`xk5.`, `xk6.`, `xpqc.`) have no stability guarantees and may change incompatibly.

## Packages

| Package | Purpose | Algorithms |
|---|---|---|
| [`x/pqc/v5`](v5) | Official PASETO v5 Draft (NIST PQC) | `v5.local` (AES-256-CTR + HMAC-SHA384 + HKDF-SHA384), `v5.public` (ML-DSA-87 + `SignDeterministic`), `xk5` PIE wrap |
| [`x/pqc/v6`](v6) | Official PASETO v6 Draft (Sodium PQC) | `v6.local` (XChaCha20 + BLAKE2b), `v6.public` (ML-DSA-44 + `SignDeterministic`), `xk6` PIE wrap |
| [`x/pqc/hybrid`](hybrid) | Hybrid Classical + PQ Signatures | Composite **Ed25519 + ML-DSA-65** (`xpqc.ed25519-mldsa65.public.`); **both** signatures must verify |
| [`x/pqc/seal`](seal) | PQ & Hybrid Symmetric Key Sealing | Version-bound RFC 9180 HPKE (`xpqc.seal.v4/v5/v6.*`) with `SuiteX25519MLKEM768` and `SuiteMLKEM1024` |

---

## Quickstarts

### 1. Draft PASETO v5 (`v5.local` & `v5.public` with ML-DSA-87)

```go
package main

import (
	"fmt"
	"log"
	"time"

	"github.com/alexno10/pase2go"
	v5 "github.com/alexno10/pase2go/x/pqc/v5"
)

func main() {
	tok := pase2go.NewToken()
	tok.SetIssuer("pqc.auth")
	tok.SetSubject("user-42")
	tok.SetExpiration(time.Now().Add(15 * time.Minute))

	sk, err := v5.NewAsymmetricSecretKey()
	if err != nil {
		log.Fatal(err)
	}
	defer sk.Clear()

	signed, err := tok.SignWith(sk, []byte("ctx"))
	if err != nil {
		log.Fatal(err)
	}

	parsed, err := pase2go.NewParser().ParsePublic(sk.Public(), signed, []byte("ctx"))
	if err != nil {
		log.Fatal(err)
	}
	sub, _ := parsed.GetSubject()
	fmt.Println("v5 subject:", sub)
}
```

### 2. Draft PASETO v6 (`v6.local` & `v6.public` with ML-DSA-44)

```go
sk, err := v6.NewAsymmetricSecretKey()
if err != nil {
	log.Fatal(err)
}
defer sk.Clear()

signed, _ := tok.SignWith(sk, nil)
parsed, err := pase2go.NewParser().ParsePublic(sk.Public(), signed, nil)
```

### 3. Hybrid Signatures (`Ed25519 + ML-DSA-65`)

Both signatures are verified over `PAE(edPK, mldsaPK, header, payload, footer, implicit)`. If either classical Ed25519 or post-quantum ML-DSA-65 verification fails, the token is rejected:

```go
sk, err := hybrid.GenerateKey()
if err != nil {
	log.Fatal(err)
}
defer sk.Clear()

signed, _ := tok.SignWith(sk, []byte("ctx"))
parsed, err := pase2go.NewParser().ParsePublic(sk.Public(), signed, []byte("ctx"))
```

### 4. Post-Quantum / Hybrid Key Sealing (`x/pqc/seal`)

```go
recipientSK, err := seal.GenerateKey(seal.SuiteX25519MLKEM768)
if err != nil {
	log.Fatal(err)
}
defer recipientSK.Clear()

dataKey := v4.NewSymmetricKey()
sealed, err := seal.SealV4(dataKey, recipientSK.Public())
if err != nil {
	log.Fatal(err)
}

unsealed, err := seal.UnsealV4(sealed, recipientSK)
```

---

## Measured Benchmarks & Size Comparison

Measured on Windows amd64 (`Intel Core i7-13620H`, Go `1.27.4`) via `go test -run=^$ -bench=. -benchmem ./x/pqc`:

### Token Operations

| Scheme | Operation | Latency | Token Size | Allocations |
|---|---|---|---|---|
| `v4.local` (XChaCha20 + BLAKE2b) | Encrypt / Decrypt | 1,659 ns / 1,671 ns | 288 B | 7 / 6 |
| `v5.local` (AES-256-CTR + HMAC-SHA384) | Encrypt / Decrypt | 5,701 ns / 5,630 ns | 309 B | 41 / 40 |
| `v6.local` (XChaCha20 + BLAKE2b) | Encrypt / Decrypt | 1,710 ns / 2,130 ns | 288 B | 7 / 6 |
| `v4.public` (Ed25519) | Sign / Verify | 17,180 ns / 37,834 ns | 289 B | 1 / 2 |
| `v6.public` (ML-DSA-44) | Sign / Verify | 329,200 ns / 87,500 ns | 3,430 B | 5 / 3 |
| `hybrid` (Ed25519 + ML-DSA-65) | Sign / Verify | 494,499 ns / 175,136 ns | 4,719 B | 5 / 3 |
| `v5.public` (ML-DSA-87) | Sign / Verify | 505,993 ns / 229,244 ns | 6,373 B | 5 / 3 |

### Key Sealing (`32-byte` symmetric data key)

| Scheme | Seal / Unseal Latency | Sealed String Size | Allocations |
|---|---|---|---|
| `k4.seal` (X25519 + BLAKE2b + XChaCha20) | 148,977 ns / 122,272 ns | 136 B | 23 / 21 |
| `xpqc.seal` (`X25519+ML-KEM-768`, ChaCha20-Poly1305) | 96,321 ns / 75,470 ns | 1,584 B | 26 / 20 |
| `xpqc.seal` (`ML-KEM-1024`, AES-256-GCM) | 49,553 ns / 69,682 ns | 2,175 B | 19 / 16 |
