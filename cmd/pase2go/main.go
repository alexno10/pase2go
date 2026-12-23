// Command pase2go is a lightweight Pure-Go CLI for generating PASERK v4 keys,
// encrypting/decrypting v4.local tokens, signing/verifying v4.public tokens,
// inspecting unverified token/PASERK metadata, and wrapping/sealing keys.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/alexno10/pase2go"
	paserk "github.com/alexno10/pase2go/paserk/v4"
	v4 "github.com/alexno10/pase2go/v4"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "encrypt":
		return runEncrypt(args[1:], stdout, stderr)
	case "decrypt":
		return runDecrypt(args[1:], stdout, stderr)
	case "sign":
		return runSign(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "paserk":
		return runPASERK(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "pase2go: unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: pase2go <command> [flags]

Commands:
  keygen <local|asymmetric>   Generate PASETO v4 keys in PASERK v4 format
  encrypt                     Encrypt a PASETO v4.local token
  decrypt                     Decrypt and validate a PASETO v4.local token
  sign                        Sign a PASETO v4.public token
  verify                      Verify and validate a PASETO v4.public token
  inspect <token|paserk>      Inspect unverified PASETO metadata or PASERK type
  paserk <id|wrap|unwrap|seal|unseal>  PASERK v4 key operations`)
}

func writeJSON(w io.Writer, v any) int {
	raw, err := json.Marshal(v)
	if err != nil {
		return 1
	}
	_, _ = fmt.Fprintln(w, string(raw))
	return 0
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: pase2go keygen <local|asymmetric>")
		return 2
	}
	switch args[0] {
	case "local":
		key := v4.NewSymmetricKey()
		defer key.Clear()
		ser, err := paserk.EncodeLocal(key)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		lid, err := paserk.LocalID(key)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return writeJSON(stdout, map[string]string{
			"key": ser,
			"lid": lid,
		})
	case "asymmetric":
		sk := v4.NewAsymmetricSecretKey()
		defer sk.Clear()
		pk := sk.Public()
		serSK, err := paserk.EncodeSecret(sk)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		serPK, err := paserk.EncodePublic(pk)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		pid, err := paserk.PublicID(pk)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		sid, err := paserk.SecretID(sk)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return writeJSON(stdout, map[string]string{
			"secret": serSK,
			"public": serPK,
			"pid":    pid,
			"sid":    sid,
		})
	default:
		fmt.Fprintf(stderr, "pase2go keygen: unknown key type %q (want local or asymmetric)\n", args[0])
		return 2
	}
}

func buildTokenFromFlags(payloadJSON, iss, sub, aud, jti, footer string, ttl time.Duration) (pase2go.Token, error) {
	var tok pase2go.Token
	if payloadJSON != "" {
		parsed, err := pase2go.NewTokenFromBytes([]byte(payloadJSON), nil)
		if err != nil {
			return pase2go.Token{}, err
		}
		tok = *parsed
	} else {
		tok = pase2go.NewToken()
	}
	if iss != "" {
		tok.SetIssuer(iss)
	}
	if sub != "" {
		tok.SetSubject(sub)
	}
	if aud != "" {
		tok.SetAudience(aud)
	}
	if jti != "" {
		tok.SetJti(jti)
	}
	if ttl > 0 {
		tok.SetTTL(ttl)
	}
	if footer != "" {
		tok.SetFooter([]byte(footer))
	}
	return tok, nil
}

func runEncrypt(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyStr := fs.String("key", "", "PASERK k4.local key")
	payloadJSON := fs.String("payload", "", "JSON claims object")
	iss := fs.String("iss", "", "issuer claim")
	sub := fs.String("sub", "", "subject claim")
	aud := fs.String("aud", "", "audience claim")
	jti := fs.String("jti", "", "jti claim")
	ttl := fs.Duration("ttl", time.Hour, "token lifetime (0 to omit iat/exp)")
	footer := fs.String("footer", "", "unencrypted footer")
	implicit := fs.String("implicit", "", "implicit assertion")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *keyStr == "" {
		fmt.Fprintln(stderr, "error: -key is required")
		return 2
	}
	key, err := paserk.DecodeLocal(*keyStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer key.Clear()

	tok, err := buildTokenFromFlags(*payloadJSON, *iss, *sub, *aud, *jti, *footer, *ttl)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	encrypted, err := tok.V4Encrypt(key, []byte(*implicit))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, encrypted)
	return 0
}

func runDecrypt(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyStr := fs.String("key", "", "PASERK k4.local key")
	implicit := fs.String("implicit", "", "implicit assertion")
	noExp := fs.Bool("no-exp", false, "skip default expiration validation")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *keyStr == "" || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: pase2go decrypt -key <k4.local> [-implicit <s>] [-no-exp] <token>")
		return 2
	}
	key, err := paserk.DecodeLocal(*keyStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer key.Clear()

	parser := pase2go.NewParser()
	if *noExp {
		parser = pase2go.NewParserWithoutExpiryCheck()
	}
	tok, err := parser.ParseV4Local(key, fs.Arg(0), []byte(*implicit))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	raw, err := tok.RawPayload()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return writeJSON(stdout, map[string]any{
		"payload": json.RawMessage(raw),
		"footer":  string(tok.Footer()),
	})
}

func runSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyStr := fs.String("key", "", "PASERK k4.secret key")
	payloadJSON := fs.String("payload", "", "JSON claims object")
	iss := fs.String("iss", "", "issuer claim")
	sub := fs.String("sub", "", "subject claim")
	aud := fs.String("aud", "", "audience claim")
	jti := fs.String("jti", "", "jti claim")
	ttl := fs.Duration("ttl", time.Hour, "token lifetime (0 to omit iat/exp)")
	footer := fs.String("footer", "", "unencrypted footer")
	implicit := fs.String("implicit", "", "implicit assertion")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *keyStr == "" {
		fmt.Fprintln(stderr, "error: -key is required")
		return 2
	}
	sk, err := paserk.DecodeSecret(*keyStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer sk.Clear()

	tok, err := buildTokenFromFlags(*payloadJSON, *iss, *sub, *aud, *jti, *footer, *ttl)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	signed, err := tok.V4Sign(sk, []byte(*implicit))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, signed)
	return 0
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyStr := fs.String("key", "", "PASERK k4.public key")
	implicit := fs.String("implicit", "", "implicit assertion")
	noExp := fs.Bool("no-exp", false, "skip default expiration validation")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *keyStr == "" || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: pase2go verify -key <k4.public> [-implicit <s>] [-no-exp] <token>")
		return 2
	}
	pk, err := paserk.DecodePublic(*keyStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	parser := pase2go.NewParser()
	if *noExp {
		parser = pase2go.NewParserWithoutExpiryCheck()
	}
	tok, err := parser.ParseV4Public(pk, fs.Arg(0), []byte(*implicit))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	raw, err := tok.RawPayload()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return writeJSON(stdout, map[string]any{
		"payload": json.RawMessage(raw),
		"footer":  string(tok.Footer()),
	})
}

func runInspect(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: pase2go inspect <token|paserk>")
		return 2
	}
	input := args[0]
	if strings.HasPrefix(input, "k4.") {
		typ, err := paserk.Inspect(input)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return writeJSON(stdout, map[string]string{
			"kind": "paserk",
			"type": typ.String(),
		})
	}
	info, err := pase2go.Inspect(input)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return writeJSON(stdout, map[string]any{
		"kind":       "paseto",
		"unverified": true,
		"version":    info.Version,
		"purpose":    info.Purpose,
		"header":     info.Header,
		"footer":     string(info.Footer),
	})
}

func runPASERK(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: pase2go paserk <id|wrap|unwrap|seal|unseal> [flags]")
		return 2
	}
	switch args[0] {
	case "id":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: pase2go paserk id <paserk-string>")
			return 2
		}
		in := args[1]
		var (
			id  string
			err error
		)
		switch {
		case strings.HasPrefix(in, paserk.PublicHeader):
			id, err = paserk.PublicIDFromPASERK(in)
		case strings.HasPrefix(in, paserk.SecretHeader),
			strings.HasPrefix(in, paserk.SecretWrapPrefix),
			strings.HasPrefix(in, paserk.SecretPWHeader):
			id, err = paserk.SecretIDFromPASERK(in)
		default:
			id, err = paserk.LocalIDFromPASERK(in)
		}
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, id)
		return 0

	case "wrap":
		fs := flag.NewFlagSet("paserk wrap", flag.ContinueOnError)
		fs.SetOutput(stderr)
		keyStr := fs.String("key", "", "target k4.local or k4.secret key")
		kekStr := fs.String("kek", "", "wrapping k4.local key")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *keyStr == "" || *kekStr == "" {
			fmt.Fprintln(stderr, "usage: pase2go paserk wrap -key <k4.local|k4.secret> -kek <k4.local>")
			return 2
		}
		kek, err := paserk.DecodeLocal(*kekStr)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		defer kek.Clear()
		if strings.HasPrefix(*keyStr, paserk.SecretHeader) {
			sk, err := paserk.DecodeSecret(*keyStr)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			defer sk.Clear()
			out, err := paserk.WrapSecretPIE(sk, kek)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			fmt.Fprintln(stdout, out)
			return 0
		}
		k, err := paserk.DecodeLocal(*keyStr)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		defer k.Clear()
		out, err := paserk.WrapLocalPIE(k, kek)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, out)
		return 0

	case "unwrap":
		fs := flag.NewFlagSet("paserk unwrap", flag.ContinueOnError)
		fs.SetOutput(stderr)
		wrapped := fs.String("wrapped", "", "k4.local-wrap.pie or k4.secret-wrap.pie string")
		kekStr := fs.String("kek", "", "wrapping k4.local key")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *wrapped == "" || *kekStr == "" {
			fmt.Fprintln(stderr, "usage: pase2go paserk unwrap -wrapped <k4.*-wrap.pie.*> -kek <k4.local>")
			return 2
		}
		kek, err := paserk.DecodeLocal(*kekStr)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		defer kek.Clear()
		if strings.HasPrefix(*wrapped, paserk.SecretWrapPIEHeader) {
			sk, err := paserk.UnwrapSecretPIE(*wrapped, kek)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			defer sk.Clear()
			out, err := paserk.EncodeSecret(sk)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			fmt.Fprintln(stdout, out)
			return 0
		}
		k, err := paserk.UnwrapLocalPIE(*wrapped, kek)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		defer k.Clear()
		out, err := paserk.EncodeLocal(k)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, out)
		return 0

	case "seal":
		fs := flag.NewFlagSet("paserk seal", flag.ContinueOnError)
		fs.SetOutput(stderr)
		keyStr := fs.String("key", "", "target k4.local key")
		pkStr := fs.String("pk", "", "recipient k4.public key")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *keyStr == "" || *pkStr == "" {
			fmt.Fprintln(stderr, "usage: pase2go paserk seal -key <k4.local> -pk <k4.public>")
			return 2
		}
		k, err := paserk.DecodeLocal(*keyStr)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		defer k.Clear()
		pk, err := paserk.DecodePublic(*pkStr)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		out, err := paserk.Seal(k, pk)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, out)
		return 0

	case "unseal":
		fs := flag.NewFlagSet("paserk unseal", flag.ContinueOnError)
		fs.SetOutput(stderr)
		sealed := fs.String("sealed", "", "k4.seal string")
		skStr := fs.String("sk", "", "recipient k4.secret key")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *sealed == "" || *skStr == "" {
			fmt.Fprintln(stderr, "usage: pase2go paserk unseal -sealed <k4.seal.*> -sk <k4.secret>")
			return 2
		}
		sk, err := paserk.DecodeSecret(*skStr)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		defer sk.Clear()
		k, err := paserk.Unseal(*sealed, sk)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		defer k.Clear()
		out, err := paserk.EncodeLocal(k)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, out)
		return 0

	default:
		fmt.Fprintf(stderr, "pase2go paserk: unknown subcommand %q\n", args[0])
		return 2
	}
}
