package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String())
}

func TestCLILocalAndPublicRoundTripAndInspect(t *testing.T) {
	code, out, errOut := runCLI(t, "keygen", "local")
	if code != 0 {
		t.Fatalf("keygen local failed (%d): %s", code, errOut)
	}
	var locKeys struct {
		Key string `json:"key"`
		LID string `json:"lid"`
	}
	if err := json.Unmarshal([]byte(out), &locKeys); err != nil {
		t.Fatalf("unmarshal keygen local: %v (%q)", err, out)
	}
	if !strings.HasPrefix(locKeys.Key, "k4.local.") || !strings.HasPrefix(locKeys.LID, "k4.lid.") {
		t.Fatalf("unexpected local keys: %+v", locKeys)
	}

	code, tok, errOut := runCLI(t, "encrypt", "-key", locKeys.Key, "-sub", "alice", "-iss", "cli", "-ttl", "10m", "-footer", `{"kid":"k1"}`, "-implicit", "ctx")
	if code != 0 || !strings.HasPrefix(tok, "v4.local.") {
		t.Fatalf("encrypt failed (%d): out=%q err=%q", code, tok, errOut)
	}
	code, decOut, errOut := runCLI(t, "decrypt", "-key", locKeys.Key, "-implicit", "ctx", tok)
	if code != 0 || !strings.Contains(decOut, `"sub":"alice"`) {
		t.Fatalf("decrypt failed (%d): out=%q err=%q", code, decOut, errOut)
	}

	code, inspTok, errOut := runCLI(t, "inspect", tok)
	if code != 0 || !strings.Contains(inspTok, `"v4.local."`) || !strings.Contains(inspTok, `k1`) {
		t.Fatalf("inspect token failed (%d): out=%q err=%q", code, inspTok, errOut)
	}
	code, inspKey, errOut := runCLI(t, "inspect", locKeys.Key)
	if code != 0 || !strings.Contains(inspKey, `"k4.local"`) {
		t.Fatalf("inspect paserk failed (%d): out=%q err=%q", code, inspKey, errOut)
	}

	code, out, errOut = runCLI(t, "keygen", "asymmetric")
	if code != 0 {
		t.Fatalf("keygen asymmetric failed (%d): %s", code, errOut)
	}
	var asymKeys struct {
		Secret string `json:"secret"`
		Public string `json:"public"`
		PID    string `json:"pid"`
		SID    string `json:"sid"`
	}
	if err := json.Unmarshal([]byte(out), &asymKeys); err != nil {
		t.Fatalf("unmarshal keygen asymmetric: %v", err)
	}

	code, sigTok, errOut := runCLI(t, "sign", "-key", asymKeys.Secret, "-sub", "bob", "-ttl", "1h")
	if code != 0 || !strings.HasPrefix(sigTok, "v4.public.") {
		t.Fatalf("sign failed (%d): out=%q err=%q", code, sigTok, errOut)
	}
	code, verOut, errOut := runCLI(t, "verify", "-key", asymKeys.Public, sigTok)
	if code != 0 || !strings.Contains(verOut, `"sub":"bob"`) {
		t.Fatalf("verify failed (%d): out=%q err=%q", code, verOut, errOut)
	}

	code, sealed, errOut := runCLI(t, "paserk", "seal", "-key", locKeys.Key, "-pk", asymKeys.Public)
	if code != 0 || !strings.HasPrefix(sealed, "k4.seal.") {
		t.Fatalf("paserk seal failed (%d): out=%q err=%q", code, sealed, errOut)
	}
	code, unsealed, errOut := runCLI(t, "paserk", "unseal", "-sealed", sealed, "-sk", asymKeys.Secret)
	if code != 0 || unsealed != locKeys.Key {
		t.Fatalf("paserk unseal failed (%d): out=%q err=%q", code, unsealed, errOut)
	}

	code, kekOut, _ := runCLI(t, "keygen", "local")
	var kek struct {
		Key string `json:"key"`
	}
	_ = json.Unmarshal([]byte(kekOut), &kek)
	code, wrapped, errOut := runCLI(t, "paserk", "wrap", "-key", locKeys.Key, "-kek", kek.Key)
	if code != 0 || !strings.HasPrefix(wrapped, "k4.local-wrap.pie.") {
		t.Fatalf("paserk wrap failed (%d): out=%q err=%q", code, wrapped, errOut)
	}
	code, unwrapped, errOut := runCLI(t, "paserk", "unwrap", "-wrapped", wrapped, "-kek", kek.Key)
	if code != 0 || unwrapped != locKeys.Key {
		t.Fatalf("paserk unwrap failed (%d): out=%q err=%q", code, unwrapped, errOut)
	}

	code, idOut, errOut := runCLI(t, "paserk", "id", locKeys.Key)
	if code != 0 || idOut != locKeys.LID {
		t.Fatalf("paserk id failed (%d): out=%q want=%q err=%q", code, idOut, locKeys.LID, errOut)
	}
}
