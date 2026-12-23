//go:build go1.27

package pase2go

import (
	"errors"
	"testing"
)

func TestJSONv2CodecRejectsDuplicateKeysAndPreservesInt64(t *testing.T) {
	codec := JSONv2Codec{}

	// RFC 8259 duplicate object member rejection
	dup := []byte(`{"sub":"alice","sub":"admin"}`)
	if _, err := NewTokenFromBytes(dup, nil, WithTokenCodec(codec)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("JSONv2Codec accepted duplicate JSON keys: %v", err)
	}

	// Trailing garbage rejected
	if _, err := NewTokenFromBytes([]byte(`{"sub":"a"}{"sub":"b"}`), nil, WithTokenCodec(codec)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("JSONv2Codec accepted trailing JSON: %v", err)
	}

	// Exact int64 > 2^53 round-trip
	const wantID int64 = 9007199254740993
	tok := NewToken(WithTokenCodec(codec))
	tok.SetSubject("alice")
	tok.Set("snowflake", wantID)
	raw, err := tok.RawPayload()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := NewTokenFromBytes(raw, nil, WithTokenCodec(codec))
	if err != nil {
		t.Fatalf("NewTokenFromBytes(JSONv2Codec): %v", err)
	}
	var gotID int64
	if err := parsed.Get("snowflake", &gotID); err != nil || gotID != wantID {
		t.Fatalf("Get(snowflake) = (%d, %v), want %d", gotID, err, wantID)
	}
}
