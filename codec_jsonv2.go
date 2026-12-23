//go:build go1.27

package pase2go

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
)

// JSONv2Codec is an opt-in Go 1.27+ Codec backed by stdlib encoding/json/v2.
// Compared to JSONCodec, it strictly rejects duplicate JSON object member names
// per RFC 8259 while preserving full 64-bit integer precision via json.Number.
type JSONv2Codec struct{}

var jsonv2NumberUnmarshaler = jsonv2.WithUnmarshalers(
	jsonv2.UnmarshalFromFunc(func(dec *jsontext.Decoder, dst *any) error {
		if dec.PeekKind() == '0' {
			val, err := dec.ReadValue()
			if err != nil {
				return err
			}
			*dst = json.Number(val)
			return nil
		}
		return errors.ErrUnsupported
	}),
)

// Marshal encodes v as JSON using encoding/json/v2.
func (JSONv2Codec) Marshal(v any) ([]byte, error) {
	return jsonv2.Marshal(v)
}

// Unmarshal strictly decodes a single RFC 8259 JSON value into v, rejecting
// duplicate object names and preserving numeric precision via json.Number.
func (JSONv2Codec) Unmarshal(data []byte, v any) error {
	return jsonv2.Unmarshal(data, v, jsonv2NumberUnmarshaler)
}
