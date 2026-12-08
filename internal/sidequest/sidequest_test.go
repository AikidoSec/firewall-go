package sidequest

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractJSONFormFields(t *testing.T) {
	data := []byte(`{
		"text":"alpha", "flag":false, "fraction":1.5, "max":9007199254740991, "min":-9007199254740991,
		"tooBig":9007199254740992, "tooSmall":-9007199254740992, "overflow":1e400,
		"null":null, "object":{"nested":1e400}, "array":[1], "extra":"ignored",
		"duplicate":"old", "duplicate":true, "replaced":"old", "replaced":null,
		"literal.field[0]":0
	}`)
	allowed := []string{"text", "flag", "fraction", "max", "min", "tooBig", "tooSmall", "overflow",
		"null", "object", "array", "duplicate", "replaced", "missing", "literal.field[0]"}
	require.Equal(t, map[string]any{
		"text": "alpha", "flag": false, "fraction": 1.5, "max": float64(9007199254740991),
		"min": float64(-9007199254740991), "duplicate": true, "literal.field[0]": float64(0),
	}, extractFormFields(data, "application/json", allowed))
	require.Equal(t, map[string]any{}, extractFormFields([]byte(`{"value":null}`), "application/json", []string{"value"}))

	for _, input := range []string{`null`, `[]`, `"value"`, `{"value":`, `{} {}`} {
		require.Nil(t, extractFormFields([]byte(input), "application/json", allowed), "input: %s", input)
	}
}

func TestExtractURLEncodedFormFields(t *testing.T) {
	allowed := []string{"confirmed", "count"}
	require.Equal(t, map[string]any{"confirmed": "true", "count": "2"},
		extractFormFields([]byte("confirmed=true&count=2"), "application/x-www-form-urlencoded", allowed))
	require.Nil(t, extractFormFields([]byte("confirmed=true&confirmed=false"), "application/x-www-form-urlencoded", allowed))
}
