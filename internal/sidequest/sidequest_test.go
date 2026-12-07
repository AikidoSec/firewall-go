package sidequest

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractJSONFormFields(t *testing.T) {
	allowed := []string{"value"}
	require.Equal(t, map[string]string{"value": "alpha"}, extractFormFields([]byte(`{"value":"alpha","extra":"ignored"}`), "application/json", allowed))
	require.Nil(t, extractFormFields([]byte(`{"value":"alpha","value":"beta"}`), "application/json", allowed))
}
