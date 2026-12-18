package http

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

func TestSidequestRequiresCompleteBody(t *testing.T) {
	const data = `{"challenge":"test-token","value":"alpha"}`
	for _, tt := range []struct {
		name     string
		readErr  error
		complete bool
	}{
		{name: "complete", complete: true},
		{name: "read error", readErr: io.ErrUnexpectedEOF},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var reader io.Reader = strings.NewReader(data)
			if tt.readErr != nil {
				reader = io.MultiReader(reader, iotest.ErrReader(tt.readErr))
			}
			r := httptest.NewRequest(http.MethodPost, "/test", reader)
			r.Header.Set("Content-Type", "application/json")
			TryExtractBodyWithSize(r)
			body, ok := r.Body.(*replayBody)
			require.True(t, ok)
			require.Equal(t, tt.complete, body.complete)

			raw := readSidequestBody(r, 4096)
			if tt.complete {
				require.Equal(t, data, string(raw))
			} else {
				require.Nil(t, raw, "a read error consumed during inspection must prevent submission")
			}

			replayed, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.Equal(t, data, string(replayed))
		})
	}
}
