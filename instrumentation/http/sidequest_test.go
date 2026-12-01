package http

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/AikidoSec/firewall-go/internal/agent/cloud"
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
			TryExtractBody(r)
			body, ok := r.Body.(*replayBody)
			require.True(t, ok)
			require.Equal(t, tt.complete, body.complete)

			form := &cloud.SidequestResponse{
				ContinuationID: "test-id", BodyFields: []string{"value"},
				ChallengeHash: fmt.Sprintf("%x", sha256.Sum256([]byte("test-token"))),
			}
			fields := sidequestFields(body, "application/json", 4096, form)
			if tt.complete {
				require.Equal(t, map[string]string{"value": "alpha"}, fields)
			} else {
				require.Nil(t, fields, "a read error consumed during inspection must prevent submission")
			}

			replayed, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.Equal(t, data, string(replayed))
		})
	}
}
