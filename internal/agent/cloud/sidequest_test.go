package cloud

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFetchSidequestConfig(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/api/runtime/sidequest/config", r.URL.Path)
		assert.Equal(t, "test-token", r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, `{"updatedAt":123,"enabled":true,"sidequestIPs":["192.0.2.1"]}`)
	}))
	t.Cleanup(server.Close)
	client := NewClient(&ClientConfig{APIEndpoint: server.URL, Token: "test-token"})

	cfg, err := client.FetchSidequestConfig(t.Context())
	require.NoError(t, err)
	enabled := true
	assert.Equal(t, &SidequestConfig{
		UpdatedAt: 123, Enabled: &enabled, IPs: []string{"192.0.2.1"},
	}, cfg)
}

func TestFetchSidequestConfig_RejectsInvalidResponses(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{name: "server error", status: http.StatusServiceUnavailable, want: "unexpected Sidequest response status"},
		{name: "redirect", status: http.StatusFound, want: "unexpected Sidequest response status"},
		{name: "malformed JSON", status: http.StatusOK, body: `{`, want: "invalid Sidequest response JSON"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirected" {
					t.Error("Sidequest requests must not follow redirects")
					_, _ = io.WriteString(w, `{}`)
					return
				}
				if tt.status == http.StatusFound {
					w.Header().Set("Location", "/redirected")
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			t.Cleanup(server.Close)
			client := NewClient(&ClientConfig{APIEndpoint: server.URL, Token: "test-token"})

			cfg, err := client.FetchSidequestConfig(t.Context())
			require.ErrorContains(t, err, tt.want)
			assert.Nil(t, cfg)
		})
	}
}
