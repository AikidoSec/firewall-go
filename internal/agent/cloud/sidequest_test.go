package cloud

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFetchSidequestConfig(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/api/runtime/sidequest/config", r.URL.Path)
		assert.Equal(t, "test-token", r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, `{"updatedAt":123,"enabled":true,"sidequestIPs":["192.0.2.1"],"responseTimeoutMs":100,"maxBodySizeBytes":4096,"maxInflightRequests":10}`)
	}))
	t.Cleanup(server.Close)
	client := NewClient(&ClientConfig{APIEndpoint: server.URL, Token: "test-token"})

	cfg, err := client.FetchSidequestConfig(t.Context())
	require.NoError(t, err)
	assert.Equal(t, &SidequestConfig{
		UpdatedAt: 123, Enabled: true, IPs: []string{"192.0.2.1"},
		ResponseTimeoutMs: 100, MaxBodySizeBytes: 4096, MaxInflightRequests: 10,
	}, cfg)
}

func TestSidequestActions(t *testing.T) {
	for _, tt := range []struct {
		name     string
		route    string
		request  string
		response string
		call     func(context.Context, *Client) *SidequestAction
		want     *SidequestAction
	}{
		{
			name: "fetch decoy", route: "response",
			request:  `{"ipAddress":"192.0.2.1","method":"GET","path":"/example"}`,
			response: `{"kind":"decoy","status":200,"bodyBase64":"aGVsbG8="}`,
			call: func(ctx context.Context, client *Client) *SidequestAction {
				return client.GetSidequestDecoy(ctx, SidequestDecoyRequest{IPAddress: "192.0.2.1", Method: "GET", Path: "/example"})
			},
			want: &SidequestAction{Kind: "decoy", Status: 200, Body: []byte("hello")},
		},
		{
			name: "submit form", route: "submit",
			request: `{"ipAddress":"192.0.2.1","continuationId":"next","bodyFields":{"field":"example"}}`,
			call: func(ctx context.Context, client *Client) *SidequestAction {
				return client.SubmitSidequestForm(ctx, SidequestFormSubmission{
					IPAddress: "192.0.2.1", ContinuationID: "next", BodyFields: map[string]any{"field": "example"},
				})
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, http.MethodPost, r.Method)
				assert.Equal(t, "/api/runtime/sidequest/"+tt.route, r.URL.Path)
				assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
				body, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				assert.JSONEq(t, tt.request, string(body))
				if tt.response == "" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				_, _ = io.WriteString(w, tt.response)
			}))
			t.Cleanup(server.Close)
			client := NewClient(&ClientConfig{APIEndpoint: server.URL, Token: "test-token"})

			assert.Equal(t, tt.want, tt.call(t.Context(), client))
		})
	}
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
		{name: "oversized JSON", status: http.StatusOK, body: `{}` + strings.Repeat(" ", 2<<20), want: "invalid Sidequest response size"},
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
