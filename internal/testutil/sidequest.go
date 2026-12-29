package testutil

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AikidoSec/firewall-go/internal/agent"
	"github.com/AikidoSec/firewall-go/internal/agent/aikido_types"
	"github.com/stretchr/testify/require"
)

// TestSidequestMiddleware checks that the middleware blocks listed IPs before the app runs.
// wrap must route GET /test to the supplied handler.
func TestSidequestMiddleware(t *testing.T, wrap func(http.Handler) http.Handler) {
	t.Helper()
	handler := wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "OK")
	}))
	TestSidequestRequests(t, func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Result(), nil
	})
}

// TestSidequestRequests checks blocking through a framework's test client.
// The app must respond "OK" to GET /test when the request is not blocked.
func TestSidequestRequests(t *testing.T, serve func(*http.Request) (*http.Response, error)) {
	t.Helper()
	const blockedIP = "203.0.113.9"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/runtime/sidequest/config":
			_, _ = fmt.Fprintf(w, `{"updatedAt":1796040000000,"enabled":true,"sidequestIPs":[%q]}`, blockedIP)
		case "/api/runtime/sidequest/response", "/api/runtime/sidequest/submit":
			t.Errorf("unexpected request to %s", r.URL.Path)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	t.Cleanup(server.Close)
	previous := agent.GetCloudClient()
	require.NoError(t, agent.Init(&aikido_types.EnvironmentConfigData{Endpoint: server.URL}, &aikido_types.AikidoConfigData{Token: "test-token"}))
	t.Cleanup(func() {
		require.NoError(t, agent.AgentUninit(context.Background()))
		agent.SetCloudClient(previous)
	})
	require.Eventually(t, func() bool { return agent.IsSidequestIP(blockedIP) }, time.Second, time.Millisecond)

	for _, tt := range []struct {
		ip     string
		status int
		body   string
	}{
		{blockedIP, http.StatusForbidden, "Your IP address is blocked due to suspicious activity. (Your IP: " + blockedIP + ")"},
		{"203.0.113.10", http.StatusOK, "OK"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/test", nil)
		r.RemoteAddr = tt.ip + ":1234"
		r.Header.Set("X-Forwarded-For", tt.ip)
		resp, err := serve(r)
		require.NoError(t, err)
		defer resp.Body.Close() //nolint:errcheck // Test response body.
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, tt.status, resp.StatusCode)
		require.Equal(t, tt.body, string(body))
	}
}
