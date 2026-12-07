package testutil

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AikidoSec/firewall-go/internal/agent"
	"github.com/AikidoSec/firewall-go/internal/agent/aikido_types"
	"github.com/AikidoSec/firewall-go/internal/agent/config"
	"github.com/stretchr/testify/require"
)

// TestSidequestMiddleware checks the middleware's decoy and fallthrough paths.
// wrap must route POST requests for /decoy, /miss and /blocked to the app.
func TestSidequestMiddleware(t *testing.T, wrap func(http.Handler) http.Handler) {
	t.Helper()
	const watchedIP = "203.0.113.9"
	var lookups atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/runtime/sidequest/config":
			_, _ = io.WriteString(w, `{"updatedAt":1796040000000,"enabled":true,"sidequestIPs":["203.0.113.9"],"responseTimeoutMs":500,"maxBodySizeBytes":4096}`)
		case "/api/runtime/sidequest/response":
			lookups.Add(1)
			var query struct{ Path string }
			if err := json.NewDecoder(r.Body).Decode(&query); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if query.Path != "/decoy" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = io.WriteString(w, `{"kind":"decoy","status":202,"bodyBase64":"ZGVjb3k="}`)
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
	require.Eventually(t, agent.HasSidequestIPs, time.Second, time.Millisecond)

	appCalls := 0
	handler := wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appCalls++
		_, err := io.Copy(w, r.Body)
		require.NoError(t, err)
	}))
	call := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader("value=original"))
		r.RemoteAddr = watchedIP + ":1234"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	decoy := call("/decoy")
	require.Equal(t, http.StatusAccepted, decoy.Code)
	require.Equal(t, "decoy", decoy.Body.String())
	require.Equal(t, "no-store", decoy.Header().Get("Cache-Control"))
	require.Zero(t, appCalls)
	require.EqualValues(t, 1, lookups.Load())

	miss := call("/miss")
	require.Equal(t, http.StatusOK, miss.Code)
	require.Equal(t, "value=original", miss.Body.String())
	require.Equal(t, 1, appCalls)
	require.EqualValues(t, 2, lookups.Load(), "a miss must not trigger a second lookup in nested middleware")

	block := true
	config.UpdateServiceConfig(&aikido_types.CloudConfigData{Block: &block}, &aikido_types.ListsConfigData{
		BlockedIPAddresses: []aikido_types.IPList{{Source: "test", IPs: []string{watchedIP}}},
	})
	t.Cleanup(func() {
		config.UpdateServiceConfig(&aikido_types.CloudConfigData{}, &aikido_types.ListsConfigData{})
	})
	require.Equal(t, http.StatusForbidden, call("/blocked").Code)
	require.Equal(t, 1, appCalls)
	require.EqualValues(t, 2, lookups.Load(), "blocked requests must not reach Sidequest")
}
