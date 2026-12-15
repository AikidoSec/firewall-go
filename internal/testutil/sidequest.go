package testutil

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AikidoSec/firewall-go/internal/agent"
	"github.com/AikidoSec/firewall-go/internal/agent/aikido_types"
	"github.com/AikidoSec/firewall-go/internal/agent/cloud"
	"github.com/AikidoSec/firewall-go/internal/agent/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSidequestMiddleware checks the middleware's decoy and fallthrough paths.
// wrap must route POST requests for /decoy, /miss, /form and /blocked to the app.
func TestSidequestMiddleware(t *testing.T, wrap func(http.Handler) http.Handler) {
	t.Helper()
	handler := wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(w, r.Body)
		require.NoError(t, err)
	}))
	TestSidequestRequests(t, func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Result(), nil
	})
}

// TestSidequestRequests exercises a framework's middleware through its test client.
// On fallback the test app must echo the original request body.
func TestSidequestRequests(t *testing.T, serve func(*http.Request) (*http.Response, error)) {
	t.Helper()
	testSidequestRequests(t, serve, false)
}

// TestSidequestStreamingRequests checks direct decoys and form fallthrough.
// serve must present the body as a stream to the middleware and echo it on fallthrough.
func TestSidequestStreamingRequests(t *testing.T, serve func(*http.Request) (*http.Response, error)) {
	t.Helper()
	testSidequestRequests(t, serve, true)
}

// startSidequestAgent points the agent at a mock backend that enables Sidequest
// for watchedIP. lookup serves the response and submit routes.
func startSidequestAgent(t *testing.T, watchedIP string, lookup http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/runtime/sidequest/config":
			_, _ = fmt.Fprintf(w, `{"updatedAt":1796040000000,"enabled":true,"sidequestIPs":[%q],"responseTimeoutMs":500,"maxBodySizeBytes":4096,"maxInflightRequests":100}`, watchedIP)
		case "/api/runtime/sidequest/response", "/api/runtime/sidequest/submit":
			lookup(w, r)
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
}

func testSidequestRequests(t *testing.T, serve func(*http.Request) (*http.Response, error), streaming bool) {
	t.Helper()
	const watchedIP = "203.0.113.9"
	var lookups, submissions atomic.Int32
	startSidequestAgent(t, watchedIP, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/runtime/sidequest/response":
			lookups.Add(1)
			var query struct{ Path string }
			if err := json.NewDecoder(r.Body).Decode(&query); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch query.Path {
			case "/decoy":
				_, _ = io.WriteString(w, `{"kind":"decoy","status":202,"bodyBase64":"ZGVjb3k="}`)
			case "/form":
				_, _ = io.WriteString(w, `{"kind":"form","continuationId":"test-id","bodyFields":["value"]}`)
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		case "/api/runtime/sidequest/submit":
			submissions.Add(1)
			var payload cloud.SidequestFormSubmission
			if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&payload)) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			assert.Equal(t, "test-id", payload.ContinuationID)
			assert.Equal(t, map[string]any{"value": "original"}, payload.BodyFields)
			_, _ = io.WriteString(w, `{"kind":"decoy","status":201,"bodyBase64":"ZGVjb3k="}`)
		}
	})

	type response struct {
		status int
		header http.Header
		body   string
	}
	call := func(path, body string) response {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.RemoteAddr = watchedIP + ":1234"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Forwarded-For", watchedIP)
		resp, err := serve(r)
		require.NoError(t, err)
		defer resp.Body.Close() //nolint:errcheck // Test response body.
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return response{status: resp.StatusCode, header: resp.Header, body: string(data)}
	}

	const form = "value=original&extra=ignored"
	decoy := call("/decoy", form)
	require.Equal(t, http.StatusAccepted, decoy.status)
	require.Equal(t, "decoy", decoy.body)
	require.Equal(t, "no-store", decoy.header.Get("Cache-Control"))
	require.EqualValues(t, 1, lookups.Load())

	if streaming {
		fallback := call("/form", form)
		require.Equal(t, http.StatusOK, fallback.status)
		require.Equal(t, form, fallback.body)
		require.EqualValues(t, 2, lookups.Load(), "streaming forms should still get a lookup")
		require.Zero(t, submissions.Load(), "streaming forms must not be submitted")

		oversized := "value=" + strings.Repeat("x", 4096)
		decoy := call("/decoy", oversized)
		require.Equal(t, http.StatusAccepted, decoy.status)
		require.Equal(t, "decoy", decoy.body)
		fallback = call("/form", oversized)
		require.Equal(t, http.StatusOK, fallback.status)
		require.Equal(t, oversized, fallback.body)
		require.EqualValues(t, 4, lookups.Load(), "oversized streams should still get a lookup")
		require.Zero(t, submissions.Load(), "oversized streams must not be submitted")
		return
	}

	miss := call("/miss", form)
	require.Equal(t, http.StatusOK, miss.status)
	require.Equal(t, form, miss.body)
	require.EqualValues(t, 2, lookups.Load(), "a miss must not trigger a second lookup in nested middleware")

	continuation := call("/form?value=ignored", form)
	require.Equal(t, http.StatusCreated, continuation.status)
	require.Equal(t, "decoy", continuation.body)
	require.EqualValues(t, 1, submissions.Load())

	const duplicate = "value=original&value=duplicate"
	miss = call("/form", duplicate)
	require.Equal(t, http.StatusOK, miss.status)
	require.Equal(t, duplicate, miss.body)
	require.EqualValues(t, 1, submissions.Load(), "ambiguous form data must not be submitted")

	oversized := "value=" + strings.Repeat("x", 4096)
	miss = call("/form", oversized)
	require.Equal(t, http.StatusOK, miss.status)
	require.Equal(t, oversized, miss.body)
	require.EqualValues(t, 5, lookups.Load(), "oversized requests should still get a lookup")
	require.EqualValues(t, 1, submissions.Load(), "oversized forms must not be submitted")

	block := true
	config.UpdateServiceConfig(&aikido_types.CloudConfigData{Block: &block}, &aikido_types.ListsConfigData{
		BlockedIPAddresses: []aikido_types.IPList{{Source: "test", IPs: []string{watchedIP}}},
	})
	t.Cleanup(func() {
		config.UpdateServiceConfig(&aikido_types.CloudConfigData{}, &aikido_types.ListsConfigData{})
	})
	blocked := call("/blocked", form)
	require.Equal(t, http.StatusForbidden, blocked.status)
	require.EqualValues(t, 5, lookups.Load(), "blocked requests must not reach Sidequest")
}
