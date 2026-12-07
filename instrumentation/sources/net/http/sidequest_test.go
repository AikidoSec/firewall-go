//go:build !integration

package http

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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSidequest(t *testing.T) {
	var lookups, submissions atomic.Int32
	var handlerCalls int
	var miss, slow, paced atomic.Bool
	releaseSlow := make(chan struct{})
	const responseTimeout = 400 * time.Millisecond
	// Each cloud call fits the configured timeout, but together they exceed it.
	const callLatency = 250 * time.Millisecond
	const watched = "203.0.113.9"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "test-token", r.Header.Get("Authorization"))
		assert.Equal(t, "firewall-go", r.Header.Get("X-Agent-Library"))
		switch r.URL.Path {
		case "/api/runtime/sidequest/config":
			_, _ = fmt.Fprintf(w, `{"updatedAt":1796040000000,"enabled":true,"sidequestIPs":["203.0.113.9"],"responseTimeoutMs":%d,"maxBodySizeBytes":4096}`, responseTimeout.Milliseconds())
		case "/api/runtime/sidequest/response":
			lookups.Add(1)
			var payload cloud.SidequestDecoyRequest
			if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&payload)) {
				return
			}
			assert.Equal(t, watched, payload.IPAddress)
			if payload.Method == http.MethodGet && payload.Path == "/_legacy/assets/migration-client.js.map" {
				_ = json.NewEncoder(w).Encode(cloud.SidequestAction{
					Kind:   "decoy",
					Status: http.StatusOK,
					Headers: map[string]string{
						"Content-Type":           "application/json; charset=utf-8",
						"X-Content-Type-Options": "nosniff",
						"X-Robots-Tag":           "noindex, nofollow",
					},
					Body: []byte(`{"version":3}`),
				})
				return
			}
			assert.Equal(t, "/test%2Fresource", payload.Path)
			if miss.Load() {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if slow.Load() {
				select {
				case <-r.Context().Done():
				case <-releaseSlow:
				}
				return
			}
			if paced.Load() {
				time.Sleep(callLatency)
			}
			_ = json.NewEncoder(w).Encode(cloud.SidequestAction{Kind: "form", ContinuationID: "test-id", BodyFields: []string{"value", "challenge"}})
		case "/api/runtime/sidequest/submit":
			submissions.Add(1)
			var payload cloud.SidequestFormSubmission
			assert.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
			assert.Equal(t, "test-id", payload.ContinuationID)
			if payload.BodyFields["challenge"] != "test-token" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			assert.Equal(t, map[string]string{"value": "alpha", "challenge": "test-token"}, payload.BodyFields)
			if paced.Load() {
				time.Sleep(callLatency)
			}
			_ = json.NewEncoder(w).Encode(cloud.SidequestAction{Kind: "decoy", Status: 200, Headers: map[string]string{"Content-Type": "text/plain"}, Body: []byte("test response")})
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(releaseSlow) })
	previous := agent.GetCloudClient()
	require.NoError(t, agent.Init(&aikido_types.EnvironmentConfigData{Endpoint: server.URL}, &aikido_types.AikidoConfigData{Token: "test-token"}))
	t.Cleanup(func() {
		require.NoError(t, agent.AgentUninit(context.Background()))
		agent.SetCloudClient(previous)
	})
	require.Eventually(t, agent.HasSidequestIPs, time.Second, time.Millisecond)

	call := func(body, contentType, ip string) *httptest.ResponseRecorder {
		t.Helper()
		h := Middleware(func(w http.ResponseWriter, r *http.Request) {
			handlerCalls++
			original, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.Equal(t, body, string(original))
			w.Header().Set("X-Original", "before")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "original")
		})
		r := httptest.NewRequest(http.MethodPost, "/test%2Fresource?value=ignored", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		r.RemoteAddr = ip + ":1234"
		w := httptest.NewRecorder()
		h(w, r)
		return w
	}
	const form = "challenge=test-token&value=alpha&extra=ignored"
	const formType = "application/x-www-form-urlencoded"
	require.Equal(t, "original", call(form, formType, "203.0.113.10").Body.String())
	require.Zero(t, lookups.Load())

	miss.Store(true)
	result := call(form, formType, watched)
	require.Equal(t, http.StatusCreated, result.Code)
	require.Equal(t, "original", result.Body.String())
	require.Equal(t, "before", result.Result().Header.Get("X-Original"))
	miss.Store(false)

	slow.Store(true)
	require.Equal(t, http.StatusCreated, call(form, formType, watched).Code)
	slow.Store(false)

	require.Equal(t, http.StatusCreated, call(`{"challenge":"test-token","value":"alpha","value":"beta"}`, "application/json", watched).Code)
	require.Equal(t, http.StatusCreated, call(form+"&pad="+strings.Repeat("x", 4096), formType, watched).Code)
	require.Zero(t, submissions.Load())
	require.Equal(t, http.StatusCreated, call("challenge=bad&value=alpha", formType, watched).Code)
	require.Equal(t, int32(1), submissions.Load(), "the server rejects the invalid challenge")

	before := handlerCalls
	result = call(form, formType, watched)
	require.Equal(t, 200, result.Code)
	require.Equal(t, "test response", result.Body.String())
	require.Equal(t, "no-store", result.Header().Get("Cache-Control"))
	require.Equal(t, int32(2), submissions.Load())
	require.Equal(t, before, handlerCalls, "a decoy must skip the app handler")

	t.Run("lookup and submission each get the response timeout", func(t *testing.T) {
		paced.Store(true)
		resp := call(form, formType, watched)
		require.Equal(t, http.StatusOK, resp.Code)
		require.Equal(t, "test response", resp.Body.String())
		require.Equal(t, int32(3), submissions.Load())
		require.Equal(t, before, handlerCalls, "a decoy must skip the app handler")
	})

	t.Run("source map decoy forwards X-Robots-Tag", func(t *testing.T) {
		appCalled := false
		h := Middleware(func(w http.ResponseWriter, _ *http.Request) {
			appCalled = true
			w.WriteHeader(http.StatusNotFound)
		})
		r := httptest.NewRequest(http.MethodGet, "/_legacy/assets/migration-client.js.map", nil)
		r.RemoteAddr = watched + ":1234"
		w := httptest.NewRecorder()
		h(w, r)
		require.False(t, appCalled)
		require.Equal(t, http.StatusOK, w.Code)
		require.Equal(t, "noindex, nofollow", w.Header().Get("X-Robots-Tag"))
		require.Equal(t, `{"version":3}`, w.Body.String())
	})
}
