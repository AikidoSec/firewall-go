//go:build !integration

package http

import (
	"context"
	"crypto/sha256"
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
	var miss, slow atomic.Bool
	const watched = "203.0.113.9"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "test-token", r.Header.Get("Authorization"))
		assert.Equal(t, "firewall-go", r.Header.Get("X-Agent-Library"))
		switch r.URL.Path {
		case "/api/runtime/sidequest/config":
			_, _ = io.WriteString(w, `{"updatedAt":"2026-11-30T12:00:00.000001Z","enabled":true,"sidequestIPs":["203.0.113.9"],"responseTimeoutMs":100,"maxBodySizeBytes":4096}`)
		case "/api/runtime/sidequest/response":
			lookups.Add(1)
			var payload cloud.SidequestLookup
			if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&payload)) {
				return
			}
			assert.Equal(t, watched, payload.IPAddress)
			assert.Equal(t, "/test%2Fresource", payload.Path)
			if miss.Load() {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if slow.Load() {
				<-r.Context().Done()
				return
			}
			_ = json.NewEncoder(w).Encode(cloud.SidequestResponse{Kind: "form", ChallengeHash: fmt.Sprintf("%x", sha256.Sum256([]byte("test-token"))), ContinuationID: "test-id", BodyFields: []string{"value"}})
		case "/api/runtime/sidequest/submit":
			submissions.Add(1)
			var payload cloud.SidequestSubmission
			assert.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
			assert.Equal(t, map[string]string{"value": "alpha"}, payload.BodyFields)
			assert.Equal(t, "test-id", payload.ContinuationID)
			_ = json.NewEncoder(w).Encode(cloud.SidequestResponse{Kind: "decoy", Status: 200, Headers: map[string]string{"Content-Type": "text/plain"}, Body: []byte("test response")})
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

	require.Equal(t, http.StatusCreated, call("challenge=bad&value=alpha", formType, watched).Code)
	require.Equal(t, http.StatusCreated, call(`{"challenge":"test-token","value":"alpha","value":"beta"}`, "application/json", watched).Code)
	require.Equal(t, http.StatusCreated, call(form+"&pad="+strings.Repeat("x", 4096), formType, watched).Code)
	require.Zero(t, submissions.Load())

	before := handlerCalls
	result = call(form, formType, watched)
	require.Equal(t, 200, result.Code)
	require.Equal(t, "test response", result.Body.String())
	require.Equal(t, "no-store", result.Header().Get("Cache-Control"))
	require.Equal(t, int32(1), submissions.Load())
	require.Equal(t, before, handlerCalls, "a decoy must skip the app handler")
}
