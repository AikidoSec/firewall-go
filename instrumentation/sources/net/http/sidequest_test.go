//go:build !integration

package http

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
	"github.com/AikidoSec/firewall-go/internal/agent/cloud"
	"github.com/AikidoSec/firewall-go/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSidequest(t *testing.T) {
	testutil.TestSidequestMiddleware(t, WrapHandler)
}

const watchedSidequestIP = "203.0.113.9"

func startSidequestBackend(t *testing.T, timeout time.Duration, lookup, submit http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/runtime/sidequest/config":
			_ = json.NewEncoder(w).Encode(cloud.SidequestConfig{
				UpdatedAt: 1796040000000, Enabled: true, IPs: []string{watchedSidequestIP},
				ResponseTimeoutMs: int(timeout.Milliseconds()), MaxBodySizeBytes: 4096, MaxInflightRequests: 1,
			})
		case "/api/runtime/sidequest/response":
			assert.Equal(t, "test-token", r.Header.Get("Authorization"))
			assert.Equal(t, "firewall-go", r.Header.Get("X-Agent-Library"))
			lookup(w, r)
		case "/api/runtime/sidequest/submit":
			if submit == nil {
				t.Error("unexpected Sidequest submission")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			submit(w, r)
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

func requestSidequest(t *testing.T, method, path, ip, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = ip + ":1234"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	Middleware(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, err := io.Copy(w, r.Body)
		require.NoError(t, err)
	})(w, r)
	return w
}

func TestSidequestUnmatchedIP(t *testing.T) {
	startSidequestBackend(t, 400*time.Millisecond, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("unexpected Sidequest lookup for an unmatched IP")
		w.WriteHeader(http.StatusNoContent)
	}, nil)
	w := requestSidequest(t, http.MethodPost, "/test", "203.0.113.10", "value=original")
	require.Equal(t, http.StatusNotFound, w.Code)
	require.Equal(t, "value=original", w.Body.String())
}

func TestSidequestLookupTimeout(t *testing.T) {
	release := make(chan struct{})
	startSidequestBackend(t, 100*time.Millisecond, func(w http.ResponseWriter, r *http.Request) {
		var payload cloud.SidequestDecoyRequest
		if assert.NoError(t, json.NewDecoder(r.Body).Decode(&payload)) && payload.Path == "/test" {
			<-release
		}
		_, _ = io.WriteString(w, `{"kind":"decoy","status":200}`)
	}, nil)
	defer close(release)
	w := requestSidequest(t, http.MethodPost, "/test", watchedSidequestIP, "value=original")
	require.Equal(t, http.StatusNotFound, w.Code)
	require.Equal(t, "value=original", w.Body.String())
	w = requestSidequest(t, http.MethodGet, "/after-timeout", watchedSidequestIP, "")
	require.Equal(t, http.StatusOK, w.Code, "a timed-out attempt must release its slot")
}

func TestSidequestInflightLimit(t *testing.T) {
	var lookups atomic.Int32
	submitting := make(chan struct{})
	release := make(chan struct{})
	startSidequestBackend(t, time.Second, func(w http.ResponseWriter, r *http.Request) {
		lookups.Add(1)
		var payload cloud.SidequestDecoyRequest
		if assert.NoError(t, json.NewDecoder(r.Body).Decode(&payload)) && payload.Path == "/form" {
			_, _ = io.WriteString(w, `{"kind":"form","continuationId":"test-id","bodyFields":["value"]}`)
			return
		}
		_, _ = io.WriteString(w, `{"kind":"decoy","status":200}`)
	}, func(w http.ResponseWriter, r *http.Request) {
		close(submitting)
		select {
		case <-release:
		case <-r.Context().Done():
		}
		_, _ = io.WriteString(w, `{"kind":"decoy","status":201}`)
	})

	r := httptest.NewRequest(http.MethodPost, "/form", strings.NewReader("value=original"))
	r.RemoteAddr = watchedSidequestIP + ":1234"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		Middleware(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })(w, r)
	}()
	t.Cleanup(func() { <-done })
	select {
	case <-submitting:
	case <-done:
		t.Fatal("first request did not reach Sidequest submit")
	}

	second := requestSidequest(t, http.MethodPost, "/overflow", watchedSidequestIP, "value=original")
	close(release)
	require.Equal(t, http.StatusNotFound, second.Code)
	require.Equal(t, "value=original", second.Body.String())
	require.EqualValues(t, 1, lookups.Load(), "overflow must not make a lookup while submit holds the slot")

	<-done
	require.Equal(t, http.StatusCreated, w.Code)
	third := requestSidequest(t, http.MethodGet, "/after-submit", watchedSidequestIP, "")
	require.Equal(t, http.StatusOK, third.Code)
	require.EqualValues(t, 2, lookups.Load())
}

func TestSidequestFormSubmissionWithPatch(t *testing.T) {
	startSidequestBackend(t, 500*time.Millisecond, func(w http.ResponseWriter, r *http.Request) {
		var payload cloud.SidequestDecoyRequest
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
		assert.Equal(t, http.MethodPatch, payload.Method)
		_, _ = io.WriteString(w, `{"kind":"form","continuationId":"test-id","bodyFields":["value"]}`)
	}, func(w http.ResponseWriter, r *http.Request) {
		var payload cloud.SidequestFormSubmission
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
		assert.Equal(t, "test-id", payload.ContinuationID)
		assert.Equal(t, map[string]any{"value": "original"}, payload.BodyFields)
		_, _ = io.WriteString(w, `{"kind":"decoy","status":202}`)
	})
	w := requestSidequest(t, http.MethodPatch, "/test", watchedSidequestIP, "value=original&extra=ignored")
	require.Equal(t, http.StatusAccepted, w.Code)
}

func TestSidequestLookupAndFormSubmissionShareTimeout(t *testing.T) {
	const timeout = 500 * time.Millisecond
	// Each call fits in one timeout, but the two calls together don't.
	const latency = 300 * time.Millisecond
	submitted := make(chan struct{}, 1)
	startSidequestBackend(t, timeout, func(w http.ResponseWriter, r *http.Request) {
		var payload cloud.SidequestDecoyRequest
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
		assert.Equal(t, watchedSidequestIP, payload.IPAddress)
		assert.Equal(t, "/test%2Fresource", payload.Path)
		time.Sleep(latency)
		_, _ = io.WriteString(w, `{"kind":"form","continuationId":"test-id","bodyFields":["value"]}`)
	}, func(w http.ResponseWriter, r *http.Request) {
		var payload cloud.SidequestFormSubmission
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
		assert.Equal(t, "test-id", payload.ContinuationID)
		assert.Equal(t, map[string]any{"value": "alpha"}, payload.BodyFields)
		submitted <- struct{}{}
		time.Sleep(latency)
		_, _ = io.WriteString(w, `{"kind":"decoy","status":200,"bodyBase64":"ZGVjb3k="}`)
	})
	const body = "value=alpha&extra=ignored"
	w := requestSidequest(t, http.MethodPost, "/test%2Fresource?value=ignored", watchedSidequestIP, body)
	select {
	case <-submitted:
	default:
		t.Fatal("expected the form submission to use the remaining time")
	}
	require.Equal(t, http.StatusNotFound, w.Code)
	require.Equal(t, body, w.Body.String())
}

func TestSidequestForwardsRobotsHeader(t *testing.T) {
	startSidequestBackend(t, 400*time.Millisecond, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"kind":"decoy","status":200,"headers":{"X-Robots-Tag":"noindex, nofollow"},"bodyBase64":"ZGVjb3k="}`)
	}, nil)
	w := requestSidequest(t, http.MethodGet, "/_legacy/assets/migration-client.js.map", watchedSidequestIP, "")
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "noindex, nofollow", w.Header().Get("X-Robots-Tag"))
	require.Equal(t, "decoy", w.Body.String())
}
