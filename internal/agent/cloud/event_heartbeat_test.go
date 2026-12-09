package cloud

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AikidoSec/firewall-go/internal/agent/aikido_types"
	"github.com/AikidoSec/firewall-go/internal/agent/state/stats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSendHeartbeatEvent(t *testing.T) {
	t.Run("sends heartbeat and returns config", func(t *testing.T) {
		agentInfo := AgentInfo{Hostname: "test-host", Version: "1.0.0", Library: "firewall-go"}
		data := HeartbeatData{
			Hostnames: []aikido_types.Hostname{{URL: "api.example.com", Port: 443, Hits: 3}},
			Routes:    []aikido_types.Route{{Path: "/health", Method: http.MethodGet, Hits: 7}},
			Users:     []aikido_types.User{{ID: "user-123", Name: "test-user"}},
			Stats:     stats.Snapshot{Requests: stats.Requests{Total: 7}},
			AI: []stats.AIProviderStats{{
				Provider: "test-provider",
				Model:    "test-model",
				Calls:    2,
				Tokens:   stats.AITokenStats{Input: 10, Output: 5, Total: 15},
			}},
			MiddlewareInstalled: true,
		}
		startedAt := time.Now().UnixMilli()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "/api/runtime/events", r.URL.Path)
			assert.Equal(t, "test-token", r.Header.Get("Authorization"))
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))

			var event HeartbeatEvent
			if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&event)) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			assert.Equal(t, "heartbeat", event.Type)
			assert.Equal(t, agentInfo, event.Agent)
			assert.Equal(t, data.Hostnames, event.Hostnames)
			assert.Equal(t, data.Routes, event.Routes)
			assert.Equal(t, data.Users, event.Users)
			assert.Equal(t, data.Stats, event.Stats)
			assert.Equal(t, data.AI, event.AI)
			assert.True(t, event.MiddlewareInstalled)
			assert.GreaterOrEqual(t, event.Time, startedAt)
			assert.LessOrEqual(t, event.Time, time.Now().UnixMilli())

			_, _ = w.Write([]byte(`{"success":true,"serviceId":123,"configUpdatedAt":1700000000000,"heartbeatIntervalInMS":300000}`))
		}))
		defer server.Close()

		client := NewClient(&ClientConfig{APIEndpoint: server.URL, Token: "test-token"})
		result, err := client.SendHeartbeatEvent(context.Background(), agentInfo, data)

		require.NoError(t, err)
		assert.Equal(t, &aikido_types.CloudConfigData{
			Success:               true,
			ServiceID:             123,
			ConfigUpdatedAt:       1700000000000,
			HeartbeatIntervalInMS: 300000,
		}, result)
	})

	t.Run("invalid response JSON", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{invalid json}`))
		}))
		defer server.Close()

		client := NewClient(&ClientConfig{APIEndpoint: server.URL, Token: "test-token"})
		result, err := client.SendHeartbeatEvent(context.Background(), AgentInfo{}, HeartbeatData{})

		assert.ErrorIs(t, err, ErrParsingConfig)
		assert.Nil(t, result)
	})

	t.Run("non-200 response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer server.Close()

		client := NewClient(&ClientConfig{APIEndpoint: server.URL, Token: "test-token"})
		result, err := client.SendHeartbeatEvent(context.Background(), AgentInfo{}, HeartbeatData{})

		assert.ErrorContains(t, err, "503 Service Unavailable")
		assert.Nil(t, result)
	})
}
