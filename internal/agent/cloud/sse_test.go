package cloud

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func feedLines(p *sseParser, lines ...string) (sseEvent, bool) {
	var event sseEvent
	var ok bool
	for _, line := range lines {
		event, ok = p.feedLine(line)
	}
	return event, ok
}

func TestSSEParserFeedLine(t *testing.T) {
	t.Run("does not dispatch on non-blank lines", func(t *testing.T) {
		p := &sseParser{}

		_, ok := p.feedLine("event: config-updated")
		assert.False(t, ok)

		_, ok = p.feedLine(`data: {"configUpdatedAt":100}`)
		assert.False(t, ok)
	})

	t.Run("dispatches event with name and data on blank line", func(t *testing.T) {
		p := &sseParser{}
		event, ok := feedLines(p,
			"event: config-updated",
			`data: {"configUpdatedAt":100}`,
			"",
		)

		require.True(t, ok)
		assert.Equal(t, "config-updated", event.name)
		assert.Equal(t, `{"configUpdatedAt":100}`, event.data)
	})

	t.Run("multiple data lines are joined with newlines", func(t *testing.T) {
		p := &sseParser{}
		event, ok := feedLines(p,
			"event: config-updated",
			"data: line one",
			"data: line two",
			"data: line three",
			"",
		)

		require.True(t, ok)
		assert.Equal(t, "config-updated", event.name)
		assert.Equal(t, "line one\nline two\nline three", event.data)
	})

	t.Run("ignores comment lines", func(t *testing.T) {
		p := &sseParser{}
		event, ok := feedLines(p,
			": ping",
			"event: config-updated",
			`data: {"configUpdatedAt":100}`,
			"",
		)

		require.True(t, ok)
		assert.Equal(t, "config-updated", event.name)
		assert.Equal(t, `{"configUpdatedAt":100}`, event.data)
	})

	t.Run("resets state after dispatching", func(t *testing.T) {
		p := &sseParser{}
		feedLines(p, "event: config-updated", `data: {"configUpdatedAt":100}`, "")

		event, ok := feedLines(p, "")

		require.True(t, ok)
		assert.Equal(t, "", event.name)
		assert.Equal(t, "", event.data)
	})
}

func TestSubscribeToConfigUpdates(t *testing.T) {
	t.Run("connects with auth header and receives events, ignoring pings", func(t *testing.T) {
		var receivedHeaders http.Header
		release := make(chan struct{})

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			receivedHeaders = r.Header
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)

			w.Write([]byte(": ping\n\n"))
			flusher.Flush()

			w.Write([]byte("event: config-updated\ndata: {\"configUpdatedAt\":100}\n\n"))
			flusher.Flush()

			<-release
		}))
		defer server.Close()

		client := &Client{
			apiEndpoint: server.URL,
			token:       "my-secret-token",
			platform:    "golang",
			version:     "1.2.7",
			hostname:    "my-host",
			ipAddress:   "10.0.1.42",
			sessionID:   "session-1",
		}

		updates := make(chan int64, 1)
		done := make(chan error, 1)
		go func() {
			done <- client.SubscribeToConfigUpdates(context.Background(), func(configUpdatedAt int64) {
				updates <- configUpdatedAt
			})
		}()

		select {
		case v := <-updates:
			assert.Equal(t, int64(100), v)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for config update")
		}

		assert.Equal(t, "my-secret-token", receivedHeaders.Get("Authorization"))
		assert.Equal(t, "text/event-stream", receivedHeaders.Get("Accept"))
		assert.Equal(t, "no-cache", receivedHeaders.Get("Cache-Control"))
		assert.Equal(t, "golang", receivedHeaders.Get("X-Agent-Platform"))
		assert.Equal(t, "firewall-go", receivedHeaders.Get("X-Agent-Library"))
		assert.Equal(t, "1.2.7", receivedHeaders.Get("X-Agent-Version"))
		assert.Equal(t, "my-host", receivedHeaders.Get("X-Agent-Hostname"))
		assert.Equal(t, "10.0.1.42", receivedHeaders.Get("X-Agent-IP-Address"))
		assert.Equal(t, "session-1", receivedHeaders.Get("X-Agent-Session-Id"))

		close(release)

		select {
		case err := <-done:
			assert.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SubscribeToConfigUpdates to return")
		}
	})

	t.Run("returns nil when server closes the connection cleanly", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		}))
		defer server.Close()

		client := &Client{apiEndpoint: server.URL, token: "test-token"}

		err := client.SubscribeToConfigUpdates(context.Background(), func(int64) {})
		assert.NoError(t, err)
	})

	t.Run("returns ErrNotRetryable on 401", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer server.Close()

		client := &Client{apiEndpoint: server.URL, token: "test-token"}

		err := client.SubscribeToConfigUpdates(context.Background(), func(int64) {})
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrNotRetryable)
	})

	t.Run("returns a retryable error on 500", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer server.Close()

		client := &Client{apiEndpoint: server.URL, token: "test-token"}

		err := client.SubscribeToConfigUpdates(context.Background(), func(int64) {})
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrNotRetryable)
	})

	t.Run("returns an error after an idle read timeout", func(t *testing.T) {
		original := sseReadTimeout
		sseReadTimeout = 100 * time.Millisecond
		t.Cleanup(func() { sseReadTimeout = original })

		release := make(chan struct{})

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-release
		}))
		defer server.Close()
		defer close(release)

		client := &Client{apiEndpoint: server.URL, token: "test-token"}

		done := make(chan error, 1)
		go func() {
			done <- client.SubscribeToConfigUpdates(context.Background(), func(int64) {})
		}()

		select {
		case err := <-done:
			assert.Error(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("expected SubscribeToConfigUpdates to return after idle timeout")
		}
	})
}

func TestSubscribeToRuntimeUpdates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte(`event: sidequest-ips-changed
data: {"added":123,"removed":[],"updatedAt":1796040000000}

event: sidequest-ips-changed
data: {"added":["192.0.2.1"],"removed":["2001:db8::1"],"updatedAt":1796040000001}

event: config-updated
data: {"configUpdatedAt":123}

`))
	}))
	defer server.Close()

	client := &Client{apiEndpoint: server.URL, token: "test-token"}
	var configs []int64
	var changes []SidequestIPsChangedData
	err := client.SubscribeToRuntimeUpdates(context.Background(), func(updatedAt int64) {
		configs = append(configs, updatedAt)
	}, func(change SidequestIPsChangedData) {
		changes = append(changes, change)
	})
	require.NoError(t, err)
	assert.Equal(t, []int64{123}, configs)
	assert.Equal(t, []SidequestIPsChangedData{{
		Added: []string{"192.0.2.1"}, Removed: []string{"2001:db8::1"}, UpdatedAt: 1796040000001,
	}}, changes)
}
