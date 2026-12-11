package vulnerabilities

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	zenhttp "github.com/AikidoSec/firewall-go/instrumentation/http"
	"github.com/AikidoSec/firewall-go/internal/agent"
	"github.com/AikidoSec/firewall-go/internal/agent/aikido_types"
	"github.com/AikidoSec/firewall-go/internal/agent/cloud"
	"github.com/AikidoSec/firewall-go/internal/agent/config"
	"github.com/AikidoSec/firewall-go/internal/request"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetDisplayNameForAttackKind(t *testing.T) {
	tests := []struct {
		name     string
		kind     AttackKind
		expected string
	}{
		{"SQLInjection", KindSQLInjection, "an SQL injection"},
		{"PathTraversal", KindPathTraversal, "a path traversal attack"},
		{"ShellInjection", KindShellInjection, "a shell injection"},
		{"SSRF", KindSSRF, "a server-side request forgery"},
		{"StoredSSRF", KindStoredSSRF, "a stored server-side request forgery"},
		{"SuspiciousPayload", KindSuspiciousPayload, "a suspicious payload"},
		{"Unknown", AttackKind("unknown"), "unknown attack type"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getDisplayNameForAttackKind(tt.kind)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestInterceptorResultToString(t *testing.T) {
	tests := []struct {
		name     string
		result   interceptorResult
		expected string
	}{
		{
			name: "valid JSON",
			result: interceptorResult{
				Kind:          KindSQLInjection,
				Operation:     "exec",
				Source:        "body",
				PathToPayload: ".query.id",
				Payload:       "1 OR 1=1",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.result.ToString()

			// Verify it's valid JSON
			var decoded interceptorResult
			err := json.Unmarshal([]byte(result), &decoded)
			require.NoError(t, err)

			// Verify the decoded values match
			assert.Equal(t, tt.result.Kind, decoded.Kind)
			assert.Equal(t, tt.result.Operation, decoded.Operation)
		})
	}
}

func TestBuildAttackDetectedError(t *testing.T) {
	result := interceptorResult{
		Kind:          KindPathTraversal,
		Operation:     "readFile",
		Source:        "query",
		PathToPayload: "../etc/passwd",
		Payload:       "../../etc/passwd",
	}

	err := buildAttackDetectedError(result)
	require.Error(t, err)

	errorMsg := err.Error()
	assert.Contains(t, errorMsg, "a path traversal attack")
	assert.Contains(t, errorMsg, "readFile")
	assert.Contains(t, errorMsg, "query")
}

func TestGetAttackDetected(t *testing.T) {
	ip := "127.0.0.1"
	req := httptest.NewRequest("POST", "/api/users", http.NoBody)
	req.Header.Set("Content-Type", "application/json")

	data := zenhttp.ContextDataFromRequest(req)
	data.Source = "test"
	data.Route = "/api/users"
	data.RemoteAddress = &ip
	data.Body = map[string]interface{}{"name": "test"}
	ctx := request.SetContext(context.Background(), data)

	result := interceptorResult{
		Kind:          KindSQLInjection,
		Operation:     "query",
		Module:        "database/sql",
		Source:        "body",
		PathToPayload: ".name",
		Payload:       "1 OR 1=1",
		Metadata:      map[string]string{"key": "value"},
	}

	atk := getAttackDetected(ctx, result)
	require.NotNil(t, atk)

	assert.Equal(t, ip, atk.Request.IPAddress)
	assert.Equal(t, "POST", atk.Request.Method)
	assert.Equal(t, string(KindSQLInjection), atk.Attack.Kind)
	assert.Equal(t, "query", atk.Attack.Operation)
	assert.Equal(t, "database/sql", atk.Attack.Module)

	// Verify metadata is cloned
	atk.Attack.Metadata["key"] = "modified"
	assert.Equal(t, "value", result.Metadata["key"], "Metadata should be cloned, not referenced")
}

func TestGetAttackDetectedWithNilContext(t *testing.T) {
	result := interceptorResult{
		Kind:      KindSQLInjection,
		Operation: "query",
	}

	atk := getAttackDetected(context.TODO(), result)
	assert.Nil(t, atk)

	atk = getAttackDetected(context.Background(), result)
	assert.Nil(t, atk)
}

func TestOnInterceptorResultWithNilResult(t *testing.T) {
	err := onInterceptorResult(context.Background(), nil)
	assert.NoError(t, err)
}

func TestStoreDeferredAttack(t *testing.T) {
	t.Run("returns nil when result is nil", func(t *testing.T) {
		err := storeDeferredAttack(context.Background(), nil)
		assert.NoError(t, err)
	})

	t.Run("returns nil when context has no request context", func(t *testing.T) {
		result := &interceptorResult{
			Kind:      KindPathTraversal,
			Operation: "filepath.Join",
		}
		err := storeDeferredAttack(context.Background(), result)
		assert.NoError(t, err)
	})

	t.Run("stores attack and error in context", func(t *testing.T) {
		ip := "127.0.0.1"
		req := httptest.NewRequest("GET", "/test", http.NoBody)
		data := zenhttp.ContextDataFromRequest(req)
		data.Source = "test"
		data.Route = "/test"
		data.RemoteAddress = &ip
		ctx := request.SetContext(context.Background(), data)

		result := &interceptorResult{
			Kind:          KindPathTraversal,
			Operation:     "filepath.Join",
			Module:        "path/filepath",
			Source:        "query",
			PathToPayload: ".path",
			Payload:       "../etc/passwd",
			Metadata:      map[string]string{"filename": "/tmp/../etc/passwd"},
		}

		original := config.IsBlockingEnabled()
		config.SetBlocking(true)
		defer config.SetBlocking(original)

		err := storeDeferredAttack(ctx, result)
		assert.NoError(t, err)

		reqCtx := request.GetContext(ctx)
		require.NotNil(t, reqCtx)
		deferredAttack := reqCtx.GetDeferredAttack()
		require.NotNil(t, deferredAttack)

		assert.Equal(t, "filepath.Join", deferredAttack.Operation)
		assert.Equal(t, "path/filepath", deferredAttack.Module)
		assert.Equal(t, string(KindPathTraversal), deferredAttack.Kind)
		assert.Equal(t, "../etc/passwd", deferredAttack.Payload)
		assert.NotNil(t, deferredAttack.Error)
		assert.Contains(t, deferredAttack.Error.Error(), "path traversal attack")
	})

	t.Run("does not store error when blocking is disabled", func(t *testing.T) {
		ip := "127.0.0.1"
		req := httptest.NewRequest("GET", "/test", http.NoBody)
		data := zenhttp.ContextDataFromRequest(req)
		data.Source = "test"
		data.Route = "/test"
		data.RemoteAddress = &ip
		ctx := request.SetContext(context.Background(), data)

		result := &interceptorResult{
			Kind:          KindPathTraversal,
			Operation:     "filepath.Join",
			Source:        "query",
			PathToPayload: ".path",
			Payload:       "../etc/passwd",
		}

		original := config.IsBlockingEnabled()
		config.SetBlocking(false)
		defer config.SetBlocking(original)

		err := storeDeferredAttack(ctx, result)
		assert.NoError(t, err)

		reqCtx := request.GetContext(ctx)
		deferredAttack := reqCtx.GetDeferredAttack()
		require.NotNil(t, deferredAttack)
		assert.Nil(t, deferredAttack.Error, "Error should not be stored when attack is not intended to be blocked")
	})
}

func TestReportDeferredAttack(t *testing.T) {
	t.Run("does nothing when context has no request context", func(t *testing.T) {
		originalClient := agent.GetCloudClient()

		t.Cleanup(func() {
			agent.SetCloudClient(originalClient)
		})

		client := &mockCloudClient{
			attackDetectedEventSent: make(chan struct{}),
		}

		agent.SetCloudClient(client)

		reportDeferredAttack(context.Background())

		select {
		case <-client.attackDetectedEventSent:
			t.Fatal("attack should not be reported")
		case <-time.After(100 * time.Millisecond):
			// Success!
		}
	})

	t.Run("does nothing when no deferred attack exists", func(t *testing.T) {
		originalClient := agent.GetCloudClient()

		t.Cleanup(func() {
			agent.SetCloudClient(originalClient)
		})

		client := &mockCloudClient{
			attackDetectedEventSent: make(chan struct{}),
		}

		agent.SetCloudClient(client)

		ip := "127.0.0.1"
		req := httptest.NewRequest("GET", "/test", http.NoBody)
		data := zenhttp.ContextDataFromRequest(req)
		data.Source = "test"
		data.Route = "/test"
		data.RemoteAddress = &ip
		ctx := request.SetContext(context.Background(), data)

		reportDeferredAttack(ctx)

		select {
		case <-client.attackDetectedEventSent:
			t.Fatal("attack should not be reported")
		case <-time.After(100 * time.Millisecond):
			// Success!
		}
	})

	t.Run("reports stored attack once", func(t *testing.T) {
		originalClient := agent.GetCloudClient()

		t.Cleanup(func() {
			agent.SetCloudClient(originalClient)
		})

		client := &mockCloudClient{
			attackDetectedEventSent: make(chan struct{}),
		}

		agent.SetCloudClient(client)

		ip := "127.0.0.1"
		req := httptest.NewRequest("GET", "/test", http.NoBody)
		data := zenhttp.ContextDataFromRequest(req)
		data.Source = "test"
		data.Route = "/test"
		data.RemoteAddress = &ip
		ctx := request.SetContext(context.Background(), data)

		result := &interceptorResult{
			Kind:          KindPathTraversal,
			Operation:     "filepath.Join",
			Module:        "path/filepath",
			Source:        "query",
			PathToPayload: ".path",
			Payload:       "../etc/passwd",
		}

		err := storeDeferredAttack(ctx, result)
		require.NoError(t, err)

		reportDeferredAttack(ctx)
		reportDeferredAttack(ctx)

		select {
		case <-client.attackDetectedEventSent:
			assert.Equal(t, "path/filepath", client.capturedAttack.Module)
		case <-time.After(1 * time.Second):
			t.Fatal("timeout waiting for first attack event")
		}

		select {
		case <-client.attackDetectedEventSent:
			t.Fatal("attack was reported more than once")
		case <-time.After(100 * time.Millisecond):
			// Success! No duplicate
		}
	})
}

func TestReportSuspiciousPayload(t *testing.T) {
	require.NoError(t, agent.Init(&aikido_types.EnvironmentConfigData{}, &aikido_types.AikidoConfigData{}))

	newCtx := func() context.Context {
		ip := "1.2.3.4"
		req := httptest.NewRequest("POST", "/api/users", http.NoBody)
		data := zenhttp.ContextDataFromRequest(req)
		data.Source = "test"
		data.Route = "/api/users"
		data.RemoteAddress = &ip
		return request.SetContext(context.Background(), data)
	}

	t.Run("does nothing when context has no request context", func(t *testing.T) {
		client, cleanup := setupOnStoredSSRF(t)
		t.Cleanup(cleanup)

		reportSuspiciousPayload(context.Background(), "query", "database/sql", "body", nil)

		select {
		case <-client.attackDetectedEventSent:
			t.Fatal("attack should not be reported without request context")
		case <-time.After(100 * time.Millisecond):
		}
	})

	t.Run("reports a non-blocked suspicious payload attack", func(t *testing.T) {
		client, cleanup := setupOnStoredSSRF(t)
		t.Cleanup(cleanup)

		// Blocking is enabled, but suspicious payloads are currently not blocked.
		original := config.IsBlockingEnabled()
		config.SetBlocking(true)
		t.Cleanup(func() { config.SetBlocking(original) })

		reportSuspiciousPayload(newCtx(), "query", "database/sql", "body", map[string]string{"type": "max_depth"})

		select {
		case <-client.attackDetectedEventSent:
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for attack event")
		}

		client.mu.Lock()
		defer client.mu.Unlock()
		assert.Equal(t, string(KindSuspiciousPayload), client.capturedAttack.Kind)
		assert.Equal(t, "body", client.capturedAttack.Source)
		assert.Equal(t, "query", client.capturedAttack.Operation)
		assert.Equal(t, "database/sql", client.capturedAttack.Module)
		assert.Equal(t, "max_depth", client.capturedAttack.Metadata["type"])
		assert.Equal(t, "true", client.capturedAttack.Metadata["isBeta"], "all suspicious payloads should be marked as beta")
		assert.False(t, client.capturedAttack.Blocked, "suspicious payload is currently not blocked")
		assert.Equal(t, "1.2.3.4", client.capturedRequest.IPAddress)
	})

	t.Run("reports at most once per request", func(t *testing.T) {
		client, cleanup := setupOnStoredSSRF(t)
		t.Cleanup(cleanup)

		ctx := newCtx()
		reportSuspiciousPayload(ctx, "query", "database/sql", "body", nil)
		reportSuspiciousPayload(ctx, "exec", "os/exec", "body", nil)

		select {
		case <-client.attackDetectedEventSent:
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for first attack event")
		}

		select {
		case <-client.attackDetectedEventSent:
			t.Fatal("suspicious payload reported more than once for one request")
		case <-time.After(100 * time.Millisecond):
		}
	})
}

func setupOnStoredSSRF(t *testing.T) (*mockCloudClient, func()) {
	t.Helper()
	originalClient := agent.GetCloudClient()
	client := &mockCloudClient{attackDetectedEventSent: make(chan struct{}, 1)}
	agent.SetCloudClient(client)
	return client, func() { agent.SetCloudClient(originalClient) }
}

func TestOnStoredSSRF(t *testing.T) {
	t.Run("returns nil when protection is disabled", func(t *testing.T) {
		originalLoaded := config.IsZenLoaded()
		config.SetZenLoaded(false)
		t.Cleanup(func() { config.SetZenLoaded(originalLoaded) })

		err := OnStoredSSRF(context.Background(), "net/http", "net/http.Client.Do", "evil.com", "169.254.169.254")
		assert.NoError(t, err)
	})

	for _, blocking := range []bool{false, true} {
		t.Run(fmt.Sprintf("blocking=%v", blocking), func(t *testing.T) {
			client, cleanup := setupOnStoredSSRF(t)
			t.Cleanup(cleanup)

			original := config.IsBlockingEnabled()
			config.SetBlocking(blocking)
			t.Cleanup(func() { config.SetBlocking(original) })

			err := OnStoredSSRF(context.Background(), "net/http", "net/http.Client.Do", "evil.com", "169.254.169.254")

			// OnStoredSSRF always fires go agent.OnAttackDetected regardless of blocking.
			// Wait for it to complete before the next subtest calls agent.Init().
			select {
			case <-client.attackDetectedEventSent:
			case <-time.After(time.Second):
				t.Fatal("timeout waiting for attack event")
			}

			if !blocking {
				assert.NoError(t, err)
				return
			}
			var attackErr *AttackDetectedError
			require.ErrorAs(t, err, &attackErr)
			assert.Equal(t, KindStoredSSRF, attackErr.Kind)
			assert.Equal(t, "net/http.Client.Do", attackErr.Operation)
		})
	}

	t.Run("passes all args through to the captured attack", func(t *testing.T) {
		client, cleanup := setupOnStoredSSRF(t)
		t.Cleanup(cleanup)

		original := config.IsBlockingEnabled()
		config.SetBlocking(true)
		t.Cleanup(func() { config.SetBlocking(original) })

		_ = OnStoredSSRF(context.Background(), "net/http", "net/http.Client.Do", "evil.com", "169.254.169.254")

		select {
		case <-client.attackDetectedEventSent:
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for attack event")
		}

		client.mu.Lock()
		defer client.mu.Unlock()
		assert.Equal(t, string(KindStoredSSRF), client.capturedAttack.Kind)
		assert.Equal(t, "net/http", client.capturedAttack.Module)
		assert.Equal(t, "net/http.Client.Do", client.capturedAttack.Operation)
		assert.True(t, client.capturedAttack.Blocked)
		assert.Equal(t, "evil.com", client.capturedAttack.Payload)
		assert.Equal(t, "evil.com", client.capturedAttack.Metadata["hostname"])
		assert.Equal(t, "169.254.169.254", client.capturedAttack.Metadata["privateIP"])
	})

	t.Run("returns nil when forceProtectionOff is set for the endpoint", func(t *testing.T) {
		_, cleanup := setupOnStoredSSRF(t)
		t.Cleanup(cleanup)

		block := true
		config.UpdateServiceConfig(&aikido_types.CloudConfigData{
			Block: &block,
			Endpoints: []aikido_types.Endpoint{
				{Method: "POST", Route: "/api/stored_ssrf", ForceProtectionOff: true},
			},
		}, nil)

		original := config.IsBlockingEnabled()
		config.SetBlocking(true)
		t.Cleanup(func() { config.SetBlocking(original) })

		ip := "1.2.3.4"
		req := httptest.NewRequest("POST", "/api/stored_ssrf", http.NoBody)
		data := zenhttp.ContextDataFromRequest(req)
		data.Source = "test"
		data.Route = "/api/stored_ssrf"
		data.RemoteAddress = &ip
		ctx := request.SetContext(context.Background(), data)

		err := OnStoredSSRF(ctx, "net/http", "net/http.Client.Do", "evil.com", "169.254.169.254")
		assert.NoError(t, err)
	})

	t.Run("works without request context", func(t *testing.T) {
		client, cleanup := setupOnStoredSSRF(t)
		t.Cleanup(cleanup)

		original := config.IsBlockingEnabled()
		config.SetBlocking(true)
		t.Cleanup(func() { config.SetBlocking(original) })

		err := OnStoredSSRF(context.Background(), "net/http", "net/http.Client.Do", "evil.com", "169.254.169.254")
		require.Error(t, err)

		select {
		case <-client.attackDetectedEventSent:
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for attack event")
		}

		client.mu.Lock()
		defer client.mu.Unlock()
		assert.Empty(t, client.capturedRequest.IPAddress, "request info should be empty without context")
	})
}

type mockCloudClient struct {
	attackDetectedEventSent chan struct{}
	attackOperation         string // If set, ignore reports for other operations.
	capturedAgentInfo       cloud.AgentInfo
	capturedRequest         aikido_types.RequestInfo
	capturedAttack          aikido_types.AttackDetails
	mu                      sync.Mutex
}

func (m *mockCloudClient) SendStartEvent(agentInfo cloud.AgentInfo) (*aikido_types.CloudConfigData, error) {
	panic("not implemented")
}

func (m *mockCloudClient) SendHeartbeatEvent(ctx context.Context, agentInfo cloud.AgentInfo, data cloud.HeartbeatData) (*aikido_types.CloudConfigData, error) {
	panic("not implemented")
}

func (m *mockCloudClient) FetchConfigUpdatedAt() time.Time { panic("not implemented") }
func (m *mockCloudClient) FetchConfig() (*aikido_types.CloudConfigData, error) {
	panic("not implemented")
}

func (m *mockCloudClient) FetchListsConfig() (*aikido_types.ListsConfigData, error) {
	panic("not implemented")
}

func (m *mockCloudClient) SendAttackDetectedEvent(agentInfo cloud.AgentInfo, request aikido_types.RequestInfo, attack aikido_types.AttackDetails) {
	if m.attackOperation != "" && attack.Operation != m.attackOperation {
		return
	}

	m.mu.Lock()
	m.capturedAgentInfo = agentInfo
	m.capturedRequest = request
	m.capturedAttack = attack
	m.mu.Unlock()

	m.attackDetectedEventSent <- struct{}{}
}

func (m *mockCloudClient) SendAttackWaveDetectedEvent(agentInfo cloud.AgentInfo, request cloud.AttackWaveRequestInfo, attack cloud.AttackWaveDetails) {
	panic("not implemented")
}

func (m *mockCloudClient) SendCustomEvent(agentInfo cloud.AgentInfo, request aikido_types.RequestInfo, name string, user *aikido_types.User) {
	panic("not implemented")
}

func (m *mockCloudClient) SubscribeToConfigUpdates(ctx context.Context, onUpdate func(int64)) error {
	return nil
}
