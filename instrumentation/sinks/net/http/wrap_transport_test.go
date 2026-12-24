//go:build !integration

package http

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"runtime"
	"testing"
	"time"
	"weak"

	zenhttp "github.com/AikidoSec/firewall-go/instrumentation/http"
	"github.com/AikidoSec/firewall-go/internal/agent"
	"github.com/AikidoSec/firewall-go/internal/request"
	"github.com/AikidoSec/firewall-go/internal/testutil"
	"github.com/AikidoSec/firewall-go/zen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockRoundTripper struct{}

func (m *mockRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, nil
}

func TestWrapTransport_NonHTTPTransport_IsWrapped(t *testing.T) {
	originalDisabled := zen.IsDisabled()
	defer zen.SetDisabled(originalDisabled)

	require.NoError(t, zen.Protect())

	originalClient := agent.GetCloudClient()
	defer agent.SetCloudClient(originalClient)
	agent.SetCloudClient(testutil.NewMockCloudClient())

	rt := &forwardingTransport{inner: &mockRoundTripper{}}
	result := WrapTransport(rt)
	assert.NotSame(t, rt, result, "custom RoundTrippers need response observation too")
}

func TestWrapTransport_DoesNotModifyHTTPTransport(t *testing.T) {
	protectCustomTransportTest(t)

	tr := &http.Transport{}
	wrapped, ok := WrapTransport(tr).(*ssrfTransport)
	require.True(t, ok, "should return an *ssrfTransport")
	assert.Same(t, tr, wrapped.inner, "inner transport should be the original, not a clone")
	assert.Nil(t, tr.DialContext, "SSRF dialer is installed by ProtectTransport, not WrapTransport")
}

func TestProtectTransport_InjectsOnce(t *testing.T) {
	protectCustomTransportTest(t)

	tr := &http.Transport{}
	ProtectTransport(tr)

	// Swap in a recognisable dialer: a second injection would wrap it again.
	sentinel := func(context.Context, string, string) (net.Conn, error) { return nil, nil }
	tr.DialContext = sentinel
	ProtectTransport(tr)

	assert.Equal(t, reflect.ValueOf(sentinel).Pointer(), reflect.ValueOf(tr.DialContext).Pointer())
}

func TestProtectTransport_RemovesUnreachableTransport(t *testing.T) {
	live := &http.Transport{}
	ProtectTransport(live)
	liveKey := weak.Make(live)

	deadKey := func() weak.Pointer[http.Transport] {
		tr := &http.Transport{}
		ProtectTransport(tr)
		key := weak.Make(tr)
		_, ok := protectedTransports.Load(key)
		runtime.KeepAlive(tr)
		require.True(t, ok, "transport should be tracked while reachable")
		return key
	}()

	require.Eventually(t, func() bool {
		runtime.GC()
		_, tracked := protectedTransports.Load(deadKey)
		return !tracked
	}, 5*time.Second, 10*time.Millisecond, "unreachable transport should be removed from the registry")
	assert.Nil(t, deadKey.Value())
	_, tracked := protectedTransports.Load(liveKey)
	assert.True(t, tracked, "reachable transport should still be tracked")
	runtime.KeepAlive(live)
}

// Installing the dialer while protection is off avoids modifying a transport
// later, once it may already be dialing on another goroutine.
func TestProtectTransport_InjectsWhileProtectionDisabled(t *testing.T) {
	protectCustomTransportTest(t)
	zen.SetDisabled(true)

	tr := &http.Transport{}
	ProtectTransport(tr)
	assert.NotNil(t, tr.DialContext)
}

func TestProtectTransport_SetsForceAttemptHTTP2_WhenDialContextWasNil(t *testing.T) {
	originalDisabled := zen.IsDisabled()
	defer zen.SetDisabled(originalDisabled)

	require.NoError(t, zen.Protect())

	originalClient := agent.GetCloudClient()
	defer agent.SetCloudClient(originalClient)
	agent.SetCloudClient(testutil.NewMockCloudClient())

	tr := &http.Transport{}
	assert.False(t, tr.ForceAttemptHTTP2)
	ProtectTransport(tr)
	assert.True(t, tr.ForceAttemptHTTP2, "should set ForceAttemptHTTP2 when we inject DialContext onto a transport that had none")
}

func TestProtectTransport_PreservesForceAttemptHTTP2_WhenDialContextWasSet(t *testing.T) {
	originalDisabled := zen.IsDisabled()
	defer zen.SetDisabled(originalDisabled)

	require.NoError(t, zen.Protect())

	originalClient := agent.GetCloudClient()
	defer agent.SetCloudClient(originalClient)
	agent.SetCloudClient(testutil.NewMockCloudClient())

	var d net.Dialer
	tr := &http.Transport{DialContext: d.DialContext}
	assert.False(t, tr.ForceAttemptHTTP2)
	ProtectTransport(tr)
	assert.False(t, tr.ForceAttemptHTTP2, "should not set ForceAttemptHTTP2 when transport already had a custom DialContext")
}

func TestProtectTransport_PreservesForceAttemptHTTP2_WhenTLSClientConfigWasSet(t *testing.T) {
	originalDisabled := zen.IsDisabled()
	defer zen.SetDisabled(originalDisabled)

	require.NoError(t, zen.Protect())

	originalClient := agent.GetCloudClient()
	defer agent.SetCloudClient(originalClient)
	agent.SetCloudClient(testutil.NewMockCloudClient())

	tr := &http.Transport{TLSClientConfig: &tls.Config{}}
	assert.False(t, tr.ForceAttemptHTTP2)
	ProtectTransport(tr)
	assert.False(t, tr.ForceAttemptHTTP2, "should not set ForceAttemptHTTP2 when transport already had a TLSClientConfig")
}

func TestWrapTransport_DoesNotDoubleWrap(t *testing.T) {
	originalDisabled := zen.IsDisabled()
	defer zen.SetDisabled(originalDisabled)

	require.NoError(t, zen.Protect())

	originalClient := agent.GetCloudClient()
	defer agent.SetCloudClient(originalClient)
	agent.SetCloudClient(testutil.NewMockCloudClient())

	for _, tc := range []struct {
		name string
		rt   http.RoundTripper
	}{
		{name: "standard transport", rt: &http.Transport{}},
		{name: "custom transport", rt: &forwardingTransport{inner: &mockRoundTripper{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := WrapTransport(tc.rt)
			assert.Same(t, wrapped, WrapTransport(wrapped), "should not double-wrap a Zen transport")
		})
	}
}

func TestWrapTransport_ReturnsUnwrappedWhenProtectionDisabled(t *testing.T) {
	originalDisabled := zen.IsDisabled()
	defer zen.SetDisabled(originalDisabled)

	zen.SetDisabled(true)

	for _, tc := range []struct {
		name string
		rt   http.RoundTripper
	}{
		{name: "standard transport", rt: &http.Transport{}},
		{name: "custom transport", rt: &forwardingTransport{inner: &mockRoundTripper{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Same(t, tc.rt, WrapTransport(tc.rt), "should leave transports untouched when protection is disabled")
		})
	}
}

func TestWrapTransport_NilTransport_ReturnsNil(t *testing.T) {
	protectCustomTransportTest(t)

	t.Run("protection enabled", func(t *testing.T) {
		assert.Nil(t, WrapTransport(nil), "a nil transport must remain nil")
	})

	t.Run("protection disabled", func(t *testing.T) {
		zen.SetDisabled(true)
		assert.Nil(t, WrapTransport(nil), "a nil transport must remain nil")
	})
}

func TestPortFromURL(t *testing.T) {
	t.Run("returns explicit port", func(t *testing.T) {
		u, _ := url.Parse("http://example.com:8080/path")
		assert.Equal(t, uint32(8080), portFromURL(u))
	})

	t.Run("returns 443 for https", func(t *testing.T) {
		u, _ := url.Parse("https://example.com/path")
		assert.Equal(t, uint32(443), portFromURL(u))
	})

	t.Run("returns 80 for http", func(t *testing.T) {
		u, _ := url.Parse("http://example.com/path")
		assert.Equal(t, uint32(80), portFromURL(u))
	})
}

func TestRecordRedirect(t *testing.T) {
	t.Run("nil reqCtx is a no-op", func(t *testing.T) {
		source, _ := url.Parse("http://example.com")
		recordRedirect(source, "http://other.com", nil)
		// Should not panic
	})

	t.Run("nil source is a no-op", func(t *testing.T) {
		reqCtx := &request.Context{}
		recordRedirect(nil, "http://other.com", reqCtx)
		assert.Empty(t, reqCtx.GetOutgoingRedirects())
	})

	t.Run("invalid location is a no-op", func(t *testing.T) {
		source, _ := url.Parse("http://example.com")
		reqCtx := &request.Context{}
		recordRedirect(source, "://invalid", reqCtx)
		assert.Empty(t, reqCtx.GetOutgoingRedirects())
	})

	t.Run("records absolute redirect", func(t *testing.T) {
		source, _ := url.Parse("http://example.com/path")
		reqCtx := &request.Context{}
		recordRedirect(source, "http://internal.host:8080/other", reqCtx)

		redirects := reqCtx.GetOutgoingRedirects()
		require.Len(t, redirects, 1)
		assert.Equal(t, "example.com", redirects[0].SourceHostname)
		assert.Equal(t, uint32(80), redirects[0].SourcePort)
		assert.Equal(t, "internal.host", redirects[0].DestHostname)
		assert.Equal(t, uint32(8080), redirects[0].DestPort)
	})

	t.Run("resolves relative redirect against source", func(t *testing.T) {
		source, _ := url.Parse("https://example.com/original")
		reqCtx := &request.Context{}
		recordRedirect(source, "/redirected", reqCtx)

		redirects := reqCtx.GetOutgoingRedirects()
		require.Len(t, redirects, 1)
		assert.Equal(t, "example.com", redirects[0].SourceHostname)
		assert.Equal(t, uint32(443), redirects[0].SourcePort)
		assert.Equal(t, "example.com", redirects[0].DestHostname)
		assert.Equal(t, uint32(443), redirects[0].DestPort)
	})
}

func TestRoundTrip_PropagatesInnerError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ts.Close() // close immediately so transport fails

	transport := &ssrfTransport{inner: &http.Transport{}}
	req := httptest.NewRequest("GET", ts.URL, nil)
	resp, err := transport.RoundTrip(req)

	assert.Error(t, err)
	if resp != nil {
		resp.Body.Close()
	}
}

func TestRoundTrip_RecordsRedirect(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://internal.host:9090/target")
		w.WriteHeader(302)
	}))
	defer ts.Close()

	incomingReq := httptest.NewRequest("GET", "/test", nil)
	data := zenhttp.ContextDataFromRequest(incomingReq)
	data.Source = "test"
	data.Route = "/test"
	ctx := request.SetContext(context.TODO(), data)

	transport := &ssrfTransport{inner: &http.Transport{}}
	req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api", nil)
	resp, err := transport.RoundTrip(req)

	assert.NoError(t, err)
	resp.Body.Close()

	reqCtx := request.GetContext(ctx)
	redirects := reqCtx.GetOutgoingRedirects()
	require.Len(t, redirects, 1)
	assert.Equal(t, "internal.host", redirects[0].DestHostname)
	assert.Equal(t, uint32(9090), redirects[0].DestPort)
}

func TestRoundTrip_NonRedirectDoesNotRecord(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer ts.Close()

	incomingReq := httptest.NewRequest("GET", "/test", nil)
	data := zenhttp.ContextDataFromRequest(incomingReq)
	data.Source = "test"
	data.Route = "/test"
	ctx := request.SetContext(context.TODO(), data)

	transport := &ssrfTransport{inner: &http.Transport{}}
	req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api", nil)
	resp, err := transport.RoundTrip(req)

	assert.NoError(t, err)
	resp.Body.Close()

	reqCtx := request.GetContext(ctx)
	assert.Empty(t, reqCtx.GetOutgoingRedirects())
}

func TestIsRedirect(t *testing.T) {
	for status := 100; status <= 599; status++ {
		expected := status == 301 || status == 302 || status == 303 || status == 307 || status == 308
		assert.Equal(t, expected, isRedirect(status), "status %d", status)
	}
}
