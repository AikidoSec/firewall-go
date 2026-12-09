//go:build integration

package http_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"testing"
	"time"

	_ "github.com/AikidoSec/firewall-go/instrumentation"
	"github.com/AikidoSec/firewall-go/internal/agent/config"
	"github.com/AikidoSec/firewall-go/zen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Reproduces the race seen in TestServeMuxSidequestBeforeHandler: a request
// starts dialing on a transport while protection is still off (as Zen's own
// startup requests do), then the first protected request on the same transport
// turns on SSRF protection for it. Only fails when run with -race.
func TestTransport_ProtectionEnabledDuringUnprotectedDial(t *testing.T) {
	require.NoError(t, zen.Protect())
	originalDisabled := zen.IsDisabled()
	t.Cleanup(func() { zen.SetDisabled(originalDisabled) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	tr := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	zen.SetDisabled(true)

	// GetConn fires on the requesting goroutine before net/http starts its dial
	// goroutine. That dial goroutine never synchronizes with this test, like the
	// cloud start-event goroutine in the original race.
	gotConn := make(chan struct{})
	trace := &httptrace.ClientTrace{GetConn: func(string) { close(gotConn) }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		done <- err
	}()

	select {
	case <-gotConn:
	case <-time.After(5 * time.Second):
		t.Fatal("unprotected request did not reach the transport")
	}

	zen.SetDisabled(false)
	require.True(t, zen.ShouldProtect())

	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.NoError(t, <-done)
}

// Models SDK wrappers such as oauth2.Transport that call an *http.Transport directly.
type headerTransport struct {
	inner http.RoundTripper
}

func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("X-Wrapped", "1")
	return t.inner.RoundTrip(req)
}

// fetchVia makes an outbound request to the user-supplied url, or to
// fallbackURL when none is given, so the same route can check both blocking
// and the no-user-input control case.
func fetchVia(roundTrip func(*http.Request) (*http.Response, error), fallbackURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		if target == "" {
			target = fallbackURL
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := roundTrip(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}
}

func reverseProxyVia(tr http.RoundTripper, fallbackURL string) http.Handler {
	return &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			target := pr.In.URL.Query().Get("url")
			if target == "" {
				target = fallbackURL
			}
			u, err := url.Parse(target)
			if err != nil {
				return
			}
			pr.Out.URL = u
			pr.Out.Host = u.Host
		},
	}
}

func assertInternalAllowed(t *testing.T, inboundURL string) {
	t.Helper()
	resp, err := http.Get(inboundURL + "/fetch")
	require.NoError(t, err)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "got body %q", body)
	assert.Equal(t, "internal-ok", string(body))
}

// Every way an *http.Transport can carry a request built from user input
// should get the dial-time SSRF check.
func TestSSRFTransportScenarios(t *testing.T) {
	require.NoError(t, zen.Protect())
	require.True(t, zen.ShouldProtect())
	originalBlocking := config.IsBlockingEnabled()
	t.Cleanup(func() { config.SetBlocking(originalBlocking) })
	config.SetBlocking(true)

	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("internal-ok"))
	}))
	t.Cleanup(internal.Close)
	targetURL := internal.URL + "/"

	for _, tc := range []struct {
		name    string
		handler func(t *testing.T) http.Handler
	}{
		{
			name: "http.Client with *http.Transport",
			handler: func(*testing.T) http.Handler {
				return fetchVia((&http.Client{Transport: &http.Transport{}}).Do, targetURL)
			},
		},
		{
			name: "http.Client with DefaultTransport",
			handler: func(*testing.T) http.Handler {
				return fetchVia((&http.Client{}).Do, targetURL)
			},
		},
		{
			name: "http.Client with *http.Transport first used while unprotected",
			handler: func(t *testing.T) http.Handler {
				// Warm up against another server so the SSRF request can't reuse this connection.
				other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
				t.Cleanup(other.Close)
				tr := &http.Transport{}
				client := &http.Client{Transport: tr}
				zen.SetDisabled(true)
				resp, err := client.Get(other.URL)
				zen.SetDisabled(false)
				require.NoError(t, err)
				resp.Body.Close()
				require.True(t, zen.ShouldProtect())
				return fetchVia(client.Do, targetURL)
			},
		},
		{
			name: "http.Client with custom RoundTripper wrapping *http.Transport",
			handler: func(*testing.T) http.Handler {
				return fetchVia((&http.Client{Transport: &headerTransport{inner: &http.Transport{}}}).Do, targetURL)
			},
		},
		{
			name: "direct Transport.RoundTrip",
			handler: func(*testing.T) http.Handler {
				return fetchVia((&http.Transport{}).RoundTrip, targetURL)
			},
		},
		{
			name: "httputil.ReverseProxy with *http.Transport",
			handler: func(*testing.T) http.Handler {
				return reverseProxyVia(&http.Transport{}, targetURL)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.Handle("GET /fetch", tc.handler(t))
			inbound := httptest.NewServer(mux)
			t.Cleanup(inbound.Close)

			t.Run("blocks user-supplied private URL", func(t *testing.T) {
				assertSSRFBlocked(t, inbound.URL, "/fetch", targetURL)
			})
			t.Run("allows private URL not from user input", func(t *testing.T) {
				assertInternalAllowed(t, inbound.URL)
			})
		})
	}
}
