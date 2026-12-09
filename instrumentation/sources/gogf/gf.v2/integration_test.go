//go:build integration

package gf_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	_ "github.com/AikidoSec/firewall-go/instrumentation"
	"github.com/AikidoSec/firewall-go/internal/agent"
	"github.com/AikidoSec/firewall-go/internal/request"
	"github.com/AikidoSec/firewall-go/zen"
	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetServerIsAutomaticallyInstrumented(t *testing.T) {
	require.NoError(t, zen.Protect())

	s := newServer(t)

	calls := 0
	s.BindHandler("GET:/route", func(r *ghttp.Request) {
		calls++
		ctx := request.GetContext(r.Context())
		require.NotNil(t, ctx, "request context should be set")

		assert.Equal(t, "goframe", ctx.Source)
		assert.Equal(t, map[string][]string{
			"query": {"value"},
		}, ctx.Query)
	})
	start(t, s)

	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/route?query=value", http.NoBody))

	assert.Equal(t, 1, calls)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestGServerIsAutomaticallyInstrumented(t *testing.T) {
	require.NoError(t, zen.Protect())

	// g.Server is the recommended way to create servers
	s := configure(g.Server(uniqueName(t)))

	calls := 0
	s.BindHandler("GET:/route", func(r *ghttp.Request) {
		calls++
		ctx := request.GetContext(r.Context())
		require.NotNil(t, ctx, "request context should be set")

		assert.Equal(t, "goframe", ctx.Source)
		assert.Equal(t, map[string][]string{
			"query": {"value"},
		}, ctx.Query)
	})
	start(t, s)

	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/route?query=value", http.NoBody))

	assert.Equal(t, 1, calls)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestGetServerIsInstrumentedExactlyOnce(t *testing.T) {
	// Servers are cached by name, so every call to GetServer or g.Server returns the same
	// server. This guards against the zen middleware being registered once per call.
	require.NoError(t, zen.Protect())

	name := uniqueName(t)
	s := ghttp.GetServer(name)
	registered := lastMiddleware(s)
	require.NotNil(t, registered)
	require.Contains(t, registered.Name, "GetMiddleware", "the zen middleware should be registered")

	assert.Same(t, s, ghttp.GetServer(name))
	assert.Same(t, s, ghttp.GetServer(name))
	assert.Equal(t, registered.Id, lastMiddleware(s).Id, "repeated GetServer calls should not register the middleware again")

	gname := uniqueName(t)
	gs := g.Server(gname)
	registered = lastMiddleware(gs)
	require.NotNil(t, registered)
	require.Contains(t, registered.Name, "GetMiddleware", "the zen middleware should be registered")

	assert.Same(t, gs, g.Server(gname))
	assert.Same(t, gs, ghttp.GetServer(gname))
	assert.Equal(t, registered.Id, lastMiddleware(gs).Id, "repeated calls should not register the middleware again")
}

// GoFrame serves through its own router rather than http.ServeMux, so only the
// GoFrame source should handle a request, even over a real net/http server.
func TestRequestIsInstrumentedOnce(t *testing.T) {
	require.NoError(t, zen.Protect())

	s := configure(g.Server(uniqueName(t)))

	var sources []string
	s.BindHandler("GET:/route", func(r *ghttp.Request) {
		if ctx := request.GetContext(r.Context()); ctx != nil {
			sources = append(sources, ctx.Source)
		}
		r.Response.Write("ok")
	})
	start(t, s)

	agent.Stats().GetAndClear()

	resp, err := http.Get("http://127.0.0.1:" + strconv.Itoa(s.GetListenedPort()) + "/route")
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "ok", string(body))

	assert.Equal(t, []string{"goframe"}, sources)

	require.Eventually(t, func() bool {
		return agent.Stats().GetAndClear().Requests.Total == 1
	}, time.Second, 10*time.Millisecond)
	assert.Never(t, func() bool {
		return agent.Stats().GetAndClear().Requests.Total > 0
	}, 200*time.Millisecond, 10*time.Millisecond, "request should only be counted once")
}
