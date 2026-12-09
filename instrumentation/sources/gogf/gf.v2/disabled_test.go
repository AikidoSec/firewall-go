//go:build !integration

package gf_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	zengf "github.com/AikidoSec/firewall-go/instrumentation/sources/gogf/gf.v2"
	"github.com/AikidoSec/firewall-go/internal/agent/config"
	"github.com/AikidoSec/firewall-go/internal/request"
	"github.com/AikidoSec/firewall-go/zen"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/stretchr/testify/require"
)

func TestMiddleware_Disabled(t *testing.T) {
	originalDisabled := zen.IsDisabled()
	defer zen.SetDisabled(originalDisabled)

	zen.SetDisabled(true)

	require.True(t, zen.IsDisabled())

	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	handlerCalled := false
	s.BindHandler("GET:/test", func(r *ghttp.Request) {
		handlerCalled = true

		reqCtx := request.GetContext(r.Context())
		require.Nil(t, reqCtx, "Request context should not be created when zen is disabled")

		r.Response.Write("ok")
	})
	start(t, s)

	req := httptest.NewRequest("GET", "/test", nil)
	w := httptest.NewRecorder()

	s.ServeHTTP(w, req)

	require.True(t, handlerCalled)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "ok", w.Body.String())
}

func TestMiddleware_NotLoaded(t *testing.T) {
	originalDisabled := zen.IsDisabled()
	originalLoaded := config.IsZenLoaded()
	defer func() {
		zen.SetDisabled(originalDisabled)
		config.SetZenLoaded(originalLoaded)
	}()

	zen.SetDisabled(false)
	config.SetZenLoaded(false)

	require.False(t, zen.IsDisabled())
	require.False(t, zen.ShouldProtect())

	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	handlerCalled := false
	s.BindHandler("GET:/test", func(r *ghttp.Request) {
		handlerCalled = true

		reqCtx := request.GetContext(r.Context())
		require.Nil(t, reqCtx, "Request context should not be created when zen is not loaded")

		r.Response.Write("ok")
	})
	start(t, s)

	req := httptest.NewRequest("GET", "/test", nil)
	w := httptest.NewRecorder()

	s.ServeHTTP(w, req)

	require.True(t, handlerCalled)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "ok", w.Body.String())
}
