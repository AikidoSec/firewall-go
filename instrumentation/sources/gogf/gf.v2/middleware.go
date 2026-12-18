package gf

import (
	"context"
	"sync"

	zenhttp "github.com/AikidoSec/firewall-go/instrumentation/http"
	"github.com/AikidoSec/firewall-go/instrumentation/request"
	"github.com/AikidoSec/firewall-go/zen"
	"github.com/gogf/gf/v2/net/ghttp"
)

var instrumented sync.Map

type staticFileRequestKey struct{}

// Instrument registers the Zen middleware on the server, once per server, and returns it.
// It is part of the automatic instrumentation of ghttp.GetServer, which returns the same
// server on every call for a given name.
func Instrument(s *ghttp.Server) *ghttp.Server {
	if s == nil {
		return s
	}
	if _, loaded := instrumented.LoadOrStore(s, struct{}{}); !loaded {
		s.Use(GetMiddleware())

		// GoFrame serves static files before it runs any middleware, but it does run hooks.
		s.BindHookHandler("/*", ghttp.HookBeforeServe, beforeStaticFile)
		s.BindHookHandler("/*", ghttp.HookAfterOutput, afterStaticFile)
	}
	return s
}

// GetMiddleware returns middleware that will create contexts of incoming requests.
func GetMiddleware() ghttp.HandlerFunc {
	return func(r *ghttp.Request) {
		if r == nil || r.Request == nil {
			return
		}

		if !zen.ShouldProtect() {
			zen.WarnIfNotProtected()
			r.Middleware.Next()
			return
		}

		// If a context is already set, then middleware has already run
		if request.HasContext(r.Context()) {
			r.Middleware.Next()
			return
		}

		reqCtx, ip := setContext(r)

		// Write a possible response (i.e. geo-blocking, bot blocking)
		if res := zenhttp.OnInitRequest(reqCtx); res != nil {
			r.Response.WriteStatus(res.StatusCode, res.Message)
			return
		}

		if zenhttp.TrySidequest(r.Response.BufferWriter, r.Request, ip) {
			return
		}

		request.Wrap(reqCtx, r.Middleware.Next)

		zenhttp.OnPostRequest(reqCtx, r.Response.Status)
	}
}

func setContext(r *ghttp.Request) (context.Context, string) {
	ip := zenhttp.GetClientIP(r.Request)

	data := zenhttp.ContextDataFromRequest(r.Request)
	data.Source = "goframe"
	data.Route, data.RouteParams = matchedRoute(r)
	data.RemoteAddress = &ip
	body, size := zenhttp.TryExtractBodyWithSize(r.Request)
	data.Body = body
	data.ContentLength = max(data.ContentLength, size)

	reqCtx := request.SetContext(r.Context(), data)
	r.SetCtx(reqCtx)

	return reqCtx, ip
}

// servedAsStaticFile returns whether GoFrame serves the request straight from disk, in which
// case no middleware runs.
func servedAsStaticFile(r *ghttp.Request) bool {
	if r.StaticFile == nil {
		return false
	}
	// A directory is only served if there is no handler for it.
	return !r.StaticFile.IsDir || r.GetServeHandler() == nil
}

// beforeStaticFile does what the middleware does before the request is served, for static files.
func beforeStaticFile(r *ghttp.Request) {
	if !zen.ShouldProtect() || !servedAsStaticFile(r) || request.HasContext(r.Context()) {
		return
	}

	reqCtx, ip := setContext(r)
	r.SetCtxVar(staticFileRequestKey{}, true)

	if res := zenhttp.OnInitRequest(reqCtx); res != nil {
		r.Response.WriteStatus(res.StatusCode, res.Message)
		r.ExitAll()
		return
	}

	if zenhttp.TrySidequest(r.Response.BufferWriter, r.Request, ip) {
		r.ExitAll()
	}
}

// afterStaticFile does what the middleware does after the request is served, for static files.
func afterStaticFile(r *ghttp.Request) {
	if r.GetCtxVar(staticFileRequestKey{}).Bool() {
		zenhttp.OnPostRequest(r.Context(), r.Response.Status)
	}
}

// matchedRoute returns the pattern the request was routed to, as it was registered, together
// with the values GoFrame captured for its parameters. GoFrame has already done the routing
// when global middleware runs, so none of its pattern syntax needs to be parsed here.
// The route is empty if no handler matched, in which case the request path is used.
func matchedRoute(r *ghttp.Request) (string, map[string]string) {
	matched := r.GetServeHandler()
	if matched == nil || matched.Handler == nil || matched.Handler.Router == nil {
		return "", nil
	}

	var params map[string]string
	if len(matched.Values) > 0 {
		params = matched.Values
	}
	return matched.Handler.Router.Uri, params
}
