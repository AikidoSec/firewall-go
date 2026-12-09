package gf

import (
	"sync"

	zenhttp "github.com/AikidoSec/firewall-go/instrumentation/http"
	"github.com/AikidoSec/firewall-go/instrumentation/request"
	"github.com/AikidoSec/firewall-go/zen"
	"github.com/gogf/gf/v2/net/ghttp"
)

var instrumented sync.Map

// Instrument registers the Zen middleware on the server, once per server, and returns it.
// It is part of the automatic instrumentation of ghttp.GetServer, which returns the same
// server on every call for a given name.
func Instrument(s *ghttp.Server) *ghttp.Server {
	if s == nil {
		return s
	}
	if _, loaded := instrumented.LoadOrStore(s, struct{}{}); !loaded {
		s.Use(GetMiddleware())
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

		ip := zenhttp.GetClientIP(r.Request)

		data := zenhttp.ContextDataFromRequest(r.Request)
		data.Source = "goframe"
		data.Route, data.RouteParams = matchedRoute(r)
		data.RemoteAddress = &ip
		data.Body = zenhttp.TryExtractBody(r.Request)

		reqCtx := request.SetContext(r.Context(), data)
		r.SetCtx(reqCtx)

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
