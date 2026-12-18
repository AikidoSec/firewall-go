package chi

import (
	"net/http"

	zenhttp "github.com/AikidoSec/firewall-go/instrumentation/http"
	"github.com/AikidoSec/firewall-go/instrumentation/request"
	"github.com/AikidoSec/firewall-go/zen"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// GetMiddleware returns middleware that will create contexts of incoming requests.
//
//nolint:gocognit // Existing complexity.
func GetMiddleware() func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !zen.ShouldProtect() {
				zen.WarnIfNotProtected()
				next.ServeHTTP(w, r)
				return
			}

			if r == nil {
				next.ServeHTTP(w, r)
				return
			}

			// If a context is already set, then middleware has already run
			if request.HasContext(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}

			ip := zenhttp.GetClientIP(r)

			routeCtx := chi.RouteContext(r.Context())
			var route string
			var routeParams map[string]string

			if routeCtx != nil {
				var urlParams chi.RouteParams
				route, urlParams = getRoutePattern(r)
				if len(urlParams.Keys) > 0 {
					routeParams = make(map[string]string, len(urlParams.Keys))
					for i, key := range urlParams.Keys {
						if i < len(urlParams.Values) {
							routeParams[key] = urlParams.Values[i]
						}
					}
				}
			}

			data := zenhttp.ContextDataFromRequest(r)
			data.Source = "chi"
			data.Route = route
			data.RouteParams = routeParams
			data.RemoteAddress = &ip
			body, size := zenhttp.TryExtractBodyWithSize(r)
			data.Body = body
			data.ContentLength = max(data.ContentLength, size)

			reqCtx := request.SetContext(r.Context(), data)

			wrappedR := r.WithContext(reqCtx)

			res := zenhttp.OnInitRequest(reqCtx)
			if res != nil {
				w.WriteHeader(res.StatusCode)
				_, _ = w.Write([]byte(res.Message))
				return
			}

			if zenhttp.TrySidequest(w, wrappedR, ip) {
				return
			}

			// Wrap the ResponseWriter to capture the status code
			recorder := middleware.NewWrapResponseWriter(w, r.ProtoMajor)

			request.Wrap(reqCtx, func() {
				next.ServeHTTP(recorder, wrappedR)
			})

			zenhttp.OnPostRequest(reqCtx, recorder.Status())
		})
	}
}

func getRoutePattern(r *http.Request) (string, chi.RouteParams) {
	rctx := chi.RouteContext(r.Context())
	if pattern := rctx.RoutePattern(); pattern != "" {
		// Pattern is already available
		return pattern, rctx.URLParams
	}

	routePath := r.URL.Path
	if r.URL.RawPath != "" {
		routePath = r.URL.RawPath
	}

	tctx := chi.NewRouteContext()
	if !rctx.Routes.Match(tctx, r.Method, routePath) {
		// No matching pattern, so just return the request path.
		// Depending on your use case, it might make sense to
		// return an empty string or error here instead
		return routePath, rctx.URLParams
	}

	// tctx has the updated pattern, since Match mutates it
	return tctx.RoutePattern(), tctx.URLParams
}
