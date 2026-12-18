package echo

import (
	"errors"

	"github.com/AikidoSec/firewall-go/instrumentation/http"
	"github.com/AikidoSec/firewall-go/instrumentation/request"
	"github.com/AikidoSec/firewall-go/zen"
	"github.com/labstack/echo/v5"
)

// GetMiddleware returns middleware that will create contexts of incoming requests. If service is empty then the
// default service name will be used.
//
//nolint:gocognit // Existing complexity.
func GetMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			if !zen.ShouldProtect() {
				return next(c)
			}

			httpRequest := c.Request()
			if httpRequest == nil {
				return next(c)
			}

			ip := c.RealIP()

			var routeParams map[string]string
			if len(c.PathValues()) > 0 {
				routeParams = make(map[string]string, len(c.PathValues()))

				for _, pv := range c.PathValues() {
					routeParams[pv.Name] = pv.Value
				}
			}

			data := http.ContextDataFromRequest(httpRequest)
			data.Source = "echo"
			data.Route = c.Path()
			data.RouteParams = routeParams
			data.RemoteAddress = &ip
			body, size := http.TryExtractBodyWithSize(httpRequest)
			data.Body = body
			data.ContentLength = max(data.ContentLength, size)

			reqCtx := request.SetContext(httpRequest.Context(), data)
			c.SetRequest(httpRequest.WithContext(reqCtx))

			// Write a possible response (i.e. geo-blocking bot blocking)
			res := http.OnInitRequest(c.Request().Context())
			if res != nil {
				return c.String(res.StatusCode, res.Message)
			}
			writer := c.Response()
			response, unwrapErr := echo.UnwrapResponse(writer)
			canTrySidequest := unwrapErr != nil || !response.Committed
			if canTrySidequest && http.TrySidequest(writer, c.Request(), ip) {
				return nil
			}

			var err error
			request.Wrap(reqCtx, func() {
				err = next(c)
			})

			// Report after call with status code :
			var status int
			if response, unwrapErr := echo.UnwrapResponse(c.Response()); unwrapErr == nil {
				status = response.Status
			}

			httpErr := new(echo.HTTPError)
			if errors.As(err, &httpErr) {
				status = httpErr.Code
			}
			http.OnPostRequest(c.Request().Context(), status) // Run post-request logic (should discover route, api spec,...)

			return err
		}
	}
}
