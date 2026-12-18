package gin

import (
	zenhttp "github.com/AikidoSec/firewall-go/instrumentation/http"
	"github.com/AikidoSec/firewall-go/instrumentation/request"
	"github.com/AikidoSec/firewall-go/zen"
	"github.com/gin-gonic/gin"
)

// GetMiddleware returns middleware that will create contexts of incoming requests. If service is empty then the
// default service name will be used.
func GetMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c == nil {
			return // Don't investigate empty requests.
		}

		if !zen.ShouldProtect() {
			zen.WarnIfNotProtected()
			c.Next()
			return
		}

		ip := c.ClientIP()

		var routeParams map[string]string
		if len(c.Params) > 0 {
			routeParams = make(map[string]string, len(c.Params))

			for _, v := range c.Params {
				routeParams[v.Key] = v.Value
			}
		}

		data := zenhttp.ContextDataFromRequest(c.Request)
		data.Source = "gin"
		data.Route = c.FullPath()
		data.RouteParams = routeParams
		data.RemoteAddress = &ip
		body, size := zenhttp.TryExtractBodyWithSize(c.Request)
		data.Body = body
		data.ContentLength = max(data.ContentLength, size)

		reqCtx := request.SetContext(c.Request.Context(), data)
		c.Request = c.Request.WithContext(reqCtx)

		// Write a response using Gin :
		res := zenhttp.OnInitRequest(reqCtx)
		if res != nil {
			c.String(res.StatusCode, res.Message)
			c.Abort()
			return
		}

		if !c.Writer.Written() && zenhttp.TrySidequest(c.Writer, c.Request, ip) {
			c.Writer.WriteHeaderNow()
			c.Abort()
			return
		}

		// Run post request in defer to still trigger it on panics
		// It may not run depending where the recovery middleware sits in the middleware chain
		defer func() {
			statusCode := c.Writer.Status()
			zenhttp.OnPostRequest(c, statusCode) // Run post-request logic (should discover route, api spec,...)
		}()

		request.Wrap(reqCtx, func() {
			c.Next()
		})
	}
}
