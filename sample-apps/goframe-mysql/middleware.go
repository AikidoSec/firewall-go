package main

import (
	"log"
	"net/http"
	"strconv"

	zenhttp "github.com/AikidoSec/firewall-go/instrumentation/http"
	"github.com/AikidoSec/firewall-go/instrumentation/request"
	"github.com/AikidoSec/firewall-go/zen"
	"github.com/gogf/gf/v2/net/ghttp"
)

// ZenMiddleware sets the Zen request context from GoFrame's matched route,
// applies IP/user blocking and rate limiting, and reports the response status.
func ZenMiddleware(r *ghttp.Request) {
	if !zen.ShouldProtect() {
		zen.WarnIfNotProtected()
		r.Middleware.Next()
		return
	}

	data := zenhttp.ContextDataFromRequest(r.Request)
	data.Source = "goframe"
	if matched := r.GetServeHandler(); matched != nil && matched.Handler.Router != nil {
		data.Route = matched.Handler.Router.Uri
		data.RouteParams = matched.Values
	}
	ip := zenhttp.GetClientIP(r.Request)
	data.RemoteAddress = &ip
	data.Body = zenhttp.TryExtractBody(r.Request)

	ctx := request.SetContext(r.Context(), data)
	r.SetCtx(ctx)

	if res := zenhttp.OnInitRequest(ctx); res != nil {
		r.Response.WriteStatus(res.StatusCode, res.Message)
		return
	}

	if user := r.GetHeader("user"); user != "" {
		if _, err := zen.SetUser(ctx, user, "John Doe"); err != nil {
			log.Println(err)
			r.Response.WriteStatus(http.StatusInternalServerError, err.Error())
			return
		}
	}

	if blockResult := zen.ShouldBlockRequest(ctx); blockResult != nil {
		switch blockResult.Type {
		case "rate-limited":
			message := "You are rate limited by Zen."
			if blockResult.Trigger == "ip" {
				message += " (Your IP: " + *blockResult.IP + ")"
			}
			r.Response.Header().Set("Retry-After", strconv.Itoa(blockResult.RetryAfterSeconds))
			r.Response.WriteStatus(http.StatusTooManyRequests, message)
			return
		case "blocked":
			r.Response.WriteStatus(http.StatusForbidden, "You are blocked by Zen.")
			return
		}
	}

	request.Wrap(ctx, r.Middleware.Next)
	zenhttp.OnPostRequest(ctx, r.Response.Status)
}
