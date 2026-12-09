package main

import (
	"log"
	"net/http"
	"strconv"

	"github.com/AikidoSec/firewall-go/zen"
	"github.com/gogf/gf/v2/net/ghttp"
)

func SetUserMiddleware(r *ghttp.Request) {
	if user := r.GetHeader("user"); user != "" {
		if _, err := zen.SetUser(r.Context(), user, "John Doe"); err != nil {
			log.Println(err)
			r.Response.WriteStatus(http.StatusInternalServerError, err.Error())
			return
		}
	}
	r.Middleware.Next()
}

func RateLimitMiddleware(r *ghttp.Request) {
	blockResult := zen.ShouldBlockRequest(r.Context())

	if blockResult != nil {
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

	r.Middleware.Next()
}
