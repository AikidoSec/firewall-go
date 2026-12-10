# GoFrame Web Framework

Zen supports GoFrame v2 (`github.com/gogf/gf/v2`).

## Installation

Follow the [installation instructions](../README.md#installation) and select `goframe/v2` when running `zen-go init`. Call `zen.Protect()` at startup and build with `go tool zen-go go build`.

Keep your existing server setup. Zen automatically adds its request middleware whether you use `g.Server()` or `ghttp.GetServer()`.

## Setting a user

To enable user-based rate limiting, user blocking, and attribution of security events, call `zen.SetUser(r.Context(), id, name)` from your authentication middleware. Use the ID and name of the authenticated user; both must be non-empty. Call it before `zen.ShouldBlockRequest()` and handle any error it returns.

## Middleware

To enforce rate limits and user blocks, add middleware that calls `zen.ShouldBlockRequest()`. If you use user-based rules, register it after your authentication middleware so the user is already set on the request.

```go
import (
	"net/http"
	"strconv"

	"github.com/AikidoSec/firewall-go/zen"
	"github.com/gogf/gf/v2/net/ghttp"
)

// In your server setup, after registering authentication middleware:
// s.Use(AikidoMiddleware)

func AikidoMiddleware(r *ghttp.Request) {
	if result := zen.ShouldBlockRequest(r.Context()); result != nil {
		switch result.Type {
		case "rate-limited":
			r.Response.Header().Set("Retry-After", strconv.Itoa(result.RetryAfterSeconds))
			r.Response.WriteStatus(http.StatusTooManyRequests, "You are rate limited by Zen.")
			return
		case "blocked":
			r.Response.WriteStatus(http.StatusForbidden, "You are blocked by Zen.")
			return
		}
	}

	r.Middleware.Next()
}
```

GoFrame serves static files directly from disk before running middleware. Zen registers hooks for those requests, but the custom rate-limiting and user-blocking middleware above does not run for them.

## Proxy settings

Zen uses the same [client IP settings as `net/http`](./net-http.md#proxy-settings). It trusts `X-Forwarded-For` by default; set `AIKIDO_TRUST_PROXY=false` if your app is directly exposed. If you use a reverse proxy, configure it to overwrite the client IP header Zen reads. Set `AIKIDO_CLIENT_IP_HEADER` if your proxy uses a different header.

For a complete example, see the [GoFrame with MySQL sample app](../sample-apps/goframe-mysql/).
