//go:build !integration

package gf_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	zengf "github.com/AikidoSec/firewall-go/instrumentation/sources/gogf/gf.v2"
	"github.com/AikidoSec/firewall-go/internal/agent"
	"github.com/AikidoSec/firewall-go/internal/agent/aikido_types"
	"github.com/AikidoSec/firewall-go/internal/agent/config"
	"github.com/AikidoSec/firewall-go/internal/request"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/gogf/gf/v2/util/gmeta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type petController struct{}

func (c *petController) Info(r *ghttp.Request) {}

type shelfController struct{}

func (c *shelfController) Index(r *ghttp.Request)  {}
func (c *shelfController) Browse(r *ghttp.Request) {}

type restController struct{}

func (c *restController) Get(r *ghttp.Request)  {}
func (c *restController) Post(r *ghttp.Request) {}

type metaReq struct {
	gmeta.Meta `path:"/meta/{id}" method:"get"`
}

type metaRes struct{}

func metaHandler(ctx context.Context, req *metaReq) (res *metaRes, err error) {
	return &metaRes{}, nil
}

type createOrderReq struct {
	gmeta.Meta `path:"/orders/create" method:"post"`
	Customer   string `json:"customer"`
}

type createOrderRes struct {
	Receipt string `json:"receipt"`
}

type itemReq struct {
	gmeta.Meta `path:"/items/{sku}" method:"get"`
}

type itemRes struct{}

type orderController struct {
	createdFor string
}

func (c *orderController) Create(ctx context.Context, req *createOrderReq) (res *createOrderRes, err error) {
	c.createdFor = req.Customer
	return &createOrderRes{Receipt: "receipt"}, nil
}

func (c *orderController) Item(ctx context.Context, req *itemReq) (res *itemRes, err error) {
	return &itemRes{}, nil
}

func passThrough(r *ghttp.Request) { r.Middleware.Next() }

func noop(r *ghttp.Request) {}

// serveRoute registers routes on a server with the Zen middleware, serves a single request, and
// returns the route and route params that Zen got to see, and the response status.
func serveRoute(t *testing.T, register func(s *ghttp.Server), req *http.Request) (string, map[string]string, int) {
	t.Helper()

	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	var ctx *request.Context
	s.Use(func(r *ghttp.Request) {
		ctx = request.GetContext(r.Context())
		r.Middleware.Next()
	})

	register(s)
	start(t, s)

	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)

	require.NotNil(t, ctx, "request context should be set")
	return ctx.Route, ctx.RouteParams, w.Code
}

func TestMiddlewareRoutePatterns(t *testing.T) {
	tests := []struct {
		name       string
		register   func(s *ghttp.Server)
		method     string
		target     string
		wantRoute  string
		wantParams map[string]string
	}{
		{
			name:      "static route",
			register:  func(s *ghttp.Server) { s.BindHandler("GET:/users", noop) },
			method:    "GET",
			target:    "/users",
			wantRoute: "/users",
		},
		{
			name:      "root",
			register:  func(s *ghttp.Server) { s.BindHandler("GET:/", noop) },
			method:    "GET",
			target:    "/",
			wantRoute: "/",
		},
		{
			name:       "named parameter",
			register:   func(s *ghttp.Server) { s.BindHandler("GET:/users/:id", noop) },
			method:     "GET",
			target:     "/users/42",
			wantRoute:  "/users/:id",
			wantParams: map[string]string{"id": "42"},
		},
		{
			name:       "multiple named parameters",
			register:   func(s *ghttp.Server) { s.BindHandler("GET:/users/:id/posts/:postid", noop) },
			method:     "GET",
			target:     "/users/42/posts/7",
			wantRoute:  "/users/:id/posts/:postid",
			wantParams: map[string]string{"id": "42", "postid": "7"},
		},
		{
			name:       "braced parameter",
			register:   func(s *ghttp.Server) { s.BindHandler("GET:/users/{id}", noop) },
			method:     "GET",
			target:     "/users/42",
			wantRoute:  "/users/{id}",
			wantParams: map[string]string{"id": "42"},
		},
		{
			name:       "braced parameter before a literal suffix",
			register:   func(s *ghttp.Server) { s.BindHandler("GET:/files/{name}.txt", noop) },
			method:     "GET",
			target:     "/files/report.txt",
			wantRoute:  "/files/{name}.txt",
			wantParams: map[string]string{"name": "report"},
		},
		{
			name:       "multiple braced parameters in one segment",
			register:   func(s *ghttp.Server) { s.BindHandler("GET:/image/{name}.{ext}", noop) },
			method:     "GET",
			target:     "/image/photo.png",
			wantRoute:  "/image/{name}.{ext}",
			wantParams: map[string]string{"name": "photo", "ext": "png"},
		},
		{
			name:       "braced parameters separated by a dash",
			register:   func(s *ghttp.Server) { s.BindHandler("GET:/order/{id}-{item}", noop) },
			method:     "GET",
			target:     "/order/12-widget",
			wantRoute:  "/order/{id}-{item}",
			wantParams: map[string]string{"id": "12", "item": "widget"},
		},
		{
			name:       "named wildcard",
			register:   func(s *ghttp.Server) { s.BindHandler("GET:/assets/*path", noop) },
			method:     "GET",
			target:     "/assets/css/site.css",
			wantRoute:  "/assets/*path",
			wantParams: map[string]string{"path": "css/site.css"},
		},
		{
			name:      "anonymous wildcard",
			register:  func(s *ghttp.Server) { s.BindHandler("GET:/static/*", noop) },
			method:    "GET",
			target:    "/static/css/site.css",
			wantRoute: "/static/*",
		},
		{
			name:       "named parameter followed by wildcard",
			register:   func(s *ghttp.Server) { s.BindHandler("GET:/:version/docs/*page", noop) },
			method:     "GET",
			target:     "/v2/docs/guide/intro",
			wantRoute:  "/:version/docs/*page",
			wantParams: map[string]string{"version": "v2", "page": "guide/intro"},
		},
		{
			name:       "parameter value is url decoded",
			register:   func(s *ghttp.Server) { s.BindHandler("GET:/users/:name", noop) },
			method:     "GET",
			target:     "/users/john%20doe",
			wantRoute:  "/users/:name",
			wantParams: map[string]string{"name": "john doe"},
		},
		{
			name:      "query string is not part of the route",
			register:  func(s *ghttp.Server) { s.BindHandler("GET:/users/:id", noop) },
			method:    "GET",
			target:    "/users/42?sort=asc",
			wantRoute: "/users/:id",
			wantParams: map[string]string{
				"id": "42",
			},
		},
		{
			name:      "trailing slash in the registered pattern",
			register:  func(s *ghttp.Server) { s.BindHandler("GET:/trailing/", noop) },
			method:    "GET",
			target:    "/trailing",
			wantRoute: "/trailing",
		},
		{
			name:      "trailing slash in the request",
			register:  func(s *ghttp.Server) { s.BindHandler("GET:/trailing", noop) },
			method:    "GET",
			target:    "/trailing/",
			wantRoute: "/trailing",
		},
		{
			name:      "method specific route",
			register:  func(s *ghttp.Server) { s.BindHandler("POST:/submit", noop) },
			method:    "POST",
			target:    "/submit",
			wantRoute: "/submit",
		},
		{
			name:      "route without method matches get",
			register:  func(s *ghttp.Server) { s.BindHandler("/any", noop) },
			method:    "GET",
			target:    "/any",
			wantRoute: "/any",
		},
		{
			name:      "route without method matches delete",
			register:  func(s *ghttp.Server) { s.BindHandler("/any/:id", noop) },
			method:    "DELETE",
			target:    "/any/3",
			wantRoute: "/any/:id",
			wantParams: map[string]string{
				"id": "3",
			},
		},
		{
			name:      "route bound to a domain",
			register:  func(s *ghttp.Server) { s.BindHandler("GET:/hosted/:id@example.com", noop) },
			method:    "GET",
			target:    "http://example.com/hosted/5",
			wantRoute: "/hosted/:id",
			wantParams: map[string]string{
				"id": "5",
			},
		},
		{
			name: "static route wins over parameter",
			register: func(s *ghttp.Server) {
				s.BindHandler("GET:/accounts/:id", noop)
				s.BindHandler("GET:/accounts/me", noop)
				s.BindHandler("GET:/accounts/*rest", noop)
			},
			method:    "GET",
			target:    "/accounts/me",
			wantRoute: "/accounts/me",
		},
		{
			name: "parameter wins over wildcard",
			register: func(s *ghttp.Server) {
				s.BindHandler("GET:/accounts/:id", noop)
				s.BindHandler("GET:/accounts/me", noop)
				s.BindHandler("GET:/accounts/*rest", noop)
			},
			method:     "GET",
			target:     "/accounts/7",
			wantRoute:  "/accounts/:id",
			wantParams: map[string]string{"id": "7"},
		},
		{
			name: "wildcard is used when nothing more specific matches",
			register: func(s *ghttp.Server) {
				s.BindHandler("GET:/accounts/:id", noop)
				s.BindHandler("GET:/accounts/me", noop)
				s.BindHandler("GET:/accounts/*rest", noop)
			},
			method:     "GET",
			target:     "/accounts/7/settings",
			wantRoute:  "/accounts/*rest",
			wantParams: map[string]string{"rest": "7/settings"},
		},
		{
			name: "middleware pattern does not replace the route",
			register: func(s *ghttp.Server) {
				s.BindMiddleware("/users/*", func(r *ghttp.Request) { r.Middleware.Next() })
				s.BindHandler("GET:/users/:id", noop)
			},
			method:     "GET",
			target:     "/users/42",
			wantRoute:  "/users/:id",
			wantParams: map[string]string{"id": "42"},
		},
		{
			name: "group prefix",
			register: func(s *ghttp.Server) {
				s.Group("/api", func(group *ghttp.RouterGroup) {
					group.GET("/users/:id", noop)
				})
			},
			method:     "GET",
			target:     "/api/users/42",
			wantRoute:  "/api/users/:id",
			wantParams: map[string]string{"id": "42"},
		},
		{
			name: "group with its own middleware",
			register: func(s *ghttp.Server) {
				s.Group("/secure", func(group *ghttp.RouterGroup) {
					group.Middleware(func(r *ghttp.Request) { r.Middleware.Next() })
					group.ALL("/items/:id", noop)
				})
			},
			method:     "PUT",
			target:     "/secure/items/9",
			wantRoute:  "/secure/items/:id",
			wantParams: map[string]string{"id": "9"},
		},
		{
			name: "object method",
			register: func(s *ghttp.Server) {
				s.BindObject("/pets", &petController{})
			},
			method:    "GET",
			target:    "/pets/info",
			wantRoute: "/pets/info",
		},
		{
			name: "rest object",
			register: func(s *ghttp.Server) {
				s.BindObjectRest("/rest/:id", &restController{})
			},
			method:     "POST",
			target:     "/rest/11",
			wantRoute:  "/rest/:id",
			wantParams: map[string]string{"id": "11"},
		},
		{
			name: "standard route from request meta",
			register: func(s *ghttp.Server) {
				s.Group("/", func(group *ghttp.RouterGroup) {
					group.Bind(metaHandler)
				})
			},
			method:     "GET",
			target:     "/meta/13",
			wantRoute:  "/meta/{id}",
			wantParams: map[string]string{"id": "13"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.target, http.NoBody)

			route, params, status := serveRoute(t, tt.register, req)

			assert.Equal(t, tt.wantRoute, route)
			assert.Equal(t, tt.wantParams, params)
			assert.Equal(t, http.StatusOK, status)
		})
	}
}

func jsonRequest(method, target, body string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestMiddlewareGroupedControllerRoutes(t *testing.T) {
	tests := []struct {
		name       string
		register   func(s *ghttp.Server)
		req        *http.Request
		wantRoute  string
		wantParams map[string]string
	}{
		{
			name: "prefixed group binds a controller with meta path",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.Bind(&orderController{})
				})
			},
			req:       jsonRequest("POST", "/shop/orders/create", `{"customer":"dana"}`),
			wantRoute: "/shop/orders/create",
		},
		{
			name: "prefixed group binds a controller with a path param in meta",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.Bind(&orderController{})
				})
			},
			req:        httptest.NewRequest("GET", "/shop/items/42", http.NoBody),
			wantRoute:  "/shop/items/{sku}",
			wantParams: map[string]string{"sku": "42"},
		},
		{
			name: "group middleware and controller",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.Middleware(passThrough)
					group.Bind(&orderController{})
				})
			},
			req:       jsonRequest("POST", "/shop/orders/create", `{"customer":"dana"}`),
			wantRoute: "/shop/orders/create",
		},
		{
			name: "group with a param in its prefix binds a controller",
			register: func(s *ghttp.Server) {
				s.Group("/orgs/:org", func(group *ghttp.RouterGroup) {
					group.Middleware(passThrough)
					group.Bind(&orderController{})
				})
			},
			req:        httptest.NewRequest("GET", "/orgs/acme/items/42", http.NoBody),
			wantRoute:  "/orgs/:org/items/{sku}",
			wantParams: map[string]string{"org": "acme", "sku": "42"},
		},
		{
			name: "nested group binds a controller",
			register: func(s *ghttp.Server) {
				s.Group("/internal", func(api *ghttp.RouterGroup) {
					api.Middleware(passThrough)
					api.Group("/shop", func(group *ghttp.RouterGroup) {
						group.Bind(&orderController{})
					})
				})
			},
			req:       jsonRequest("POST", "/internal/shop/orders/create", `{"customer":"dana"}`),
			wantRoute: "/internal/shop/orders/create",
		},
		{
			name: "group POST handler",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.POST("/archive/:ref", noop)
				})
			},
			req:        httptest.NewRequest("POST", "/shop/archive/7", http.NoBody),
			wantRoute:  "/shop/archive/:ref",
			wantParams: map[string]string{"ref": "7"},
		},
		{
			name: "group ALL handler",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.ALL("/archive/:ref", noop)
				})
			},
			req:        httptest.NewRequest("DELETE", "/shop/archive/7", http.NoBody),
			wantRoute:  "/shop/archive/:ref",
			wantParams: map[string]string{"ref": "7"},
		},
		{
			name: "group mixing Bind and handlers routes to the handler",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.Middleware(passThrough)
					group.Bind(&orderController{})
					group.GET("/archive/:ref", noop)
				})
			},
			req:        httptest.NewRequest("GET", "/shop/archive/7", http.NoBody),
			wantRoute:  "/shop/archive/:ref",
			wantParams: map[string]string{"ref": "7"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			route, params, status := serveRoute(t, tt.register, tt.req)

			assert.Equal(t, tt.wantRoute, route)
			assert.Equal(t, tt.wantParams, params)
			assert.Equal(t, http.StatusOK, status)
		})
	}
}

func TestMiddlewareGroupedMapAndObjectRoutes(t *testing.T) {
	tests := []struct {
		name       string
		register   func(s *ghttp.Server)
		req        *http.Request
		wantRoute  string
		wantParams map[string]string
	}{
		{
			name: "group Map with a method and a param",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.Map(map[string]any{
						"GET:/stock/:sku": noop,
						"POST:/stock":     noop,
					})
				})
			},
			req:        httptest.NewRequest("GET", "/shop/stock/w-9", http.NoBody),
			wantRoute:  "/shop/stock/:sku",
			wantParams: map[string]string{"sku": "w-9"},
		},
		{
			name: "group Map with a second method",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.Map(map[string]any{
						"GET:/stock/:sku": noop,
						"POST:/stock":     noop,
					})
				})
			},
			req:       httptest.NewRequest("POST", "/shop/stock", http.NoBody),
			wantRoute: "/shop/stock",
		},
		{
			name: "group Map with a braced param",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.Map(map[string]any{"GET:/bins/{bin}": noop})
				})
			},
			req:        httptest.NewRequest("GET", "/shop/bins/b4", http.NoBody),
			wantRoute:  "/shop/bins/{bin}",
			wantParams: map[string]string{"bin": "b4"},
		},
		{
			name: "group Map without a method",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.Map(map[string]any{"/bins/:bin": noop})
				})
			},
			req:        httptest.NewRequest("PUT", "/shop/bins/b4", http.NoBody),
			wantRoute:  "/shop/bins/:bin",
			wantParams: map[string]string{"bin": "b4"},
		},
		{
			name: "group ALLMap",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.ALLMap(map[string]any{"/bins/:bin": noop})
				})
			},
			req:        httptest.NewRequest("PATCH", "/shop/bins/b4", http.NoBody),
			wantRoute:  "/shop/bins/:bin",
			wantParams: map[string]string{"bin": "b4"},
		},
		{
			name: "group Map in a nested group",
			register: func(s *ghttp.Server) {
				s.Group("/internal", func(outer *ghttp.RouterGroup) {
					outer.Group("/orgs/:org", func(group *ghttp.RouterGroup) {
						group.Map(map[string]any{"GET:/stock/:sku": noop})
					})
				})
			},
			req:        httptest.NewRequest("GET", "/internal/orgs/acme/stock/w-9", http.NoBody),
			wantRoute:  "/internal/orgs/:org/stock/:sku",
			wantParams: map[string]string{"org": "acme", "sku": "w-9"},
		},
		{
			name: "group ALL with an object method",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.ALL("/shelf", &shelfController{})
				})
			},
			req:       httptest.NewRequest("GET", "/shop/shelf/browse", http.NoBody),
			wantRoute: "/shop/shelf/browse",
		},
		{
			name: "group ALL with an object index method",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.ALL("/shelf", &shelfController{})
				})
			},
			req:       httptest.NewRequest("GET", "/shop/shelf", http.NoBody),
			wantRoute: "/shop/shelf",
		},
		{
			name: "group ALL with an object and middleware",
			register: func(s *ghttp.Server) {
				s.Group("/orgs/:org", func(group *ghttp.RouterGroup) {
					group.Middleware(passThrough)
					group.ALL("/shelf", &shelfController{})
				})
			},
			req:        httptest.NewRequest("GET", "/orgs/acme/shelf/browse", http.NoBody),
			wantRoute:  "/orgs/:org/shelf/browse",
			wantParams: map[string]string{"org": "acme"},
		},
		{
			name: "group REST",
			register: func(s *ghttp.Server) {
				s.Group("/shop", func(group *ghttp.RouterGroup) {
					group.REST("/parcels/:id", &restController{})
				})
			},
			req:        httptest.NewRequest("POST", "/shop/parcels/11", http.NoBody),
			wantRoute:  "/shop/parcels/:id",
			wantParams: map[string]string{"id": "11"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			route, params, status := serveRoute(t, tt.register, tt.req)

			assert.Equal(t, tt.wantRoute, route)
			assert.Equal(t, tt.wantParams, params)
			assert.Equal(t, http.StatusOK, status)
		})
	}
}

func TestMiddlewareGroupedControllerReceivesRequestBody(t *testing.T) {
	controller := &orderController{}

	_, _, status := serveRoute(t, func(s *ghttp.Server) {
		s.Group("/shop", func(group *ghttp.RouterGroup) {
			group.Middleware(passThrough)
			group.Bind(controller)
		})
	}, jsonRequest("POST", "/shop/orders/create", `{"customer":"dana"}`))

	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "dana", controller.createdFor)
}

func TestMiddlewareRouteFallsBackToPath(t *testing.T) {
	t.Run("no matching route", func(t *testing.T) {
		route, params, status := serveRoute(t, func(s *ghttp.Server) {
			s.BindHandler("GET:/users/:id", noop)
		}, httptest.NewRequest("GET", "/unknown/42", http.NoBody))

		assert.Equal(t, "/unknown/42", route)
		assert.Empty(t, params)
		assert.Equal(t, http.StatusNotFound, status)
	})

	t.Run("method not registered", func(t *testing.T) {
		route, params, status := serveRoute(t, func(s *ghttp.Server) {
			s.BindHandler("GET:/users/:id", noop)
		}, httptest.NewRequest("POST", "/users/42", http.NoBody))

		assert.Equal(t, "/users/42", route)
		assert.Empty(t, params)
		assert.Equal(t, http.StatusNotFound, status)
	})

	t.Run("other domain", func(t *testing.T) {
		route, _, status := serveRoute(t, func(s *ghttp.Server) {
			s.BindHandler("GET:/hosted@example.com", noop)
		}, httptest.NewRequest("GET", "http://other.example.org/hosted", http.NoBody))

		assert.Equal(t, "/hosted", route)
		assert.Equal(t, http.StatusNotFound, status)
	})
}

// GoFrame serves static files before it runs any middleware, so Zen has to protect them some other way.
func TestStaticFilesAreProtected(t *testing.T) {
	block := true
	config.UpdateServiceConfig(&aikido_types.CloudConfigData{Block: &block}, &aikido_types.ListsConfigData{
		BlockedIPAddresses: []aikido_types.IPList{
			{
				Source:      "test",
				Description: "blocked",
				IPs:         []string{"203.0.113.7"},
			},
		},
	})
	t.Cleanup(func() {
		noBlock := false
		config.UpdateServiceConfig(&aikido_types.CloudConfigData{Block: &noBlock}, &aikido_types.ListsConfigData{})
	})

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello"), 0o600))

	s := newServer(t)
	s.SetServerRoot(dir)
	zengf.Instrument(s)
	s.BindHandler("GET:/dynamic", noop)
	start(t, s)

	serve := func(target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", target, http.NoBody)
		r.RemoteAddr = "203.0.113.7:1234"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}

	t.Run("blocked ip on dynamic route", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden, serve("/dynamic").Code)
	})

	t.Run("blocked ip on static file", func(t *testing.T) {
		w := serve("/hello.txt")

		assert.Equal(t, http.StatusForbidden, w.Code)
		assert.NotContains(t, w.Body.String(), "hello")
	})
}

func TestStaticFilesAreReportedOnce(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "page.html"), []byte("hello"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "docs"), 0o750))

	s := newServer(t)
	s.SetServerRoot(dir)
	zengf.Instrument(s)

	var handledRoute string
	s.BindHandler("GET:/docs", func(r *ghttp.Request) {
		handledRoute = request.GetContext(r.Context()).Route
	})
	start(t, s)

	t.Run("static file", func(t *testing.T) {
		agent.Stats().GetAndClear()

		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", "/page.html", http.NoBody))

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "hello", w.Body.String())
		requireRequestCountedOnce(t)
	})

	t.Run("directory with a handler", func(t *testing.T) {
		agent.Stats().GetAndClear()

		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", "/docs", http.NoBody))

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "/docs", handledRoute)
		requireRequestCountedOnce(t)
	})
}

func requireRequestCountedOnce(t *testing.T) {
	t.Helper()

	require.Eventually(t, func() bool {
		return agent.Stats().GetAndClear().Requests.Total == 1
	}, 100*time.Millisecond, 10*time.Millisecond)
	assert.Never(t, func() bool {
		return agent.Stats().GetAndClear().Requests.Total > 0
	}, 100*time.Millisecond, 10*time.Millisecond, "request should only be counted once")
}
