//go:build !integration

package gf_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	zengf "github.com/AikidoSec/firewall-go/instrumentation/sources/gogf/gf.v2"
	zennethttp "github.com/AikidoSec/firewall-go/instrumentation/sources/net/http"
	"github.com/AikidoSec/firewall-go/internal/agent"
	"github.com/AikidoSec/firewall-go/internal/agent/aikido_types"
	"github.com/AikidoSec/firewall-go/internal/agent/config"
	"github.com/AikidoSec/firewall-go/internal/request"
	"github.com/AikidoSec/firewall-go/internal/testutil"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	testutil.RegisterGLSFallback()

	original := config.IsZenLoaded()
	config.SetZenLoaded(true)

	code := m.Run()

	config.SetZenLoaded(original)
	os.Exit(code)
}

func TestSidequest(t *testing.T) {
	testutil.TestSidequestMiddleware(t, func(app http.Handler) http.Handler {
		s := newServer(t)
		s.Use(zengf.GetMiddleware())
		// Exercise a miss through a second HTTP source on the same request.
		nested := zennethttp.WrapHandler(app)
		for _, path := range []string{"/decoy", "/miss", "/form", "/blocked"} {
			s.BindHandler("POST:"+path, func(r *ghttp.Request) { nested.ServeHTTP(r.Response.BufferWriter, r.Request) })
		}
		return start(t, s)
	})
}

func TestMiddlewareAddsContext(t *testing.T) {
	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	called := false
	s.BindHandler("GET:/route/:id", func(r *ghttp.Request) {
		called = true
		ctx := request.GetContext(r.Context())
		require.NotNil(t, ctx, "request context should be set")

		assert.Equal(t, "goframe", ctx.Source)
		assert.Equal(t, "GET", ctx.Method)
		assert.Equal(t, "/route/foo", ctx.Path)
		assert.Equal(t, "/route/:id", ctx.Route)
		assert.Equal(t, map[string][]string{
			"query": {"value"},
		}, ctx.Query)
		assert.Equal(t, map[string]string{
			"id": "foo",
		}, ctx.RouteParams)
	})
	start(t, s)

	r := httptest.NewRequest("GET", "/route/foo?query=value", http.NoBody)
	w := httptest.NewRecorder()

	s.ServeHTTP(w, r)

	require.True(t, called)
}

func TestMiddlewareSetsIPInContext(t *testing.T) {
	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	called := false
	s.BindHandler("GET:/route", func(r *ghttp.Request) {
		called = true
		ctx := request.GetContext(r.Context())
		require.NotNil(t, ctx, "request context should be set")

		assert.Equal(t, "192.168.1.1", ctx.GetIP())
	})
	start(t, s)

	r := httptest.NewRequest("GET", "/route", http.NoBody)
	r.RemoteAddr = "192.168.1.1:1234"
	w := httptest.NewRecorder()

	s.ServeHTTP(w, r)

	require.True(t, called)
}

func TestMiddlewareGLSFallback(t *testing.T) {
	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	called := false
	s.BindHandler("GET:/route", func(r *ghttp.Request) {
		called = true
		// Test that we can get context using context.Background() (should fallback to GLS)
		ctx := request.GetContext(context.Background())
		require.NotNil(t, ctx, "request context should be set via GLS fallback")

		assert.Equal(t, "goframe", ctx.Source)
		assert.Equal(t, "/route", ctx.Route)
	})
	start(t, s)

	r := httptest.NewRequest("GET", "/route", http.NoBody)
	w := httptest.NewRecorder()

	s.ServeHTTP(w, r)

	require.True(t, called)
}

func TestMiddlewareBlockingRequests(t *testing.T) {
	block := true
	config.UpdateServiceConfig(&aikido_types.CloudConfigData{
		Block: &block,
		Endpoints: []aikido_types.Endpoint{
			{
				Method:             "GET",
				Route:              "/admin",
				AllowedIPAddresses: []string{"192.168.0.1"},
			},
		},
	}, &aikido_types.ListsConfigData{
		AllowedIPAddresses: []aikido_types.IPList{
			{
				Source:      "test-allowed",
				Description: "Test allowed IPs",
				IPs:         []string{"8.8.8.0/24"},
			},
		},
		BlockedIPAddresses: []aikido_types.IPList{
			{
				Source:      "test",
				Description: "localhost",
				IPs:         []string{"127.0.0.1"},
			},
		},
		BlockedUserAgents: "bot.*",
	})
	t.Cleanup(func() {
		noBlock := false
		config.UpdateServiceConfig(&aikido_types.CloudConfigData{Block: &noBlock}, &aikido_types.ListsConfigData{})
	})

	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	s.BindHandler("GET:/route", func(r *ghttp.Request) {
		t.Error("request should have been blocked")
	})

	s.BindHandler("GET:/allowed-route", func(r *ghttp.Request) {})

	s.BindHandler("GET:/admin", func(r *ghttp.Request) {})
	start(t, s)

	t.Run("blocked ip", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/route", http.NoBody)
		r.RemoteAddr = "127.0.0.1:1234"
		w := httptest.NewRecorder()

		s.ServeHTTP(w, r)

		resp := w.Result()
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("blocked user agent", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/route", http.NoBody)
		r.RemoteAddr = "8.8.8.100:1234"
		r.Header.Set("User-Agent", "bot-test")
		w := httptest.NewRecorder()

		s.ServeHTTP(w, r)

		resp := w.Result()
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("block route with unapproved ip", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/admin", http.NoBody)
		r.RemoteAddr = "192.168.1.1:1234"
		w := httptest.NewRecorder()

		s.ServeHTTP(w, r)

		resp := w.Result()
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("allow route with approved ip", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/admin", http.NoBody)
		r.RemoteAddr = "192.168.0.1:4321"
		w := httptest.NewRecorder()

		s.ServeHTTP(w, r)

		resp := w.Result()
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("blocked by global allow list", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/route", nil)
		r.RemoteAddr = "203.0.114.1:1234"
		w := httptest.NewRecorder()

		s.ServeHTTP(w, r)

		resp := w.Result()
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("allowed by global allow list", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/allowed-route", nil)
		r.RemoteAddr = "8.8.8.100:1234"
		w := httptest.NewRecorder()

		s.ServeHTTP(w, r)

		resp := w.Result()
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})
}

func BenchmarkMiddleware(b *testing.B) {
	run := func(b *testing.B, middleware bool, method string, newRequest func() *http.Request) {
		s := newServer(b)
		if middleware {
			s.Use(zengf.GetMiddleware())
		}
		s.BindHandler(method+":/route", func(r *ghttp.Request) {})
		start(b, s)

		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				s.ServeHTTP(httptest.NewRecorder(), newRequest())
			}
		})
	}

	b.Run("simple", func(b *testing.B) {
		newRequest := func() *http.Request {
			r := httptest.NewRequest("GET", "/route", http.NoBody)
			addBrowserHeaders(r)
			return r
		}

		b.Run("plain", func(b *testing.B) { run(b, false, "GET", newRequest) })
		b.Run("zen", func(b *testing.B) { run(b, true, "GET", newRequest) })
	})

	b.Run("json-body", func(b *testing.B) {
		const body = `{"username":"bob","email":"bob@example.com"}`
		newRequest := func() *http.Request {
			r := httptest.NewRequest("POST", "/route", strings.NewReader(body))
			addBrowserHeaders(r)
			r.Header.Set("Content-Type", "application/json")
			return r
		}

		b.Run("plain", func(b *testing.B) { run(b, false, "POST", newRequest) })
		b.Run("zen", func(b *testing.B) { run(b, true, "POST", newRequest) })
	})

	b.Run("form-body", func(b *testing.B) {
		const body = "username=bob&password=secret"
		newRequest := func() *http.Request {
			r := httptest.NewRequest("POST", "/route", strings.NewReader(body))
			addBrowserHeaders(r)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return r
		}

		b.Run("plain", func(b *testing.B) { run(b, false, "POST", newRequest) })
		b.Run("zen", func(b *testing.B) { run(b, true, "POST", newRequest) })
	})

	b.Run("ip-list", func(b *testing.B) {
		newRequest := func() *http.Request {
			r := httptest.NewRequest("GET", "/route", http.NoBody)
			addBrowserHeaders(r)
			r.RemoteAddr = "192.168.1.1:1234"
			return r
		}

		b.Run("plain", func(b *testing.B) { run(b, false, "GET", newRequest) })

		b.Run("zen", func(b *testing.B) {
			block := true
			config.UpdateServiceConfig(&aikido_types.CloudConfigData{
				Block: &block,
			}, &aikido_types.ListsConfigData{
				BlockedIPAddresses: []aikido_types.IPList{
					{
						Source:      "benchmark",
						Description: "benchmark blocked IPs",
						IPs:         generateIPs(10_000),
					},
				},
			})
			b.Cleanup(func() {
				noBlock := false
				config.UpdateServiceConfig(&aikido_types.CloudConfigData{
					Block: &noBlock,
				}, &aikido_types.ListsConfigData{})
			})

			run(b, true, "GET", newRequest)
		})
	})
}

func TestMiddlewarePreservesBodyForJSON(t *testing.T) {
	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	var bodyReadInHandler string
	s.BindHandler("POST:/route", func(r *ghttp.Request) {
		data, err := r.GetJson()
		require.NoError(t, err, "Should be able to parse JSON after middleware")

		bodyReadInHandler = data.Get("username").String()
		r.Response.WriteJson(data)
	})
	start(t, s)

	jsonBody := `{"username":"bob","email":"bob@example.com"}`
	r := httptest.NewRequest("POST", "/route", strings.NewReader(jsonBody))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	s.ServeHTTP(w, r)

	assert.Equal(t, "bob", bodyReadInHandler)
	assert.Equal(t, 200, w.Code)
}

func TestMiddlewarePreservesBodyForURLEncoded(t *testing.T) {
	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	var bodyReadInHandler string
	s.BindHandler("POST:/route", func(r *ghttp.Request) {
		bodyReadInHandler = r.GetForm("username").String()
		r.Response.Write("ok")
	})
	start(t, s)

	formData := "username=bob&password=secret"
	r := httptest.NewRequest("POST", "/route", strings.NewReader(formData))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	s.ServeHTTP(w, r)

	assert.Equal(t, "bob", bodyReadInHandler)
	assert.Equal(t, 200, w.Code)
}

func TestMiddlewarePreservesBodyForMultipart(t *testing.T) {
	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	var fieldReadInHandler string
	s.BindHandler("POST:/route", func(r *ghttp.Request) {
		fieldReadInHandler = r.GetForm("field1").String()
		r.Response.Write("ok")
	})
	start(t, s)

	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	err := writer.WriteField("field1", "value1")
	require.NoError(t, err)
	err = writer.Close()
	require.NoError(t, err)

	r := httptest.NewRequest("POST", "/route", body)
	r.Header.Set("Content-Type", writer.FormDataContentType())
	w := httptest.NewRecorder()

	s.ServeHTTP(w, r)

	assert.Equal(t, "value1", fieldReadInHandler)
	assert.Equal(t, 200, w.Code)
}

func TestMiddlewarePreservesBodyForRawReadAfterFormParsing(t *testing.T) {
	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	var bodyReadInHandler string
	s.BindHandler("POST:/route", func(r *ghttp.Request) {
		bodyBytes, err := io.ReadAll(r.Body)
		require.NoError(t, err, "Should be able to read raw body after form parsing in middleware")
		bodyReadInHandler = string(bodyBytes)
		r.Response.Write("ok")
	})
	start(t, s)

	originalBody := "username=bob&password=secret"
	r := httptest.NewRequest("POST", "/route", strings.NewReader(originalBody))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	s.ServeHTTP(w, r)

	assert.Equal(t, originalBody, bodyReadInHandler)
	assert.Equal(t, 200, w.Code)
}

func TestMiddlewareCallsOnPostRequest(t *testing.T) {
	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	s.BindHandler("GET:/route", func(r *ghttp.Request) {})
	start(t, s)

	r := httptest.NewRequest("GET", "/route?query=value", http.NoBody)
	w := httptest.NewRecorder()

	agent.Stats().GetAndClear()

	s.ServeHTTP(w, r)

	require.Eventually(t, func() bool {
		stats := agent.Stats().GetAndClear()
		return stats.Requests.Total == 1
	}, 100*time.Millisecond, 10*time.Millisecond)
}

func TestMiddlewareCallsOnPostRequestOnPanic(t *testing.T) {
	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	s.BindHandler("GET:/route", func(r *ghttp.Request) {
		panic("error")
	})
	start(t, s)

	agent.Stats().GetAndClear()

	// Attack wave detection runs in OnPostRequest and doesn't depend on the (500) status code
	for range 20 {
		r := httptest.NewRequest("GET", "/route?q=../../etc/passwd", http.NoBody)
		r.RemoteAddr = "10.9.9.9:1234"
		w := httptest.NewRecorder()

		s.ServeHTTP(w, r)
		require.Equal(t, http.StatusInternalServerError, w.Code)
	}

	require.Eventually(t, func() bool {
		return agent.Stats().GetAndClear().Requests.AttackWaves.Total == 1
	}, 100*time.Millisecond, 10*time.Millisecond)
}

func TestMiddlewareDiscoversSuccessfulRoute(t *testing.T) {
	agent.State().GetRoutesAndClear()

	s := newServer(t)
	s.Use(zengf.GetMiddleware())

	s.BindHandler("GET:/discovered-route/:id", func(r *ghttp.Request) {
		r.Response.WriteHeader(http.StatusOK)
	})
	start(t, s)

	r := httptest.NewRequest("GET", "/discovered-route/foo?query=value", http.NoBody)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	require.Equal(t, http.StatusOK, w.Code)

	require.Eventually(t, func() bool {
		for _, route := range agent.State().GetRoutesAndClear() {
			if route.Path == "/discovered-route/:id" && route.Method == "GET" {
				return true
			}
		}
		return false
	}, 100*time.Millisecond, 10*time.Millisecond, "GET /discovered-route/:id should be discovered")
}

func TestMiddlewareNestedRouters(t *testing.T) {
	t.Run("nested groups with multiple params", func(t *testing.T) {
		s := newServer(t)
		s.Use(zengf.GetMiddleware())

		called := false
		// Create nested groups with pattern like /route/:id/subrouter/:anotherid
		s.Group("/route/:id", func(group *ghttp.RouterGroup) {
			group.GET("/subrouter/:anotherid", func(r *ghttp.Request) {
				called = true
				ctx := request.GetContext(r.Context())
				require.NotNil(t, ctx, "request context should be set")

				assert.Equal(t, "goframe", ctx.Source)
				assert.Equal(t, "/route/:id/subrouter/:anotherid", ctx.Route)
				assert.Equal(t, "123", ctx.RouteParams["id"])
				assert.Equal(t, "456", ctx.RouteParams["anotherid"])
			})
		})
		start(t, s)

		r := httptest.NewRequest("GET", "/route/123/subrouter/456", http.NoBody)
		w := httptest.NewRecorder()

		s.ServeHTTP(w, r)

		assert.True(t, called)
		assert.Equal(t, http.StatusOK, w.Code)
	})

	t.Run("deeply nested groups", func(t *testing.T) {
		s := newServer(t)
		s.Use(zengf.GetMiddleware())

		called := false
		// Three levels of nesting
		s.Group("/api/:version", func(apiGroup *ghttp.RouterGroup) {
			apiGroup.Group("/users/:userid", func(usersGroup *ghttp.RouterGroup) {
				usersGroup.GET("/posts/:postid", func(r *ghttp.Request) {
					called = true
					ctx := request.GetContext(r.Context())
					require.NotNil(t, ctx, "request context should be set")

					assert.Equal(t, "goframe", ctx.Source)
					assert.Equal(t, "/api/:version/users/:userid/posts/:postid", ctx.Route)
					assert.Equal(t, "v1", ctx.RouteParams["version"])
					assert.Equal(t, "user123", ctx.RouteParams["userid"])
					assert.Equal(t, "post456", ctx.RouteParams["postid"])
				})
			})
		})
		start(t, s)

		r := httptest.NewRequest("GET", "/api/v1/users/user123/posts/post456", http.NoBody)
		w := httptest.NewRecorder()

		s.ServeHTTP(w, r)

		assert.True(t, called)
		assert.Equal(t, http.StatusOK, w.Code)
	})
}

func TestMiddlewareRecoversFromPanic(t *testing.T) {
	s := newServer(t)
	s.Use(zengf.GetMiddleware())
	s.BindHandler("GET:/panic", func(r *ghttp.Request) {
		panic("error")
	})
	s.BindHandler("GET:/ok", func(r *ghttp.Request) {
		assert.NotNil(t, request.GetContext(r.Context()))
	})
	start(t, s)

	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/panic", http.NoBody))
	assert.Equal(t, http.StatusInternalServerError, w.Code)

	w = httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/ok", http.NoBody))
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestMiddlewareRunsOncePerRequest(t *testing.T) {
	s := newServer(t)
	s.Use(zengf.GetMiddleware(), zengf.GetMiddleware())
	s.BindHandler("GET:/route", func(r *ghttp.Request) {})
	start(t, s)

	agent.Stats().GetAndClear()

	s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/route", http.NoBody))

	require.Eventually(t, func() bool {
		return agent.Stats().GetAndClear().Requests.Total == 1
	}, 100*time.Millisecond, 10*time.Millisecond)
	assert.Never(t, func() bool {
		return agent.Stats().GetAndClear().Requests.Total > 0
	}, 100*time.Millisecond, 10*time.Millisecond)
}

func TestInstrumentRegistersMiddlewareOnce(t *testing.T) {
	name := uniqueName(t)
	s := configure(ghttp.GetServer(name))
	before := lastMiddleware(s)

	assert.Same(t, s, zengf.Instrument(s))
	registered := lastMiddleware(s)
	require.NotNil(t, registered)
	assert.Contains(t, registered.Name, "GetMiddleware")
	assert.NotEqual(t, before.Id, registered.Id, "middleware should be registered")

	assert.Same(t, s, zengf.Instrument(s))
	assert.Same(t, s, zengf.Instrument(ghttp.GetServer(name)))
	assert.Equal(t, registered.Id, lastMiddleware(s).Id, "middleware should only be registered once")

	var contexts int
	s.BindHandler("GET:/route", func(r *ghttp.Request) {
		if request.GetContext(r.Context()) != nil {
			contexts++
		}
	})
	start(t, s)

	s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/route", http.NoBody))
	assert.Equal(t, 1, contexts)

	assert.Nil(t, zengf.Instrument(nil))
}

func generateIPs(n int) []string {
	ips := make([]string, n)
	for i := range n {
		ips[i] = fmt.Sprintf("10.%d.%d.%d", (i/65536)%256, (i/256)%256, i%256)
	}
	return ips
}

func addBrowserHeaders(r *http.Request) {
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	r.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br")
	r.Header.Set("Connection", "keep-alive")
	r.Header.Set("Cache-Control", "max-age=0")
}
