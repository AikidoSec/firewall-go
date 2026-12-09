package gf_test

import (
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/gogf/gf/v2/os/gsession"
	"github.com/stretchr/testify/require"
)

var serverCounter atomic.Int64

// uniqueName returns a server name that is unique, as servers are cached by name
// and binding the same routes twice is fatal.
func uniqueName(tb testing.TB) string {
	tb.Helper()
	return fmt.Sprintf("%s-%d", tb.Name(), serverCounter.Add(1))
}

// configure makes the server suitable for tests.
func configure(s *ghttp.Server) *ghttp.Server {
	s.SetDumpRouterMap(false)
	s.Logger().SetStdoutPrint(false)
	s.SetAddr("127.0.0.1:0")
	s.SetSessionStorage(gsession.NewStorageMemory())
	return s
}

// newServer returns a configured server that is unique to the test.
func newServer(tb testing.TB) *ghttp.Server {
	tb.Helper()
	return configure(ghttp.GetServer(uniqueName(tb)))
}

// start starts the server, which is required before it can serve requests.
// Routes must be bound before calling it.
func start(tb testing.TB, s *ghttp.Server) *ghttp.Server {
	tb.Helper()
	require.NoError(tb, s.Start())
	tb.Cleanup(func() { _ = s.Shutdown() })
	return s
}

// lastMiddleware returns the most recently registered global middleware.
// Handler ids are assigned on registration, so a changed id means it was registered again.
func lastMiddleware(s *ghttp.Server) *ghttp.HandlerItem {
	var last *ghttp.HandlerItem
	for _, item := range s.GetRoutes() {
		if item.Type == ghttp.HandlerTypeMiddleware && (last == nil || item.Handler.Id > last.Id) {
			last = item.Handler
		}
	}
	return last
}
