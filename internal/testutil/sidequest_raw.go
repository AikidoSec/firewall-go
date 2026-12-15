package testutil

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSidequestRequestTargets checks that a decoy is served however the request
// target is written on the wire. Test clients such as fiber's app.Test() rewrite
// the request line, so this sends it over a real connection.
// serve must serve a catch-all app that responds "real" on ln and return a stop
// func.
func TestSidequestRequestTargets(t *testing.T, serve func(ln net.Listener) (stop func())) {
	t.Helper()
	const watchedIP = "127.0.0.1"
	decoyPaths := map[string]bool{"/decoy": true, "/a%2Fb": true, "/caf%C3%A9": true}
	var mu sync.Mutex
	var lookedUp string
	startSidequestAgent(t, watchedIP, func(w http.ResponseWriter, r *http.Request) {
		var query struct{ Path string }
		if err := json.NewDecoder(r.Body).Decode(&query); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		lookedUp = query.Path
		mu.Unlock()
		if decoyPaths[query.Path] {
			_, _ = io.WriteString(w, `{"kind":"decoy","status":202,"bodyBase64":"ZGVjb3k="}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(serve(ln))

	// The path is looked up as sent on the wire: without the query, not decoded.
	for _, tt := range []struct{ target, path string }{
		{"/decoy", "/decoy"},
		{"/decoy?a=1", "/decoy"},
		{"/decoy?next=http://x/y", "/decoy"},
		{"/a%2Fb", "/a%2Fb"},
		{"/caf%C3%A9", "/caf%C3%A9"},
	} {
		for _, target := range []string{tt.target, "http://localhost" + tt.target} {
			t.Run(target, func(t *testing.T) {
				mu.Lock()
				lookedUp = ""
				mu.Unlock()

				status, body := RawGet(t, ln.Addr().String(), target)

				mu.Lock()
				defer mu.Unlock()
				require.Equal(t, tt.path, lookedUp)
				require.Equal(t, http.StatusAccepted, status)
				require.Equal(t, "decoy", body)
			})
		}
	}
}

// RawGet sends a GET with target written verbatim as the request target, so
// callers can use forms such as absolute-form that test clients rewrite.
func RawGet(t *testing.T, addr, target string) (int, string) {
	t.Helper()
	conn, err := net.Dial("tcp4", addr)
	require.NoError(t, err)
	defer conn.Close() //nolint:errcheck // Test connection.
	_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", target)
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	defer resp.Body.Close() //nolint:errcheck // Test response body.
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(data)
}
