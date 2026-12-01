package agent

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AikidoSec/firewall-go/internal/agent/cloud"
	"github.com/stretchr/testify/require"
)

type sidequestTestTransport func(*http.Request) (*http.Response, error)

func (f sidequestTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestSidequestPolling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		originalClient := GetCloudClient()
		originalTransport := http.DefaultTransport
		originalSnapshot := sidequestSnapshot.Load()
		t.Cleanup(func() {
			SetCloudClient(originalClient)
			http.DefaultTransport = originalTransport
			sidequestSnapshot.Store(originalSnapshot)
		})

		calls := 0
		http.DefaultTransport = sidequestTestTransport(func(r *http.Request) (*http.Response, error) {
			require.Equal(t, "/api/runtime/sidequest/config", r.URL.Path)
			calls++
			// An unsuccessful refresh must not stop subsequent polls.
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		})
		SetCloudClient(cloud.NewClient(&cloud.ClientConfig{APIEndpoint: "http://runtime.test", Token: "test-token"}))

		routine := startSidequestPolling(context.Background())
		defer routine.Stop()
		time.Sleep(59 * time.Second)
		synctest.Wait()
		require.Zero(t, calls)

		for i := 1; i <= 3; i++ {
			if i == 1 {
				time.Sleep(time.Second)
			} else {
				time.Sleep(60 * time.Second)
			}
			synctest.Wait()
			require.Equal(t, i, calls)
		}

		routine.Stop()
		time.Sleep(60 * time.Second)
		synctest.Wait()
		require.Equal(t, 3, calls, "shutdown must stop fetching config")
	})
}
