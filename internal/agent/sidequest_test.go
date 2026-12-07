package agent

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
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

func TestSidequestSnapshotTimestamp(t *testing.T) {
	const initial int64 = 1796040000000
	for _, tt := range []struct {
		name       string
		timestamp  string
		wantUpdate bool
	}{
		{name: "newer milliseconds", timestamp: "1796040000001", wantUpdate: true},
		{name: "equal timestamp", timestamp: "1796040000000"},
		{name: "older timestamp", timestamp: "1796039999999"},
		{name: "zero timestamp", timestamp: "0"},
		{name: "negative timestamp", timestamp: "-1"},
		{name: "invalid timestamp type", timestamp: `"invalid"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			originalTransport := http.DefaultTransport
			originalSnapshot := sidequestSnapshot.Load()
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
				sidequestSnapshot.Store(originalSnapshot)
			})
			http.DefaultTransport = sidequestTestTransport(func(*http.Request) (*http.Response, error) {
				body := fmt.Sprintf(`{"updatedAt":%s,"enabled":true,"sidequestIPs":[],"responseTimeoutMs":100,"maxBodySizeBytes":4096}`, tt.timestamp)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})
			client := cloud.NewClient(&cloud.ClientConfig{APIEndpoint: "http://runtime.test", Token: "test-token"})
			previous := &SidequestSnapshot{updatedAt: initial, client: client}
			sidequestSnapshot.Store(previous)
			refreshSidequest(context.Background(), client)
			if tt.wantUpdate {
				require.Equal(t, initial+1, sidequestSnapshot.Load().updatedAt)
				require.True(t, sidequestSnapshot.Load().enabled)
			} else {
				require.Same(t, previous, sidequestSnapshot.Load())
			}
		})
	}
}

func TestApplySidequestIPsChanged(t *testing.T) {
	const initial int64 = 1796040000000
	client := &cloud.Client{}
	removed := netip.MustParseAddr("192.0.2.1")
	retained := netip.MustParseAddr("192.0.2.2")
	added := netip.MustParseAddr("2001:db8::1")
	previous := &SidequestSnapshot{
		updatedAt: initial, client: client, enabled: true,
		ips:     map[netip.Addr]struct{}{removed: {}, retained: {}},
		Timeout: time.Second, MaxBodySize: 4096,
	}
	original := sidequestSnapshot.Swap(previous)
	t.Cleanup(func() { sidequestSnapshot.Store(original) })
	ctx := context.Background()

	for _, change := range []cloud.SidequestIPsChangedData{
		{Added: []string{added.String()}, Removed: []string{removed.String()}, UpdatedAt: initial - 1},
		{Added: []string{added.String()}, Removed: []string{removed.String()}, UpdatedAt: initial},
		{Added: []string{added.String()}, Removed: []string{"192.0.2.0/24"}, UpdatedAt: initial + 1},
		{Added: []string{"192.0.2.1"}, Removed: []string{"::ffff:192.0.2.1"}, UpdatedAt: initial + 1},
	} {
		applySidequestIPsChanged(ctx, client, change)
		require.Same(t, previous, sidequestSnapshot.Load())
	}

	change := cloud.SidequestIPsChangedData{
		Added: []string{added.String()}, Removed: []string{"::ffff:192.0.2.1"}, UpdatedAt: initial + 1,
	}
	applySidequestIPsChanged(ctx, &cloud.Client{}, change)
	require.Same(t, previous, sidequestSnapshot.Load())
	applySidequestIPsChanged(ctx, client, change)
	next := sidequestSnapshot.Load()
	require.Equal(t, &SidequestSnapshot{
		updatedAt: initial + 1, client: client, enabled: true,
		ips:     map[netip.Addr]struct{}{added: {}, retained: {}},
		Timeout: time.Second, MaxBodySize: 4096,
	}, next)
	require.Equal(t, map[netip.Addr]struct{}{removed: {}, retained: {}}, previous.ips)

	applySidequestIPsChanged(ctx, client, cloud.SidequestIPsChangedData{
		Added: []string{}, Removed: []string{}, UpdatedAt: initial + 2,
	})
	require.Equal(t, initial+2, sidequestSnapshot.Load().updatedAt)
	require.Equal(t, next.ips, sidequestSnapshot.Load().ips)

	sidequestSnapshot.Store(nil)
	applySidequestIPsChanged(ctx, client, change)
	require.Nil(t, sidequestSnapshot.Load())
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
