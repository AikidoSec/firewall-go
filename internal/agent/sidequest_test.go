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
	"github.com/AikidoSec/firewall-go/internal/agent/config"
	"github.com/stretchr/testify/require"
)

type sidequestTestTransport func(*http.Request) (*http.Response, error)

func (f sidequestTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestSidequestForIP(t *testing.T) {
	client := &cloud.Client{}
	const listedIP = "192.0.2.1"
	listed := map[netip.Addr]struct{}{netip.MustParseAddr(listedIP): {}}
	enabled := &SidequestSnapshot{client: client, enabled: true, ips: listed}
	previousClient := GetCloudClient()
	previousSnapshot := sidequestSnapshot.Load()
	t.Cleanup(func() {
		SetCloudClient(previousClient)
		sidequestSnapshot.Store(previousSnapshot)
	})

	for _, tt := range []struct {
		name     string
		snapshot *SidequestSnapshot
		client   CloudClient
		ip       string
		wantIPs  bool
		wantHit  bool
	}{
		{name: "no snapshot", client: client, ip: listedIP},
		{name: "disabled", snapshot: &SidequestSnapshot{client: client, ips: listed}, client: client, ip: listedIP},
		{name: "empty list", snapshot: &SidequestSnapshot{client: client, enabled: true}, client: client, ip: listedIP},
		{name: "listed IP", snapshot: enabled, client: client, ip: listedIP, wantIPs: true, wantHit: true},
		{name: "mapped IPv4", snapshot: enabled, client: client, ip: "::ffff:192.0.2.1", wantIPs: true, wantHit: true},
		{name: "unlisted IP", snapshot: enabled, client: client, ip: "192.0.2.2", wantIPs: true},
		{name: "malformed IP", snapshot: enabled, client: client, ip: "not-an-ip", wantIPs: true},
		{name: "no active client", snapshot: enabled, ip: listedIP, wantIPs: true},
		{name: "client changed", snapshot: enabled, client: &cloud.Client{}, ip: listedIP, wantIPs: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sidequestSnapshot.Store(tt.snapshot)
			SetCloudClient(tt.client)

			require.Equal(t, tt.wantIPs, HasSidequestIPs())
			snapshot, matchedClient := SidequestForIP(tt.ip)
			if tt.wantHit {
				require.Same(t, tt.snapshot, snapshot)
				require.Same(t, client, matchedClient)
			} else {
				require.Nil(t, snapshot)
				require.Nil(t, matchedClient)
			}
		})
	}
}

func TestSidequestSnapshotRefresh(t *testing.T) {
	const initial int64 = 1796040000000
	for _, tt := range []struct {
		name       string
		timestamp  string
		limitJSON  string
		wantUpdate bool
	}{
		{name: "newer milliseconds", timestamp: "1796040000001", wantUpdate: true},
		{name: "equal timestamp", timestamp: "1796040000000"},
		{name: "older timestamp", timestamp: "1796039999999"},
		{name: "zero timestamp", timestamp: "0"},
		{name: "negative timestamp", timestamp: "-1"},
		{name: "invalid timestamp type", timestamp: `"invalid"`},
		{name: "missing inflight limit", timestamp: "1796040000001", limitJSON: " "},
		{name: "zero inflight limit", timestamp: "1796040000001", limitJSON: `,"maxInflightRequests":0`},
		{name: "negative inflight limit", timestamp: "1796040000001", limitJSON: `,"maxInflightRequests":-1`},
		{name: "fractional inflight limit", timestamp: "1796040000001", limitJSON: `,"maxInflightRequests":1.5`},
		{name: "string inflight limit", timestamp: "1796040000001", limitJSON: `,"maxInflightRequests":"100"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			originalTransport := http.DefaultTransport
			originalSnapshot := sidequestSnapshot.Load()
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
				sidequestSnapshot.Store(originalSnapshot)
			})
			limitJSON := tt.limitJSON
			if limitJSON == "" {
				limitJSON = `,"maxInflightRequests":100`
			}
			http.DefaultTransport = sidequestTestTransport(func(*http.Request) (*http.Response, error) {
				body := fmt.Sprintf(`{"updatedAt":%s,"enabled":true,"sidequestIPs":[],"responseTimeoutMs":100,"maxBodySizeBytes":4096%s}`, tt.timestamp, limitJSON)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})
			client := cloud.NewClient(&cloud.ClientConfig{APIEndpoint: "http://runtime.test", Token: "test-token"})
			previous := &SidequestSnapshot{updatedAt: initial, client: client, MaxInflightRequests: 10}
			sidequestSnapshot.Store(previous)
			refreshSidequest(context.Background(), client)
			if tt.wantUpdate {
				snapshot := sidequestSnapshot.Load()
				require.Equal(t, initial+1, snapshot.updatedAt)
				require.True(t, snapshot.enabled)
				require.Equal(t, 100*time.Millisecond, snapshot.Timeout)
				require.Equal(t, 4096, snapshot.MaxBodySize)
				require.Equal(t, 100, snapshot.MaxInflightRequests)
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
		Timeout: time.Second, MaxBodySize: 4096, MaxInflightRequests: 100,
	}
	original := sidequestSnapshot.Swap(previous)
	t.Cleanup(func() { sidequestSnapshot.Store(original) })
	ctx := context.Background()

	for _, change := range []cloud.SidequestIPsChangedData{
		{Added: []string{added.String()}, Removed: []string{removed.String()}, UpdatedAt: initial - 1},
		{Added: []string{added.String()}, Removed: []string{removed.String()}, UpdatedAt: initial},
		{Added: []string{}, Removed: []string{}},
		{Added: nil, Removed: []string{removed.String()}, UpdatedAt: initial + 1},
		{Added: []string{added.String()}, Removed: nil, UpdatedAt: initial + 1},
		{Added: []string{"fe80::1%eth0"}, Removed: []string{}, UpdatedAt: initial + 1},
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
		Timeout: time.Second, MaxBodySize: 4096, MaxInflightRequests: 100,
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

func TestSidequestSSERefreshThrottle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		originalClient := GetCloudClient()
		originalTransport := http.DefaultTransport
		originalSnapshot := sidequestSnapshot.Swap(nil)
		t.Cleanup(func() {
			SetCloudClient(originalClient)
			http.DefaultTransport = originalTransport
			sidequestSnapshot.Store(originalSnapshot)
		})

		// Sidequest can refresh even when the main config version hasn't changed.
		configEvent := fmt.Sprintf("event: config-updated\ndata: {\"configUpdatedAt\":%d}\n\n", config.GetCloudConfigUpdatedAt().UnixMilli())
		connections := 0
		var refreshes []int
		http.DefaultTransport = sidequestTestTransport(func(r *http.Request) (*http.Response, error) {
			status, body := http.StatusOK, ""
			switch r.URL.Path {
			case "/api/runtime/stream":
				connections++
				switch connections {
				case 1:
					body = configEvent + configEvent + `event: sidequest-ips-changed
data: {"added":["192.0.2.2"],"removed":["192.0.2.1"],"updatedAt":101}

event: sidequest-ips-changed
data: {"added":["192.0.2.3"],"removed":[],"updatedAt":102}

`
				case 2, 3:
					body = configEvent
				default:
					status = http.StatusForbidden
				}
			case "/api/runtime/sidequest/config":
				refreshes = append(refreshes, connections)
				body = `{"updatedAt":100,"enabled":true,"sidequestIPs":["192.0.2.1"],"responseTimeoutMs":100,"maxBodySizeBytes":4096,"maxInflightRequests":100}`
			default:
				return nil, fmt.Errorf("unexpected request path: %s", r.URL.Path)
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})
		SetCloudClient(cloud.NewClient(&cloud.ClientConfig{APIEndpoint: "http://runtime.test", Token: "test-token"}))

		runSSESubscription(context.Background())

		// The first reconnect is within the throttle window; the second is after it.
		require.Equal(t, []int{1, 3}, refreshes)
		snapshot := sidequestSnapshot.Load()
		require.NotNil(t, snapshot)
		require.EqualValues(t, 102, snapshot.updatedAt)
		require.Equal(t, map[netip.Addr]struct{}{
			netip.MustParseAddr("192.0.2.2"): {},
			netip.MustParseAddr("192.0.2.3"): {},
		}, snapshot.ips)
	})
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
