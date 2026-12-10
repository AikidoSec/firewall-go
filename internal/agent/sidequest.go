package agent

import (
	"context"
	"maps"
	"math"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/AikidoSec/firewall-go/internal/agent/cloud"
)

const sidequestConfigFetchTimeout = 10 * time.Second

type SidequestSnapshot struct {
	updatedAt           int64
	client              *cloud.Client
	enabled             bool
	ips                 map[netip.Addr]struct{}
	Timeout             time.Duration
	MaxBodySize         int
	MaxInflightRequests int
}

var sidequestSnapshot atomic.Pointer[SidequestSnapshot]

func applySidequestIPsChanged(ctx context.Context, client *cloud.Client, change cloud.SidequestIPsChangedData) {
	if change.UpdatedAt <= 0 || change.Added == nil || change.Removed == nil {
		return
	}
	added, ok := parseSidequestIPs(change.Added)
	if !ok {
		return
	}
	removed, ok := parseSidequestIPs(change.Removed)
	if !ok {
		return
	}
	for ip := range removed {
		if _, overlaps := added[ip]; overlaps {
			return
		}
	}

	for ctx.Err() == nil {
		previous := sidequestSnapshot.Load()
		// A delta cannot establish the initial config. Startup and polling install the snapshot.
		if previous == nil || previous.client != client || previous.updatedAt >= change.UpdatedAt {
			return
		}
		next := *previous
		next.updatedAt = change.UpdatedAt
		next.ips = make(map[netip.Addr]struct{}, len(previous.ips)+len(added))
		maps.Copy(next.ips, previous.ips)
		for ip := range removed {
			delete(next.ips, ip)
		}
		maps.Copy(next.ips, added)
		if sidequestSnapshot.CompareAndSwap(previous, &next) {
			return
		}
	}
}

func HasSidequestIPs() bool {
	snapshot := sidequestSnapshot.Load()
	return snapshot != nil && snapshot.enabled && len(snapshot.ips) != 0
}

func SidequestForIP(ip string) (*SidequestSnapshot, *cloud.Client) {
	snapshot := sidequestSnapshot.Load()
	if snapshot == nil || !snapshot.enabled || len(snapshot.ips) == 0 {
		return nil, nil
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, nil
	}
	if _, ok := snapshot.ips[addr.Unmap()]; !ok {
		return nil, nil
	}
	client, ok := GetCloudClient().(*cloud.Client)
	if !ok || client != snapshot.client {
		return nil, nil
	}
	return snapshot, client
}

func refreshSidequest(ctx context.Context, client CloudClient) {
	sq, ok := client.(*cloud.Client)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, sidequestConfigFetchTimeout)
	defer cancel()
	cfg, err := sq.FetchSidequestConfig(ctx)
	if err != nil || cfg == nil || ctx.Err() != nil {
		return
	}
	if cfg.UpdatedAt <= 0 || cfg.ResponseTimeoutMs <= 0 || cfg.MaxBodySizeBytes <= 0 || cfg.MaxInflightRequests <= 0 ||
		int64(cfg.ResponseTimeoutMs) > math.MaxInt64/int64(time.Millisecond) {
		return
	}

	ips, valid := parseSidequestIPs(cfg.IPs)
	if !valid {
		return
	}
	snapshot := &SidequestSnapshot{
		updatedAt:           cfg.UpdatedAt,
		client:              sq,
		enabled:             cfg.Enabled,
		ips:                 ips,
		Timeout:             time.Duration(cfg.ResponseTimeoutMs) * time.Millisecond,
		MaxBodySize:         cfg.MaxBodySizeBytes,
		MaxInflightRequests: cfg.MaxInflightRequests,
	}
	for {
		previous := sidequestSnapshot.Load()
		if ctx.Err() != nil || (previous != nil && previous.client == sq && previous.updatedAt >= snapshot.updatedAt) {
			return
		}
		if sidequestSnapshot.CompareAndSwap(previous, snapshot) {
			return
		}
	}
}

func parseSidequestIPs(ips []string) (map[netip.Addr]struct{}, bool) {
	parsed := make(map[netip.Addr]struct{}, len(ips))
	for _, ip := range ips {
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.Zone() != "" {
			return nil, false
		}
		parsed[addr.Unmap()] = struct{}{}
	}
	return parsed, true
}
