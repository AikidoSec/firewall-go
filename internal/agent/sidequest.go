package agent

import (
	"context"
	"maps"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/AikidoSec/firewall-go/internal/agent/cloud"
)

const sidequestConfigFetchTimeout = 10 * time.Second

type sidequestConfigSnapshot struct {
	updatedAt int64
	client    *cloud.Client
	enabled   bool
	ips       map[netip.Addr]struct{}
}

var sidequestSnapshot atomic.Pointer[sidequestConfigSnapshot]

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

func IsSidequestIP(ip string) bool {
	snapshot := sidequestSnapshot.Load()
	if snapshot == nil || !snapshot.enabled || len(snapshot.ips) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return false
	}
	if _, ok := snapshot.ips[addr.Unmap()]; !ok {
		return false
	}
	client, ok := GetCloudClient().(*cloud.Client)
	return ok && client == snapshot.client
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
	if cfg.UpdatedAt <= 0 || cfg.Enabled == nil || cfg.IPs == nil {
		return
	}

	ips, valid := parseSidequestIPs(cfg.IPs)
	if !valid {
		return
	}
	snapshot := &sidequestConfigSnapshot{
		updatedAt: cfg.UpdatedAt,
		client:    sq,
		enabled:   *cfg.Enabled,
		ips:       ips,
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
