package agent

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/AikidoSec/firewall-go/internal/agent/cloud"
)

type SidequestSnapshot struct {
	updatedAt   string
	client      *cloud.Client
	enabled     bool
	ips         map[netip.Addr]struct{}
	Timeout     time.Duration
	MaxBodySize int
}

var sidequestSnapshot atomic.Pointer[SidequestSnapshot]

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
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cfg, err := sq.FetchSidequestConfig(ctx)
	if err != nil || cfg == nil || ctx.Err() != nil {
		return
	}
	if _, err := time.Parse("2006-01-02T15:04:05.000000Z", cfg.UpdatedAt); err != nil || cfg.ResponseTimeoutMs <= 0 || cfg.MaxBodySizeBytes <= 0 {
		return
	}

	snapshot := &SidequestSnapshot{
		updatedAt:   cfg.UpdatedAt,
		client:      sq,
		enabled:     cfg.Enabled,
		ips:         make(map[netip.Addr]struct{}, len(cfg.IPs)),
		Timeout:     time.Duration(min(cfg.ResponseTimeoutMs, 1000)) * time.Millisecond,
		MaxBodySize: min(cfg.MaxBodySizeBytes, 32<<10),
	}
	for _, ip := range cfg.IPs {
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.Zone() != "" {
			return
		}
		snapshot.ips[addr.Unmap()] = struct{}{}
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
