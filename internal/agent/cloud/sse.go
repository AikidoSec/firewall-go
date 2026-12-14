package cloud

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/AikidoSec/firewall-go/internal/log"
)

const configStreamRoute = "/api/runtime/stream"

var sseReadTimeout = 70 * time.Second

// ErrNotRetryable is returned when the server responds with a status code that
// indicates retrying will not help (e.g. 401, 403).
var ErrNotRetryable = errors.New("not retryable")

type configUpdatedData struct {
	ConfigUpdatedAt int64 `json:"configUpdatedAt"`
}

type SidequestIPsChangedData struct {
	Added     []string `json:"added"`
	Removed   []string `json:"removed"`
	UpdatedAt int64    `json:"updatedAt"` // Unix milliseconds
}

// SubscribeToConfigUpdates opens an SSE connection to the cloud endpoint and
// calls onUpdate with the configUpdatedAt timestamp whenever a config-updated
// event is received. Blocks until the connection is closed or ctx is cancelled.
// The caller is responsible for reconnecting on error.
func (c *Client) SubscribeToConfigUpdates(ctx context.Context, onUpdate func(configUpdatedAt int64)) error {
	return c.SubscribeToRuntimeUpdates(ctx, onUpdate, nil)
}

// SubscribeToRuntimeUpdates handles config and Sidequest IP events on the same stream.
//
//nolint:gocognit // Existing complexity.
func (c *Client) SubscribeToRuntimeUpdates(ctx context.Context, onUpdate func(int64), onSidequestIPsChanged func(SidequestIPsChangedData)) error {
	readCtx, cancelRead := context.WithCancel(ctx)
	defer cancelRead()

	req, err := http.NewRequestWithContext(readCtx, http.MethodGet,
		c.apiEndpoint+configStreamRoute, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.token)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	c.setAgentHeaders(req)

	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Warn("failed to close response body", slog.Any("error", closeErr))
		}
	}()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("status %d: %w", resp.StatusCode, ErrNotRetryable)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status: %d", resp.StatusCode)
	}

	readTimeout := sseReadTimeout
	resetCh := make(chan struct{}, 1)
	go func() {
		idleTimer := time.NewTimer(readTimeout)
		defer idleTimer.Stop()
		for {
			select {
			case <-resetCh:
				if !idleTimer.Stop() {
					select {
					case <-idleTimer.C:
					default:
					}
				}
				idleTimer.Reset(readTimeout)
			case <-idleTimer.C:
				cancelRead()
				return
			case <-readCtx.Done():
				return
			}
		}
	}()

	scanner := bufio.NewScanner(resp.Body)
	parser := &sseParser{}

	for scanner.Scan() {
		select {
		case resetCh <- struct{}{}:
		default:
		}

		event, ok := parser.feedLine(scanner.Text())
		if !ok {
			continue
		}

		switch event.name {
		case "config-updated":
			var data configUpdatedData
			if err := json.Unmarshal([]byte(event.data), &data); err != nil {
				log.Debug("SSE: failed to parse config-updated payload", slog.Any("error", err))
				continue
			}
			onUpdate(data.ConfigUpdatedAt)
		case "sidequest-ips-changed":
			if onSidequestIPsChanged == nil {
				continue
			}
			var data SidequestIPsChangedData
			if err := json.Unmarshal([]byte(event.data), &data); err != nil {
				log.Debug("SSE: failed to parse sidequest-ips-changed payload", slog.Any("error", err))
				continue
			}
			onSidequestIPsChanged(data)
		}
	}

	if err := scanner.Err(); err != nil {
		return err
	}

	return nil
}

type sseEvent struct {
	name string
	data string
}

type sseParser struct {
	eventName string
	dataLines []string
}

func (p *sseParser) feedLine(line string) (sseEvent, bool) {
	switch {
	case strings.HasPrefix(line, "event:"):
		p.eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
	case strings.HasPrefix(line, "data:"):
		p.dataLines = append(p.dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
	case line == "":
		event := sseEvent{name: p.eventName, data: strings.Join(p.dataLines, "\n")}
		p.eventName = ""
		p.dataLines = nil
		return event, true
	}
	return sseEvent{}, false
}
