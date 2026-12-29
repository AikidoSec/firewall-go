package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
)

type SidequestConfig struct {
	UpdatedAt int64    `json:"updatedAt"` // Unix milliseconds, unlike configUpdatedAt (seconds).
	Enabled   *bool    `json:"enabled"`   // Distinguish a disabled config from a missing value.
	IPs       []string `json:"sidequestIPs"`
}

func (c *Client) FetchSidequestConfig(ctx context.Context) (*SidequestConfig, error) {
	if c.token == "" {
		return nil, ErrNoTokenSet
	}
	endpoint, err := url.JoinPath(c.apiEndpoint, "/api/runtime/sidequest/config")
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", c.token)
	c.setAgentHeaders(req)

	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close() //nolint:errcheck // Nothing to recover from a close error.

	if res.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if res.StatusCode != http.StatusOK {
		return nil, errors.New("unexpected Sidequest response status")
	}

	data, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	var cfg SidequestConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, errors.New("invalid Sidequest response JSON")
	}
	return &cfg, nil
}
