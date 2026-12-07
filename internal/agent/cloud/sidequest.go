package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
)

const sidequestRoute = "/api/runtime/sidequest/"

type SidequestConfig struct {
	UpdatedAt           int64    `json:"updatedAt"` // Unix milliseconds, unlike configUpdatedAt (seconds).
	Enabled             bool     `json:"enabled"`
	IPs                 []string `json:"sidequestIPs"`
	ResponseTimeoutMs   int      `json:"responseTimeoutMs"`
	MaxBodySizeBytes    int      `json:"maxBodySizeBytes"`
	MaxInflightRequests int      `json:"maxInflightRequests"`
}

type SidequestDecoyRequest struct {
	IPAddress string `json:"ipAddress"`
	UserID    string `json:"userId,omitempty"`
	Method    string `json:"method"`
	Path      string `json:"path"`
}

type SidequestFormSubmission struct {
	IPAddress      string         `json:"ipAddress"`
	ContinuationID string         `json:"continuationId"`
	BodyFields     map[string]any `json:"bodyFields"`
}

// SidequestAction is either a decoy to serve or a request for fields from a form.
type SidequestAction struct {
	Kind           string            `json:"kind"`
	Status         int               `json:"status"`
	Headers        map[string]string `json:"headers"`
	Body           []byte            `json:"bodyBase64"`
	ContinuationID string            `json:"continuationId"`
	BodyFields     []string          `json:"bodyFields"`
}

func (c *Client) FetchSidequestConfig(ctx context.Context) (*SidequestConfig, error) {
	var cfg SidequestConfig
	found, err := c.sidequestRequest(ctx, http.MethodGet, "config", nil, &cfg)
	if !found || err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Client) GetSidequestDecoy(ctx context.Context, request SidequestDecoyRequest) *SidequestAction {
	return c.sidequestAction(ctx, "response", request)
}

func (c *Client) SubmitSidequestForm(ctx context.Context, submission SidequestFormSubmission) *SidequestAction {
	return c.sidequestAction(ctx, "submit", submission)
}

func (c *Client) sidequestAction(ctx context.Context, route string, payload any) *SidequestAction {
	var result SidequestAction
	found, err := c.sidequestRequest(ctx, http.MethodPost, route, payload, &result)
	if !found || err != nil {
		return nil
	}
	return &result
}

func (c *Client) sidequestRequest(ctx context.Context, method, route string, payload, result any) (bool, error) {
	if c.token == "" {
		return false, ErrNoTokenSet
	}
	endpoint, err := url.JoinPath(c.apiEndpoint, sidequestRoute, route)
	if err != nil {
		return false, err
	}
	var body io.Reader
	if payload != nil {
		data, marshalErr := json.Marshal(payload)
		if marshalErr != nil {
			return false, marshalErr
		}
		// Don't attach GetBody: this POST must not be replayed by the transport.
		body = io.NopCloser(bytes.NewReader(data))
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", c.token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.setAgentHeaders(req)

	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer res.Body.Close() //nolint:errcheck // Nothing to recover from a close error.

	if res.StatusCode == http.StatusNoContent {
		return false, nil
	}
	if res.StatusCode != http.StatusOK {
		return false, errors.New("unexpected Sidequest response status")
	}

	const maxResponse = 2 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return false, errors.New("invalid Sidequest response size")
	}
	if err := json.Unmarshal(data, result); err != nil {
		return false, errors.New("invalid Sidequest response JSON")
	}
	return true, nil
}
