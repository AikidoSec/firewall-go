package sidequest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/AikidoSec/firewall-go/internal/agent"
	"github.com/AikidoSec/firewall-go/internal/agent/cloud"
	"github.com/AikidoSec/firewall-go/internal/agent/endpoints"
	"github.com/AikidoSec/firewall-go/internal/request"
)

type Request struct {
	IP, Method, Path string
	Header           func(string) string
	BodySize         int64
	// ReadBody returns the complete raw body up to limit without consuming it.
	ReadBody func(limit int) []byte
}

// Resolve returns a validated decoy, if any, and whether a lookup was attempted.
func Resolve(ctx context.Context, r Request) (*cloud.SidequestAction, bool) {
	cfg, client := agent.SidequestForIP(r.IP)
	if cfg == nil || !shouldTrySidequest(ctx, r, cfg.MaxBodySize) {
		return nil, false
	}

	decoyRequest := cloud.SidequestDecoyRequest{IPAddress: r.IP, Method: r.Method, Path: r.Path}
	if reqCtx := request.GetContext(ctx); reqCtx != nil {
		decoyRequest.UserID = reqCtx.GetUserID()
	}
	// The lookup and any form submission share one response deadline.
	sidequestCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	action := client.GetSidequestDecoy(sidequestCtx, decoyRequest)
	if action == nil || sidequestCtx.Err() != nil {
		return nil, true
	}

	if action.Kind == "form" {
		action = submitForm(sidequestCtx, r, client, cfg.MaxBodySize, action)
	}
	if action == nil || action.Kind != "decoy" || !validDecoy(action) || sidequestCtx.Err() != nil {
		return nil, true
	}
	return action, true
}

func shouldTrySidequest(ctx context.Context, r Request, maxBodySize int) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		return false
	}
	if request.IsBypassed(ctx) || r.Header("Upgrade") != "" {
		return false
	}
	for _, name := range []string{"Range", "If-Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"} {
		if r.Header(name) != "" {
			return false
		}
	}
	if reqCtx := request.GetContext(ctx); reqCtx != nil && endpoints.IsForceProtectionOff(reqCtx.Method, reqCtx.Route) {
		return false
	}
	return r.Method != http.MethodPost || r.BodySize <= int64(maxBodySize)
}

func submitForm(ctx context.Context, r Request, client *cloud.Client, maxBodySize int, form *cloud.SidequestAction) *cloud.SidequestAction {
	if r.Method != http.MethodPost || r.Header("Content-Encoding") != "" || form.ContinuationID == "" || r.ReadBody == nil {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(r.Header("Content-Type"))
	if err != nil || (mediaType != "application/x-www-form-urlencoded" && mediaType != "application/json") {
		return nil
	}
	body := r.ReadBody(maxBodySize)
	if len(body) == 0 || len(body) > maxBodySize {
		return nil
	}
	fields := extractFormFields(body, mediaType, form.BodyFields)
	if fields == nil || ctx.Err() != nil {
		return nil
	}

	return client.SubmitSidequestForm(ctx, cloud.SidequestFormSubmission{
		IPAddress: r.IP, ContinuationID: form.ContinuationID, BodyFields: fields,
	})
}

func validDecoy(result *cloud.SidequestAction) bool {
	if result.Status < 200 || result.Status > 599 {
		return false
	}
	if len(result.Body) != 0 && (result.Status == 204 || result.Status == 205 || result.Status == 304) {
		return false
	}
	for name, value := range result.Headers {
		if strings.ContainsAny(value, "\r\n\x00") {
			return false
		}
		switch http.CanonicalHeaderKey(name) {
		case "Content-Type", "Content-Disposition", "Retry-After", "Cache-Control", "X-Content-Type-Options", "X-Robots-Tag":
		case "Location":
			// Decoy navigation must remain on this origin.
			target, err := url.Parse(value)
			if err != nil || target.IsAbs() || target.Host != "" || strings.HasPrefix(value, "//") || strings.Contains(value, `\`) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func extractFormFields(data []byte, mediaType string, allowedFields []string) map[string]string {
	var fields map[string]string
	switch mediaType {
	case "application/x-www-form-urlencoded":
		values, parseErr := url.ParseQuery(string(data))
		if parseErr != nil {
			return nil
		}
		fields = make(map[string]string, len(values))
		for name, value := range values {
			if len(value) != 1 {
				return nil
			}
			fields[name] = value[0]
		}
	case "application/json":
		fields = sidequestJSONFields(data)
	default:
		return nil
	}

	if fields == nil {
		return nil
	}
	allowed := make(map[string]string, len(allowedFields))
	for _, name := range allowedFields {
		if value, ok := fields[name]; ok {
			allowed[name] = value
		}
	}
	return allowed
}

func sidequestJSONFields(data []byte) map[string]string {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return nil
	}
	seen := make(map[string]bool)
	fields := make(map[string]string)
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return nil
		}
		seen[name] = true
		var value any
		if err := decoder.Decode(&value); err != nil {
			return nil
		}
		if text, ok := value.(string); ok {
			fields[name] = text
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF {
		return nil
	}
	return fields
}
