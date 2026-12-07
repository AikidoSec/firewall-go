package http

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

// TrySidequest serves a decoy before the app handler runs, if one is available.
func TrySidequest(w http.ResponseWriter, r *http.Request, ip string) bool {
	result := lookupSidequest(r, ip)
	if result == nil {
		return false
	}

	for name, value := range result.Headers {
		w.Header().Set(name, value)
	}
	w.Header().Del("Content-Length")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(result.Status)
	if r.Method != http.MethodHead && len(result.Body) != 0 {
		_, _ = w.Write(result.Body)
	}
	return true
}

func lookupSidequest(r *http.Request, ip string) *cloud.SidequestResponse {
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		return nil
	}
	cfg, client := agent.SidequestForIP(ip)
	if cfg == nil || r.URL == nil || request.IsBypassed(r.Context()) || r.Header.Get("Upgrade") != "" {
		return nil
	}
	for _, name := range []string{"Range", "If-Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"} {
		if r.Header.Get(name) != "" {
			return nil
		}
	}
	reqCtx := request.GetContext(r.Context())
	if reqCtx != nil && endpoints.IsForceProtectionOff(reqCtx.Method, reqCtx.Route) {
		return nil
	}

	method := r.Method
	if method == http.MethodPost && r.ContentLength > int64(cfg.MaxBodySize) {
		return nil
	}

	path := r.URL.EscapedPath()
	if strings.HasPrefix(r.RequestURI, "/") {
		path, _, _ = strings.Cut(r.RequestURI, "?")
	}
	contentType := r.Header.Get("Content-Type")
	contentEncoding := r.Header.Get("Content-Encoding")
	// TryExtractBody already captured these bytes while inspecting the request.
	// ReadAt below never moves the reader the app receives.
	body, _ := r.Body.(*replayBody)
	if method == http.MethodPost && body != nil {
		if reader, ok := body.Reader.(*bytes.Reader); !ok || !body.complete || reader.Size() > int64(cfg.MaxBodySize) {
			return nil
		}
	}

	lookup := cloud.SidequestLookup{IPAddress: ip, Method: method, Path: path}
	if reqCtx != nil {
		lookup.UserID = reqCtx.GetUserID()
	}
	lookupCtx, cancelLookup := context.WithTimeout(r.Context(), cfg.Timeout)
	result := client.LookupSidequest(lookupCtx, lookup)
	lookupErr := lookupCtx.Err()
	cancelLookup()
	if result == nil || lookupErr != nil {
		return nil
	}
	if result.Kind == "form" && method == http.MethodPost && contentEncoding == "" {
		fields := sidequestFields(body, contentType, cfg.MaxBodySize, result)
		if fields == nil || r.Context().Err() != nil {
			return nil
		}
		// A slow lookup must not eat into the time to receive the response
		// from a submission that can already have updated the decoy state.
		submitCtx, cancelSubmit := context.WithTimeout(r.Context(), cfg.Timeout)
		defer cancelSubmit()
		result = client.SubmitSidequest(submitCtx, cloud.SidequestSubmission{
			IPAddress: ip, ContinuationID: result.ContinuationID, BodyFields: fields,
		})
		if submitCtx.Err() != nil {
			return nil
		}
	}
	if r.Context().Err() != nil || result == nil || result.Kind != "decoy" || !validSidequestResponse(result) {
		return nil
	}
	return result
}

func validSidequestResponse(result *cloud.SidequestResponse) bool {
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

func sidequestFields(body *replayBody, contentType string, limit int, form *cloud.SidequestResponse) map[string]string {
	if body == nil || !body.complete || form.ContinuationID == "" {
		return nil
	}
	reader, ok := body.Reader.(*bytes.Reader)
	if !ok || reader.Size() == 0 || reader.Size() > int64(limit) {
		return nil
	}
	data := make([]byte, reader.Size())
	if _, err := reader.ReadAt(data, 0); err != nil {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil
	}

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
	allowed := make(map[string]string, len(form.BodyFields))
	for _, name := range form.BodyFields {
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
