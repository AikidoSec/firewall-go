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

type triedSidequestKey struct{}

// TrySidequest serves a decoy before the app handler runs, if one is available.
func TrySidequest(w http.ResponseWriter, r *http.Request, ip string) bool {
	if r.Context().Value(triedSidequestKey{}) != nil {
		return false
	}
	cfg, client := agent.SidequestForIP(ip)
	if cfg == nil || !shouldTrySidequest(r, cfg.MaxBodySize) {
		return false
	}
	// Carry the attempt into downstream instrumentation even if it sets its own firewall context.
	*r = *r.WithContext(context.WithValue(r.Context(), triedSidequestKey{}, true))

	path := r.URL.EscapedPath()
	if strings.HasPrefix(r.RequestURI, "/") {
		path, _, _ = strings.Cut(r.RequestURI, "?")
	}

	decoyRequest := cloud.SidequestDecoyRequest{IPAddress: ip, Method: r.Method, Path: path}
	if reqCtx := request.GetContext(r.Context()); reqCtx != nil {
		decoyRequest.UserID = reqCtx.GetUserID()
	}
	lookupCtx, cancelLookup := context.WithTimeout(r.Context(), cfg.Timeout)
	action := client.GetSidequestDecoy(lookupCtx, decoyRequest)
	lookupErr := lookupCtx.Err()
	cancelLookup()
	if action == nil || lookupErr != nil {
		return false
	}

	switch action.Kind {
	case "decoy":
		return sendDecoy(w, r, action)
	case "form":
		return submitFormAndServeDecoy(w, r, client, ip, cfg, action)
	default:
		return false
	}
}

func shouldTrySidequest(r *http.Request, maxBodySize int) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		return false
	}
	if r.URL == nil || request.IsBypassed(r.Context()) || r.Header.Get("Upgrade") != "" {
		return false
	}
	for _, name := range []string{"Range", "If-Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"} {
		if r.Header.Get(name) != "" {
			return false
		}
	}
	if reqCtx := request.GetContext(r.Context()); reqCtx != nil && endpoints.IsForceProtectionOff(reqCtx.Method, reqCtx.Route) {
		return false
	}
	if r.Method == http.MethodPost {
		if r.ContentLength > int64(maxBodySize) {
			return false
		}
		if body, ok := r.Body.(*replayBody); ok && body != nil {
			if reader, ok := body.Reader.(*bytes.Reader); !ok || !body.complete || reader.Size() > int64(maxBodySize) {
				return false
			}
		}
	}
	return true
}

func submitFormAndServeDecoy(w http.ResponseWriter, r *http.Request, client *cloud.Client, ip string, cfg *agent.SidequestSnapshot, form *cloud.SidequestAction) bool {
	if r.Method != http.MethodPost || r.Header.Get("Content-Encoding") != "" || form.ContinuationID == "" {
		return false
	}
	fields := extractFormFields(r, cfg.MaxBodySize, form.BodyFields)
	if fields == nil || r.Context().Err() != nil {
		return false
	}

	// A slow lookup must not eat into the time to receive the response
	// from a submission that can already have updated the decoy state.
	submitCtx, cancelSubmit := context.WithTimeout(r.Context(), cfg.Timeout)
	defer cancelSubmit()
	nextAction := client.SubmitSidequestForm(submitCtx, cloud.SidequestFormSubmission{
		IPAddress: ip, ContinuationID: form.ContinuationID, BodyFields: fields,
	})
	if submitCtx.Err() != nil {
		return false
	}
	return sendDecoy(w, r, nextAction)
}

func sendDecoy(w http.ResponseWriter, r *http.Request, decoy *cloud.SidequestAction) bool {
	if r.Context().Err() != nil || decoy == nil || decoy.Kind != "decoy" || !validDecoy(decoy) {
		return false
	}
	for name, value := range decoy.Headers {
		w.Header().Set(name, value)
	}
	w.Header().Del("Content-Length")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(decoy.Status)
	if r.Method != http.MethodHead && len(decoy.Body) != 0 {
		_, _ = w.Write(decoy.Body)
	}
	return true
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

func extractFormFields(r *http.Request, limit int, allowedFields []string) map[string]string {
	// TryExtractBody already captured these bytes during inspection.
	// ReadAt never moves the reader the app receives if Sidequest falls through.
	body, _ := r.Body.(*replayBody)
	if body == nil || !body.complete {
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
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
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
