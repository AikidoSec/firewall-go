package http

import (
	"bytes"
	"context"
	"net/http"
	"strings"

	"github.com/AikidoSec/firewall-go/internal/sidequest"
)

type skipSidequestKey struct{}

// TrySidequest serves a decoy before the app handler runs, if one is available.
func TrySidequest(w http.ResponseWriter, r *http.Request, ip string) bool {
	if r.URL == nil || r.Context().Value(skipSidequestKey{}) != nil {
		return false
	}
	path := r.URL.EscapedPath()
	if strings.HasPrefix(r.RequestURI, "/") {
		path, _, _ = strings.Cut(r.RequestURI, "?")
	}

	decoy, skipDownstream := sidequest.Resolve(r.Context(), sidequest.Request{
		IP: ip, Method: r.Method, Path: path, Header: r.Header.Get,
		ReadBody: func(limit int) []byte { return readSidequestBody(r, limit) },
	})
	if skipDownstream {
		// Carry the attempt or capacity skip downstream even if middleware sets its own firewall context.
		*r = *r.WithContext(context.WithValue(r.Context(), skipSidequestKey{}, true))
	}
	if decoy == nil {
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

func readSidequestBody(r *http.Request, limit int) []byte {
	// Body extraction already captured these bytes. ReadAt leaves the app's reader untouched.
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
	return data
}
