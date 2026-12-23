package http

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/AikidoSec/firewall-go/internal/log"
)

// TryExtractBodyWithSize returns parsed body data and the number of bytes captured.
// It tries both JSON and form parsers so inspection does not depend on Content-Type.
func TryExtractBodyWithSize(req *http.Request) (any, int64) {
	if req.Body == nil || req.Body == http.NoBody {
		return copyParsedFormBody(req), 0
	}

	originalBody := req.Body
	var buf bytes.Buffer
	tracked := &bodyReadTracker{Reader: originalBody}
	tee := io.TeeReader(tracked, &buf)
	bodyFromJSON := ExtractJSONFromReader(tee)

	// Drain any remaining bytes to ensure full body is available in request.
	// Ignore error - we still need to restore the request body. A body limit
	// error is kept by the tracker and replayed once the captured bytes are read.
	_, _ = io.Copy(io.Discard, tee)
	body := buf.Bytes()
	size := int64(len(body))

	req.Body = &replayBody{
		Reader:   bytes.NewReader(body),
		Closer:   originalBody,
		complete: tracked.complete && !tracked.failed,
		limitErr: tracked.limitErr,
	}
	if len(body) == 0 {
		// Outer middleware may have already parsed and consumed the body.
		return copyParsedFormBody(req), 0
	}

	// Parse only a private request so downstream middleware can still control
	// the application's form parsing. Clone copies existing form state, which
	// must be cleared on the inspection copy to inspect the captured body.
	inspectionReq := req.Clone(req.Context())
	inspectionReq.Body = io.NopCloser(bytes.NewReader(body))
	inspectionReq.Form = nil
	inspectionReq.PostForm = nil
	inspectionReq.MultipartForm = nil
	bodyFromForm := tryExtractFormBody(inspectionReq)

	if bodyFromJSON != nil && bodyFromForm != nil {
		return []any{bodyFromJSON, bodyFromForm}, size
	}
	if bodyFromJSON != nil {
		return bodyFromJSON, size
	}
	return bodyFromForm, size
}

// copyParsedFormBody retains fields parsed by upstream middleware without
// sharing mutable form values or taking ownership of its multipart files.
func copyParsedFormBody(req *http.Request) any {
	form := req.PostForm
	if len(form) == 0 && req.MultipartForm != nil {
		form = req.MultipartForm.Value
	}
	if len(form) == 0 {
		return nil
	}
	copy := make(url.Values, len(form))
	for key, values := range form {
		copy[key] = append([]string(nil), values...)
	}
	return copy
}

// replayBody reads captured bytes while preserving the original body's Close.
// If the original body hit a size limit, the replay ends with that error
// instead of io.EOF so the application still rejects the request.
type replayBody struct {
	io.Reader
	io.Closer
	complete bool
	limitErr error
}

// Read returns the limit error together with the last captured bytes, as
// http.MaxBytesReader does, so a handler that stops after that read sees it.
func (r *replayBody) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if r.limitErr == nil || (err != nil && err != io.EOF) {
		return n, err
	}
	if remaining, ok := r.Reader.(interface{ Len() int }); ok && err == nil && remaining.Len() > 0 {
		return n, nil
	}
	return n, r.limitErr
}

// Track errors during both JSON inspection and draining. A parser may consume
// an error before the drain gets a chance to observe it.
type bodyReadTracker struct {
	io.Reader
	complete bool
	failed   bool
	limitErr error
}

func (r *bodyReadTracker) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == io.EOF {
		r.complete = true
	} else if err != nil {
		r.failed = true
		var limitErr *http.MaxBytesError
		if r.limitErr == nil && errors.As(err, &limitErr) {
			r.limitErr = err
		}
	}
	return n, err
}

// tryExtractFormBody attempts to extract form data (urlencoded or multipart)
func tryExtractFormBody(req *http.Request) url.Values {
	err := req.ParseMultipartForm(32 << 20) // #nosec G120 -- parses a private request backed by captured bytes.
	if req.MultipartForm != nil {
		defer func() {
			if cleanupErr := req.MultipartForm.RemoveAll(); cleanupErr != nil {
				log.Debug("error cleaning up multipart form", slog.Any("error", cleanupErr))
			}
		}()
	}
	if err != nil && !errors.Is(err, http.ErrNotMultipart) {
		log.Debug("error on parse multipart form", slog.Any("error", err))
		return nil
	}

	if len(req.PostForm) == 0 {
		return nil
	}

	return req.PostForm
}
