package timestamp

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
)

const (
	timestampQueryMediaType = "application/timestamp-query"
	timestampReplyMediaType = "application/timestamp-reply"
)

// ServeHTTP accepts RFC 3161 POST requests. A valid HTTP exchange returns
// a timestamp reply with HTTP 200, including timestamp protocol rejections.
// HTTP framing and media-type failures use HTTP error status codes. The
// application configures routing, authentication and server timeouts.
func (s *TSA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Context().Err() != nil {
		return
	}

	w.Header().Set(lexicon.HeaderCacheControl, lexicon.CacheDirectiveNoStore)
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if s == nil || s.cert == nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	if status := checkTSAHTTPRequest(r, s.maxRequestBytes); status != 0 {
		if status == http.StatusMethodNotAllowed {
			w.Header().Set("Allow", http.MethodPost)
		}

		http.Error(w, http.StatusText(status), status)

		return
	}

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(s.maxRequestBytes)))
	if r.Context().Err() != nil {
		return
	}

	if err != nil {
		status := http.StatusBadRequest

		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			status = http.StatusRequestEntityTooLarge
		}

		http.Error(w, http.StatusText(status), status)

		return
	}

	if r.ContentLength >= 0 && r.ContentLength != int64(len(raw)) {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}

	reply, err := s.Respond(r.Context(), raw)
	if r.Context().Err() != nil {
		return
	}

	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.Header().Set(lexicon.HeaderContentType, timestampReplyMediaType)
	w.Header().Set(lexicon.HeaderContentLength, strconv.Itoa(len(reply)))
	_, _ = w.Write(reply)
}

func checkTSAHTTPRequest(r *http.Request, maxBytes int) int {
	if r.Method != http.MethodPost {
		return http.StatusMethodNotAllowed
	}

	types := r.Header.Values(lexicon.HeaderContentType)
	if len(types) != 1 {
		return http.StatusUnsupportedMediaType
	}

	mediaType, _, err := mime.ParseMediaType(types[0])
	if err != nil || mediaType != timestampQueryMediaType {
		return http.StatusUnsupportedMediaType
	}

	codings := r.Header.Values(lexicon.HeaderContentEncoding)
	if len(codings) > 1 || len(codings) == 1 && !strings.EqualFold(strings.TrimSpace(codings[0]), lexicon.ContentCodingIdentity) {
		return http.StatusUnsupportedMediaType
	}

	if r.ContentLength > int64(maxBytes) {
		return http.StatusRequestEntityTooLarge
	}

	if r.Body == nil {
		return http.StatusBadRequest
	}

	return 0
}
