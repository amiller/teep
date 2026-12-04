package e2ee

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// nearV4OuterMeta are the plaintext keys that inference-proxy may put beside
// a v4 ciphertext (build_outer_metadata). teep relays none of them.
var nearV4OuterMeta = map[string]bool{"id": true, "object": true, "created": true, "model": true, "service_tier": true, "usage": true}

var nearV4Fields = map[string]NearV4Frame{
	"encrypted_response": NearV4Response,
	"encrypted_event":    NearV4Event,
	"encrypted_end":      NearV4End,
	"encrypted_abort":    NearV4Abort,
}

// nearV4Outer returns the frame kind and ciphertext of one outer JSON
// object. It fails on any key other than the plaintext metadata and exactly
// one ciphertext field.
func nearV4Outer(data []byte) (NearV4Frame, string, error) {
	if err := jsonstrict.ValidateUniqueFields(data); err != nil {
		return 0, "", fmt.Errorf("v4 outer object: %w", err)
	}
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(data, &outer); err != nil {
		return 0, "", fmt.Errorf("v4 outer object: %w", err)
	}
	var kind NearV4Frame
	var ciphertext string
	for key, raw := range outer {
		if nearV4OuterMeta[key] {
			continue
		}
		k, ok := nearV4Fields[key]
		if !ok || kind != 0 {
			return 0, "", fmt.Errorf("unexpected key %q in v4 outer object", key)
		}
		if err := json.Unmarshal(raw, &ciphertext); err != nil {
			return 0, "", fmt.Errorf("v4 %s is not a string", key)
		}
		kind = k
	}
	if kind == 0 {
		return 0, "", errors.New("v4 outer object has no ciphertext")
	}
	return kind, ciphertext, nil
}

// openNearV4 opens the next frame, which must be of kind want.
func openNearV4(session *NearV4Session, data []byte, want ...NearV4Frame) (NearV4Frame, []byte, error) {
	kind, ciphertext, err := nearV4Outer(data)
	if err != nil {
		return 0, nil, err
	}
	if !slices.Contains(want, kind) {
		return 0, nil, fmt.Errorf("unexpected v4 frame kind %d", kind)
	}
	payload, err := session.Open(ciphertext, kind)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrDecryptionFailed, err)
	}
	if !json.Valid(payload) || bytes.ContainsAny(payload, "\r\n") {
		return 0, nil, fmt.Errorf("%w: v4 frame payload is not one-line JSON", ErrDecryptionFailed)
	}
	return kind, payload, nil
}

// nearV4Terminal is the payload of an end or abort frame.
type nearV4Terminal struct {
	ChunkCount *uint64 `json:"chunk_count"`
	Error      *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    *int   `json:"code"`
	} `json:"error,omitempty"`
}

// ReadNearV4Stream reads a v4 SSE response and calls emit with each
// authenticated event payload, in order. It returns nil only after an
// authenticated end frame whose chunk_count equals the events emitted,
// followed by [DONE] and the end of the body. Blank lines and comments are
// dropped; any other line fails. An authenticated abort frame fails.
func ReadNearV4Stream(body io.Reader, session *NearV4Session, emit func([]byte) error) error {
	if !session.stream {
		return errors.New("NEAR E2EE v4 request was not streaming")
	}
	scanner, cleanup := NewSSEScanner(body)
	defer cleanup()
	ended := false
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, ":") {
			continue
		}
		data, ok := SSEData(line)
		if !ok {
			return errors.New("unexpected SSE line in v4 stream")
		}
		if data == "[DONE]" {
			if !ended {
				return fmt.Errorf("%w: v4 stream sent [DONE] without an authenticated end frame", ErrDecryptionFailed)
			}
			return FinishSSE(scanner)
		}
		if ended {
			return errors.New("v4 stream data after end frame")
		}
		count := session.Count()
		kind, payload, err := openNearV4(session, []byte(data), NearV4Event, NearV4End, NearV4Abort)
		if err != nil {
			return err
		}
		if kind == NearV4Event {
			if err := emit(payload); err != nil {
				return err
			}
			continue
		}
		var t nearV4Terminal
		if _, _, err := jsonstrict.Unmarshal(payload, &t); err != nil || t.ChunkCount == nil {
			return fmt.Errorf("%w: malformed v4 terminal frame", ErrDecryptionFailed)
		}
		if *t.ChunkCount != count {
			return fmt.Errorf("%w: v4 terminal frame counts %d events, received %d", ErrDecryptionFailed, *t.ChunkCount, count)
		}
		if kind == NearV4Abort {
			if t.Error == nil {
				return errors.New("v4 stream aborted")
			}
			return fmt.Errorf("v4 stream aborted by the model: %s (code %v)", t.Error.Type, t.Error.Code)
		}
		if t.Error != nil {
			return fmt.Errorf("%w: v4 end frame carries an error", ErrDecryptionFailed)
		}
		ended = true
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return errors.New("v4 stream ended before [DONE]")
}

// OpenNearV4Response authenticates a non-streaming v4 response body and
// returns the inner JSON.
func OpenNearV4Response(body []byte, session *NearV4Session) ([]byte, error) {
	if session.stream {
		return nil, errors.New("NEAR E2EE v4 request was streaming")
	}
	_, payload, err := openNearV4(session, bytes.TrimSpace(body), NearV4Response)
	return payload, err
}

// RelayNearV4 relays a v4 response as plaintext OpenAI JSON or SSE. A stream
// gets data: [DONE] only after its authenticated end frame.
func RelayNearV4(ctx context.Context, w http.ResponseWriter, body io.Reader, session *NearV4Session) (StreamStats, error) {
	var stats StreamStats
	if !session.stream {
		data, err := io.ReadAll(io.LimitReader(body, MaxNonStreamResponseBytes+1))
		if err == nil && len(data) > MaxNonStreamResponseBytes {
			err = errors.New("upstream response exceeds 10 MiB")
		}
		var payload []byte
		if err == nil {
			payload, err = OpenNearV4Response(data, session)
		}
		if err != nil {
			http.Error(w, "response decryption failed", http.StatusBadGateway)
			return stats, fmt.Errorf("%w: %w", ErrRelayFailed, err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
		return stats, nil
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return stats, fmt.Errorf("%w: streaming not supported", ErrRelayFailed)
	}
	started := false
	start := func() {
		if !started {
			started = true
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("X-Accel-Buffering", "no")
			w.WriteHeader(http.StatusOK)
		}
	}
	var first time.Time
	err := ReadNearV4Stream(body, session, func(payload []byte) error {
		start()
		fmt.Fprintf(w, "data: %s\n\n", payload)
		flusher.Flush()
		stats.Forwarded++
		stats.recordChunk(string(payload), &first)
		notifyChunk(ctx, len(payload))
		return nil
	})
	if err != nil {
		if started {
			WriteSSEError(w, flusher, "stream response processing failed")
		} else {
			http.Error(w, "stream response processing failed", http.StatusBadGateway)
		}
		return stats, fmt.Errorf("%w: %w", ErrRelayFailed, err)
	}
	start()
	stats.EndMarkerSeen = true
	fmt.Fprint(w, "data: [DONE]\n\n")
	flusher.Flush()
	return stats, nil
}
