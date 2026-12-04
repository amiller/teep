package e2ee

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// testdata/near-e2ee-v4.json is test-fixtures/e2ee-v4.json of
// nearai/inference-sdk@6ab41c9 (MIT), the same file as
// tests/fixtures/e2ee-v4.json of nearai/inference-proxy@71ab6d1.
type nearV4Fixture struct {
	PadmeCases []struct {
		Input      int `json:"input"`
		Padme      int `json:"padme"`
		ReqPadded  int `json:"req_padded"`
		RespPadded int `json:"resp_padded"`
	} `json:"padme_cases"`
	Suites map[string]struct {
		ModelPrivateKeyHex string               `json:"model_private_key_hex"`
		ModelPublicKeyHex  string               `json:"model_public_key_hex"`
		ClientPubHex       string               `json:"client_public_key_header_hex"`
		EndpointPath       string               `json:"endpoint_path"`
		Model              string               `json:"model"`
		UnixSecs           uint64               `json:"unix_secs"`
		RequestNonceHex    string               `json:"request_nonce_hex"`
		ResponseSaltHex    string               `json:"response_salt_hex"`
		Request            nearV4FixtureRequest `json:"request"`
		StreamRequest      nearV4FixtureRequest `json:"stream_request"`
		JSONResponse       nearV4FixtureFrame   `json:"json_response"`
		SSE                struct {
			ResponseKeyHex string               `json:"response_key_hex"`
			Events         []nearV4FixtureFrame `json:"events"`
			End            nearV4FixtureFrame   `json:"end"`
			Abort          nearV4FixtureFrame   `json:"abort"`
		} `json:"sse"`
	} `json:"suites"`
}

type nearV4FixtureRequest struct {
	Stream          bool            `json:"stream"`
	InnerJSON       json.RawMessage `json:"inner_json"`
	AADHex          string          `json:"aad_hex"`
	SharedSecretHex string          `json:"shared_secret_hex"`
	CiphertextHex   string          `json:"ciphertext_hex"`
}

type nearV4FixtureFrame struct {
	FrameKind      NearV4Frame     `json:"frame_kind"`
	ChunkSeq       uint64          `json:"chunk_seq"`
	IsFinal        bool            `json:"is_final"`
	ResponseKeyHex string          `json:"response_key_hex"`
	AADHex         string          `json:"aad_hex"`
	Plaintext      json.RawMessage `json:"plaintext"`
	CiphertextHex  string          `json:"ciphertext_hex"`
}

func loadNearV4Fixture(t *testing.T) nearV4Fixture {
	t.Helper()
	data, err := os.ReadFile("testdata/near-e2ee-v4.json")
	if err != nil {
		t.Fatal(err)
	}
	var f nearV4Fixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sameJSON(t *testing.T, got, want []byte) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatal(err)
	}
	gb, _ := json.Marshal(g)
	wb, _ := json.Marshal(w)
	if !bytes.Equal(gb, wb) {
		t.Fatalf("JSON differs:\n got %s\nwant %s", gb, wb)
	}
}

// nearV4ServerOpen is the model side of a v4 request: it opens wire with the
// model seed and returns the shared secret, timestamp, nonce and inner JSON.
func nearV4ServerOpen(t *testing.T, seed, wire, aad []byte) (shared []byte, secs uint64, nonce, inner []byte) {
	t.Helper()
	priv, err := ed25519SeedToX25519(seed)
	if err != nil {
		t.Fatal(err)
	}
	eph, err := ecdh.X25519().NewPublicKey(wire[:32])
	if err != nil {
		t.Fatal(err)
	}
	shared, err = priv.ECDH(eph)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.NewX(deriveKeyEd25519(shared))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := aead.Open(nil, wire[32:56], wire[56:], aad)
	if err != nil {
		t.Fatalf("open request: %v", err)
	}
	n := int(binary.BigEndian.Uint32(frame[25:29]))
	if frame[0] != 4 || len(frame) != nearV4PaddedLen(29+n, nearV4RequestBlock) || !bytes.Equal(frame[29+n:], make([]byte, len(frame)-29-n)) {
		t.Fatalf("request frame is not canonical: version %d, length %d for %d", frame[0], len(frame), n)
	}
	return shared, binary.BigEndian.Uint64(frame[1:9]), frame[9:25], frame[29 : 29+n]
}

// nearV4Seal is the model side of one response frame.
func nearV4Seal(t *testing.T, s *NearV4Session, salt []byte, payload string, kind NearV4Frame, seq uint64) string {
	t.Helper()
	frame := make([]byte, nearV4PaddedLen(4+len(payload), nearV4ResponseBlock))
	binary.BigEndian.PutUint32(frame, uint32(len(payload)))
	copy(frame[4:], payload)
	aead, err := chacha20poly1305.NewX(nearV4ResponseKey(s.shared, salt, s.reply, s.nonce))
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	ct := aead.Seal(nil, nonce, frame, nearV4ResponseAAD(s.reply, s.nonce, salt, s.path, s.stream, kind, seq, kind != NearV4Event))
	return hex.EncodeToString(append(append(append([]byte(nil), salt...), nonce...), ct...))
}

func TestNearV4Padme(t *testing.T) {
	for _, c := range loadNearV4Fixture(t).PadmeCases {
		if padme(c.Input) != c.Padme || nearV4PaddedLen(c.Input, nearV4RequestBlock) != c.ReqPadded || nearV4PaddedLen(c.Input, nearV4ResponseBlock) != c.RespPadded {
			t.Errorf("padme(%d) = %d, %d, %d; want %d, %d, %d", c.Input, padme(c.Input),
				nearV4PaddedLen(c.Input, nearV4RequestBlock), nearV4PaddedLen(c.Input, nearV4ResponseBlock), c.Padme, c.ReqPadded, c.RespPadded)
		}
	}
}

// TestNearV4Vectors checks the request AAD, request frame and every response
// frame kind against NEAR's cross-language vectors of the Ed25519 suite.
func TestNearV4Vectors(t *testing.T) {
	v := loadNearV4Fixture(t).Suites["ed25519"]
	reply, nonce, salt := mustHex(t, v.ClientPubHex), mustHex(t, v.RequestNonceHex), mustHex(t, v.ResponseSaltHex)
	for _, req := range []nearV4FixtureRequest{v.Request, v.StreamRequest} {
		aad := nearV4RequestAAD(reply, v.EndpointPath, v.Model, req.Stream)
		if hex.EncodeToString(aad) != req.AADHex {
			t.Fatalf("request AAD = %x, want %s", aad, req.AADHex)
		}
		shared, secs, gotNonce, inner := nearV4ServerOpen(t, mustHex(t, v.ModelPrivateKeyHex), mustHex(t, req.CiphertextHex), aad)
		if hex.EncodeToString(shared) != req.SharedSecretHex || secs != v.UnixSecs || !bytes.Equal(gotNonce, nonce) {
			t.Fatalf("request frame header differs: shared %x secs %d nonce %x", shared, secs, gotNonce)
		}
		sameJSON(t, inner, req.InnerJSON)
		// The client frame of the same inner JSON has the fixture's layout.
		ours := nearV4RequestFrame(inner, time.Unix(int64(v.UnixSecs), 0), nonce)
		if len(ours) != nearV4PaddedLen(29+len(inner), nearV4RequestBlock) || ours[0] != 4 {
			t.Fatalf("client request frame length %d", len(ours))
		}
	}

	r := v.JSONResponse
	session := &NearV4Session{reply: reply, shared: mustHex(t, v.Request.SharedSecretHex), nonce: nonce, path: v.EndpointPath}
	if got := nearV4ResponseKey(session.shared, salt, reply, nonce); hex.EncodeToString(got) != r.ResponseKeyHex {
		t.Fatalf("response key = %x, want %s", got, r.ResponseKeyHex)
	}
	if got := nearV4ResponseAAD(reply, nonce, salt, v.EndpointPath, false, r.FrameKind, r.ChunkSeq, r.IsFinal); hex.EncodeToString(got) != r.AADHex {
		t.Fatalf("response AAD = %x, want %s", got, r.AADHex)
	}
	body, _ := json.Marshal(map[string]any{"id": "x", "object": "chat.completion", "usage": map[string]int{"total_tokens": 12}, "encrypted_response": r.CiphertextHex})
	payload, err := OpenNearV4Response(body, session)
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, payload, r.Plaintext)

	streamShared := mustHex(t, v.StreamRequest.SharedSecretHex)
	if got := nearV4ResponseKey(streamShared, salt, reply, nonce); hex.EncodeToString(got) != v.SSE.ResponseKeyHex {
		t.Fatalf("stream response key = %x, want %s", got, v.SSE.ResponseKeyHex)
	}
	line := func(field, ct string) string {
		b, _ := json.Marshal(map[string]string{"id": "chatcmpl-v4-sse", "object": "chat.completion.chunk", field: ct})
		return "data: " + string(b) + "\n\n"
	}
	var sse strings.Builder
	for _, e := range v.SSE.Events {
		sse.WriteString(line("encrypted_event", e.CiphertextHex))
	}
	sse.WriteString(line("encrypted_end", v.SSE.End.CiphertextHex) + "data: [DONE]\n\n")
	var events [][]byte
	stream := &NearV4Session{reply: reply, shared: streamShared, nonce: nonce, path: v.EndpointPath, stream: true}
	if err := ReadNearV4Stream(strings.NewReader(sse.String()), stream, func(p []byte) error { events = append(events, p); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(events) != len(v.SSE.Events) {
		t.Fatalf("got %d events", len(events))
	}
	for i, e := range v.SSE.Events {
		sameJSON(t, events[i], e.Plaintext)
	}

	aborted := &NearV4Session{reply: reply, shared: streamShared, nonce: nonce, path: v.EndpointPath, stream: true}
	abort := line("encrypted_event", v.SSE.Events[0].CiphertextHex) + line("encrypted_abort", v.SSE.Abort.CiphertextHex)
	err = ReadNearV4Stream(strings.NewReader(abort), aborted, func([]byte) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "aborted") || !strings.Contains(err.Error(), "upstream_error") {
		t.Fatalf("abort: %v", err)
	}
}

func newNearV4Model(t *testing.T) (seed []byte, key NearModelKey) {
	t.Helper()
	seed = make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	key, err := ParseNearModelKey(hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	return seed, key
}

// TestEncryptNearV4WholeBody checks that the whole request, tools included,
// reaches the model inside one envelope bound to the reply key, path, model
// and stream flag, with the encryptor's cache salt when the client sent none.
func TestEncryptNearV4WholeBody(t *testing.T) {
	seed, key := newNearV4Model(t)
	for _, tc := range []struct {
		body, salt string
		stream     bool
	}{
		{`{"model":"m","stream":true,"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"get_time","description":"d","parameters":{"type":"object"}}}]}`, "teep-salt", true},
		{`{"model":"m","messages":[{"role":"user","content":"hi"}],"cache_salt":"client"}`, "client", false},
	} {
		out, s, err := EncryptNearV4([]byte(tc.body), key, EndpointChat, "teep-salt")
		if err != nil {
			t.Fatal(err)
		}
		var outer map[string]json.RawMessage
		if err := json.Unmarshal(out, &outer); err != nil {
			t.Fatal(err)
		}
		if len(outer) != 3 || string(outer["model"]) != `"m"` || string(outer["stream"]) != strconv.FormatBool(tc.stream) || s.Stream() != tc.stream {
			t.Fatalf("outer envelope %s", out)
		}
		var ct string
		if err := json.Unmarshal(outer["encrypted_request"], &ct); err != nil {
			t.Fatal(err)
		}
		shared, secs, nonce, inner := nearV4ServerOpen(t, seed, mustHex(t, ct), nearV4RequestAAD(s.reply, "/v1/chat/completions", "m", tc.stream))
		if !bytes.Equal(shared, s.shared) || !bytes.Equal(nonce, s.nonce) || time.Since(time.Unix(int64(secs), 0)).Abs() > time.Minute {
			t.Fatal("request frame does not match the session")
		}
		var got, want map[string]json.RawMessage
		_ = json.Unmarshal(inner, &got)
		_ = json.Unmarshal([]byte(tc.body), &want)
		if string(got["cache_salt"]) != `"`+tc.salt+`"` {
			t.Fatalf("cache_salt = %s, want %s", got["cache_salt"], tc.salt)
		}
		delete(got, "cache_salt")
		delete(want, "cache_salt")
		g, _ := json.Marshal(got)
		w, _ := json.Marshal(want)
		sameJSON(t, g, w)
		// The model rejects the envelope under another reply key.
		other, _, _ := ed25519.GenerateKey(rand.Reader)
		aead, _ := chacha20poly1305.NewX(deriveKeyEd25519(shared))
		wire := mustHex(t, ct)
		if _, err := aead.Open(nil, wire[32:56], wire[56:], nearV4RequestAAD(other, "/v1/chat/completions", "m", tc.stream)); err == nil {
			t.Fatal("envelope opened under another reply key")
		}
	}
}

func TestEncryptNearV4Refuses(t *testing.T) {
	_, key := newNearV4Model(t)
	for _, tc := range []struct {
		endpoint EndpointType
		body     string
	}{
		{EndpointCompletions, `{"model":"m","prompt":"p"}`},
		{EndpointResponses, `{"model":"m","input":"p"}`},
		{EndpointAudio, `{"model":"m"}`},
		{EndpointEmbeddings, `{"model":"m","input":"x","stream":true}`},
		{EndpointChat, `{"model":"m","model":"n","messages":[]}`},
		{EndpointChat, `{"messages":[]}`},
		{EndpointChat, `{"model":"m","stream":"yes","messages":[]}`},
	} {
		if _, _, err := EncryptNearV4([]byte(tc.body), key, tc.endpoint, "s"); err == nil {
			t.Errorf("%s %s: encrypted", tc.endpoint, tc.body)
		}
	}
	if _, _, err := EncryptNearV4([]byte(`{"model":"m"}`), key, EndpointCompletions, "s"); !errors.Is(err, ErrEndpointNotCovered) {
		t.Errorf("completions: %v", err)
	}
	if _, _, err := EncryptNearV4([]byte(`{"model":"m","input":"x"}`), NearModelKey{}, EndpointEmbeddings, "s"); err == nil {
		t.Error("zero key encrypted")
	}
}

// TestRelayNearV4Stream checks the relayed stream and the failures that must
// withhold [DONE].
func TestRelayNearV4Stream(t *testing.T) {
	_, key := newNearV4Model(t)
	newSession := func() *NearV4Session {
		_, s, err := EncryptNearV4([]byte(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`), key, EndpointChat, "s")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	salt, otherSalt := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16)
	ev := func(i int) string {
		return fmt.Sprintf(`{"id":"c","choices":[{"index":0,"delta":{"content":"p%d"}}]}`, i)
	}
	frame := func(field, ct string) string {
		return `data: {"id":"c","object":"chat.completion.chunk","` + field + `":"` + ct + `"}` + "\n\n"
	}
	build := func(s *NearV4Session, parts ...func(*NearV4Session) string) string {
		var b strings.Builder
		for _, p := range parts {
			b.WriteString(p(s))
		}
		return b.String()
	}
	event := func(i int, seq uint64, sl []byte) func(*NearV4Session) string {
		return func(s *NearV4Session) string {
			return frame("encrypted_event", nearV4Seal(t, s, sl, ev(i), NearV4Event, seq))
		}
	}
	end := func(count, seq uint64) func(*NearV4Session) string {
		return func(s *NearV4Session) string {
			return frame("encrypted_end", nearV4Seal(t, s, salt, fmt.Sprintf(`{"chunk_count":%d}`, count), NearV4End, seq))
		}
	}
	raw := func(text string) func(*NearV4Session) string { return func(*NearV4Session) string { return text } }
	done := raw("data: [DONE]\n\n")

	s := newSession()
	rec := httptest.NewRecorder()
	stats, err := RelayNearV4(t.Context(), rec, strings.NewReader(build(s, raw(": keepalive\n\n"), event(0, 0, salt), event(1, 1, salt), end(2, 2), done)), s)
	if err != nil {
		t.Fatal(err)
	}
	want := "data: " + ev(0) + "\n\ndata: " + ev(1) + "\n\ndata: [DONE]\n\n"
	if rec.Body.String() != want || stats.Chunks != 2 || !stats.EndMarkerSeen || s.DecryptedFields() != 3 {
		t.Fatalf("relayed %q, stats %+v", rec.Body.String(), stats)
	}

	for name, parts := range map[string][]func(*NearV4Session) string{
		"no end frame":    {event(0, 0, salt), done},
		"wrong count":     {event(0, 0, salt), end(2, 1), done},
		"out of order":    {event(1, 1, salt), event(0, 0, salt), end(2, 2), done},
		"other salt":      {event(0, 0, salt), event(1, 1, otherSalt), end(2, 2), done},
		"no [DONE]":       {event(0, 0, salt), end(1, 1)},
		"data after end":  {event(0, 0, salt), end(1, 1), event(1, 1, salt), done},
		"plaintext chunk": {raw(`data: {"choices":[{"delta":{"content":"x"}}]}` + "\n\n"), done},
		"plaintext error": {event(0, 0, salt), raw(`data: {"error":{"message":"x"}}` + "\n\n")},
		"error event":     {event(0, 0, salt), raw("event: error\ndata: {}\n\n")},
		"extra outer key": {raw(`data: {"choices":[],"encrypted_event":"00"}` + "\n\n")},
		"two ciphertexts": {raw(`data: {"encrypted_event":"00","encrypted_end":"00"}` + "\n\n")},
		"non-stream frame kind": {func(s *NearV4Session) string {
			return frame("encrypted_response", nearV4Seal(t, s, salt, ev(0), NearV4Response, 0))
		}},
		"tampered": {func(s *NearV4Session) string {
			return frame("encrypted_event", "ff"+nearV4Seal(t, s, salt, ev(0), NearV4Event, 0)[2:])
		}, end(1, 1), done},
		"abort": {event(0, 0, salt), func(s *NearV4Session) string {
			return frame("encrypted_abort", nearV4Seal(t, s, salt, `{"chunk_count":1,"error":{"message":"m","type":"upstream_error","code":502}}`, NearV4Abort, 1))
		}},
	} {
		s := newSession()
		rec := httptest.NewRecorder()
		if _, err := RelayNearV4(t.Context(), rec, strings.NewReader(build(s, parts...)), s); !errors.Is(err, ErrRelayFailed) {
			t.Errorf("%s: err %v", name, err)
		}
		if strings.Contains(rec.Body.String(), "[DONE]") {
			t.Errorf("%s: relayed [DONE]: %q", name, rec.Body.String())
		}
	}
}

func TestRelayNearV4NonStream(t *testing.T) {
	_, key := newNearV4Model(t)
	salt := bytes.Repeat([]byte{1}, 16)
	resp := `{"id":"c","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"hi","tool_calls":[{"id":"t","type":"function","function":{"name":"f","arguments":"{}"}}]}}]}`
	for name, tc := range map[string]struct {
		body func(*NearV4Session) string
		ok   bool
	}{
		"ok": {func(s *NearV4Session) string {
			return `{"id":"c","usage":{"prompt_tokens":1},"encrypted_response":"` + nearV4Seal(t, s, salt, resp, NearV4Response, 0) + `"}`
		}, true},
		"extra key": {func(s *NearV4Session) string {
			return `{"choices":[],"encrypted_response":"` + nearV4Seal(t, s, salt, resp, NearV4Response, 0) + `"}`
		}, false},
		"event kind": {func(s *NearV4Session) string {
			return `{"encrypted_event":"` + nearV4Seal(t, s, salt, resp, NearV4Event, 0) + `"}`
		}, false},
		"plaintext": {func(*NearV4Session) string { return resp }, false},
	} {
		_, s, err := EncryptNearV4([]byte(`{"model":"m","messages":[]}`), key, EndpointChat, "s")
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		_, err = RelayNearV4(t.Context(), rec, strings.NewReader(tc.body(s)), s)
		if tc.ok != (err == nil) {
			t.Fatalf("%s: err %v", name, err)
		}
		if tc.ok && rec.Body.String() != resp {
			t.Fatalf("%s: relayed %q", name, rec.Body.String())
		}
	}
}

func TestNearV4SessionZero(t *testing.T) {
	_, key := newNearV4Model(t)
	_, s, err := EncryptNearV4([]byte(`{"model":"m","input":"x"}`), key, EndpointEmbeddings, "s")
	if err != nil {
		t.Fatal(err)
	}
	shared := s.shared
	s.Zero()
	if !bytes.Equal(shared, make([]byte, len(shared))) {
		t.Fatal("shared secret not zeroed")
	}
	if _, err := s.Open("00", NearV4Response); err == nil {
		t.Fatal("zeroed session opened a frame")
	}
}
