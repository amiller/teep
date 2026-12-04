package e2ee

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// NEAR E2EE v4 (nearai/inference-proxy src/encryption_v4.rs) encrypts the
// whole request JSON to the model key and authenticates every response frame
// under a key derived from the request's X25519 shared secret.
const (
	nearV4RequestDomain     = "nearai-e2ee-request-v4"
	nearV4ResponseDomain    = "nearai-e2ee-response-v4"
	nearV4ResponseKeyDomain = "nearai-e2ee-response-key-v4"
	nearV4SuiteEd25519      = 0x02
	nearV4RequestBlock      = 256
	nearV4ResponseBlock     = 64
	nearV4SaltSize          = 16
	nearV4NonceSize         = 16
)

// NearV4Frame is the frame kind that a v4 response AAD binds.
type NearV4Frame byte

// The frame kinds: a whole non-streaming response, one SSE event, the end
// frame that counts the events, and an authenticated mid-stream abort.
const (
	NearV4Response NearV4Frame = 1
	NearV4Event    NearV4Frame = 2
	NearV4End      NearV4Frame = 3
	NearV4Abort    NearV4Frame = 4
)

// nearV4Paths are the endpoints that v4 covers through the NEAR gateway.
// /v1/completions is Direct-only; /v1/responses, multipart uploads and
// privacy routes are refused under v4.
var nearV4Paths = map[EndpointType]string{
	EndpointChat:       "/v1/chat/completions",
	EndpointEmbeddings: "/v1/embeddings",
	EndpointImages:     "/v1/images/generations",
	EndpointRerank:     "/v1/rerank",
	EndpointScore:      "/v1/score",
}

// NearV4Covers reports whether NEAR E2EE v4 through the gateway covers endpoint.
func NearV4Covers(endpoint EndpointType) bool {
	_, ok := nearV4Paths[endpoint]
	return ok
}

// padme returns the Padme length of n.
func padme(n int) int {
	if n <= 1 {
		return n
	}
	e := bitLen(n) - 1
	z := e - bitLen(e)
	if z <= 0 {
		return n
	}
	mask := 1<<z - 1
	return (n + mask) &^ mask
}

func bitLen(n int) int {
	l := 0
	for ; n > 0; n >>= 1 {
		l++
	}
	return l
}

// nearV4PaddedLen rounds n up to its Padme bucket aligned to block.
func nearV4PaddedLen(n, block int) int {
	p := max(padme(n), block)
	return (p + block - 1) / block * block
}

func nearV4RequestAAD(reply []byte, path, model string, stream bool) []byte {
	aad := append([]byte(nearV4RequestDomain), nearV4SuiteEd25519)
	aad = append(aad, reply...)
	aad = append(append(aad, 0), path...)
	aad = append(append(aad, 0), model...)
	return append(aad, 0, boolByte(stream))
}

func nearV4ResponseAAD(reply, nonce, salt []byte, path string, stream bool, kind NearV4Frame, seq uint64, final bool) []byte {
	aad := append([]byte(nearV4ResponseDomain), nearV4SuiteEd25519)
	aad = append(aad, reply...)
	aad = append(append(aad, 0), nonce...)
	aad = append(append(aad, 0), salt...)
	aad = append(append(aad, 0), path...)
	aad = append(aad, 0, boolByte(stream), 0, byte(kind), 0)
	aad = binary.BigEndian.AppendUint64(aad, seq)
	return append(aad, boolByte(final))
}

func nearV4ResponseKey(shared, salt, reply, nonce []byte) []byte {
	info := append([]byte(nearV4ResponseKeyDomain), nearV4SuiteEd25519)
	info = append(append(info, reply...), 0)
	info = append(info, nonce...)
	key := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, salt, info), key); err != nil {
		panic(fmt.Sprintf("BUG: hkdf expand: %v", err))
	}
	return key
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// nearV4RequestFrame is 0x04 || unix_secs_u64 || nonce_16 || len_u32 || json || zero padding.
func nearV4RequestFrame(inner []byte, now time.Time, nonce []byte) []byte {
	n := 1 + 8 + nearV4NonceSize + 4 + len(inner)
	frame := make([]byte, 0, nearV4PaddedLen(n, nearV4RequestBlock))
	frame = append(frame, 4)
	frame = binary.BigEndian.AppendUint64(frame, uint64(now.Unix())) //nolint:gosec // wall clock is after 1970
	frame = append(frame, nonce...)
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(inner))) //nolint:gosec // callers bound the request size
	frame = append(frame, inner...)
	return frame[:cap(frame)]
}

// nearV4Unpad checks the canonical Padme length and zero padding of a
// response frame (len_u32 || json || zero padding) and returns the JSON.
func nearV4Unpad(frame []byte) ([]byte, error) {
	if len(frame) < 4 {
		return nil, errors.New("v4 response frame too short")
	}
	n := int(binary.BigEndian.Uint32(frame))
	if n > len(frame)-4 || len(frame) != nearV4PaddedLen(4+n, nearV4ResponseBlock) {
		return nil, errors.New("v4 response frame length is not canonical")
	}
	for _, b := range frame[4+n:] {
		if b != 0 {
			return nil, errors.New("v4 response frame padding is not zero")
		}
	}
	return frame[4 : 4+n], nil
}

// NearV4Session is the state of one NEAR E2EE v4 request and its response.
// One relay goroutine opens the frames; DecryptedFields may be read
// concurrently.
type NearV4Session struct {
	reply  []byte // client Ed25519 public key, sent as X-Client-Pub-Key
	shared []byte // request X25519 shared secret
	nonce  []byte // request_nonce
	path   string
	stream bool

	salt, key []byte // response salt pinned by the first frame, and its key
	seq       uint64 // next expected chunk_seq
	opened    atomic.Int64
}

// EncryptNearV4 encrypts body for endpoint as one NEAR E2EE v4 envelope to
// key, which must come from verified attestation. For chat it adds
// cacheSalt as the inner cache_salt when the client sent none, so that the
// gateway cannot reproduce the engine's prefix-cache namespace.
func EncryptNearV4(body []byte, key NearModelKey, endpoint EndpointType, cacheSalt string) ([]byte, *NearV4Session, error) {
	path, ok := nearV4Paths[endpoint]
	if !ok {
		return nil, nil, fmt.Errorf("NEAR E2EE v4: endpoint %q: %w", endpoint, ErrEndpointNotCovered)
	}
	if key.x25519 == nil {
		return nil, nil, errors.New("NEAR E2EE v4 requires a validated model key")
	}
	if err := jsonstrict.ValidateUniqueFields(body); err != nil {
		return nil, nil, fmt.Errorf("NEAR E2EE v4 request: %w", err)
	}
	var inner map[string]json.RawMessage
	if err := json.Unmarshal(body, &inner); err != nil {
		return nil, nil, fmt.Errorf("NEAR E2EE v4 request: %w", err)
	}
	var model string
	if err := json.Unmarshal(inner["model"], &model); err != nil || model == "" {
		return nil, nil, errors.New("NEAR E2EE v4 request requires a string model")
	}
	var stream bool
	if raw, ok := inner["stream"]; ok && !IsJSONNull(raw) {
		if err := json.Unmarshal(raw, &stream); err != nil {
			return nil, nil, errors.New("NEAR E2EE v4 request stream must be a boolean")
		}
	}
	if stream && endpoint != EndpointChat {
		return nil, nil, fmt.Errorf("NEAR E2EE v4 does not stream endpoint %q", endpoint)
	}
	if endpoint == EndpointChat && (inner["cache_salt"] == nil || IsJSONNull(inner["cache_salt"])) {
		if cacheSalt == "" {
			return nil, nil, errors.New("NEAR E2EE v4 chat requires a cache salt")
		}
		inner["cache_salt"], _ = json.Marshal(cacheSalt) //nolint:errchkjson // strings always marshal
		body, _ = json.Marshal(inner)                    //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	clear(priv)
	nonce := make([]byte, nearV4NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("generate request nonce: %w", err)
	}
	frame := nearV4RequestFrame(body, time.Now(), nonce)
	wire, shared, err := sealXChaCha20(frame, key.x25519, nearV4RequestAAD(pub, path, model, stream))
	clear(frame)
	if err != nil {
		return nil, nil, err
	}
	outer := map[string]any{"model": model, "encrypted_request": hex.EncodeToString(wire)}
	if endpoint == EndpointChat {
		outer["stream"] = stream
	}
	out, err := json.Marshal(outer)
	if err != nil {
		clear(shared)
		return nil, nil, err
	}
	return out, &NearV4Session{reply: pub, shared: shared, nonce: nonce, path: path, stream: stream}, nil
}

// ClientEd25519PubHex returns the reply key for X-Client-Pub-Key.
func (s *NearV4Session) ClientEd25519PubHex() string { return hex.EncodeToString(s.reply) }

// Stream reports whether the request asked for an SSE response.
func (s *NearV4Session) Stream() bool { return s.stream }

// DecryptedFields returns the number of response frames authenticated.
func (s *NearV4Session) DecryptedFields() int64 { return s.opened.Load() }

// Open authenticates and decrypts one response frame of kind, which must be
// the next frame in sequence, and returns its JSON payload. The first frame
// pins the response salt; a frame under another salt fails.
func (s *NearV4Session) Open(ciphertextHex string, kind NearV4Frame) ([]byte, error) {
	if s.shared == nil {
		return nil, errors.New("NEAR E2EE v4 session is zeroed")
	}
	raw, err := hex.DecodeString(ciphertextHex)
	if err != nil {
		return nil, fmt.Errorf("decode v4 frame: %w", err)
	}
	if len(raw) < nearV4SaltSize+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, errors.New("v4 frame too short")
	}
	salt, nonce, ct := raw[:nearV4SaltSize], raw[nearV4SaltSize:nearV4SaltSize+chacha20poly1305.NonceSizeX], raw[nearV4SaltSize+chacha20poly1305.NonceSizeX:]
	if s.salt == nil {
		s.salt = append([]byte(nil), salt...)
		s.key = nearV4ResponseKey(s.shared, s.salt, s.reply, s.nonce)
	} else if subtle.ConstantTimeCompare(salt, s.salt) != 1 {
		return nil, errors.New("v4 frame uses another response salt")
	}
	final := kind != NearV4Event
	aead, err := chacha20poly1305.NewX(s.key)
	if err != nil {
		return nil, err
	}
	aad := nearV4ResponseAAD(s.reply, s.nonce, s.salt, s.path, s.stream, kind, s.seq, final)
	frame, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("v4 frame authentication failed")
	}
	payload, err := nearV4Unpad(frame)
	if err != nil {
		return nil, err
	}
	s.seq++
	s.opened.Add(1)
	return payload, nil
}

// Count returns the number of frames opened so far, the chunk_count that an
// end or abort frame opened next must state.
func (s *NearV4Session) Count() uint64 { return s.seq }

// IsEncryptedChunk is false: v4 has no field-level ciphertext.
func (s *NearV4Session) IsEncryptedChunk(string) bool { return false }

// Decrypt fails: v4 responses are opened as whole frames (Open).
func (s *NearV4Session) Decrypt(string) ([]byte, error) {
	return nil, errors.New("NEAR E2EE v4 has no field-level ciphertext")
}

// IsResponseFieldEncrypted is true: every response field is inside a frame.
func (s *NearV4Session) IsResponseFieldEncrypted(string, EndpointType) bool { return true }

// Zero overwrites the shared secret and the response key.
func (s *NearV4Session) Zero() {
	clear(s.shared)
	clear(s.key)
	s.shared, s.key = nil, nil
}
