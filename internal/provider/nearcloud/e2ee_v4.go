package nearcloud

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/neardirect"
)

// NewEncryptor returns the encryptor of the configured E2EE version: v4 for
// 4, else the field-level protocol shared with neardirect.
func NewEncryptor(version int) provider.RequestEncryptor {
	if version == 4 {
		return NewE2EEv4()
	}
	return neardirect.NewE2EE()
}

// E2EEv4 encrypts gateway requests with NEAR E2EE v4.
//
// cacheSalt is the inner cache_salt of chat requests that carry none. The
// model CVM hashes it into the engine's prefix-cache namespace together with
// the namespace header that the gateway chooses, so the gateway cannot place
// its own requests in that namespace and read cached_tokens to learn the
// prompts of this teep's clients. It is random per encryptor, which keeps
// prefix caching across the requests of one teep process; the clients of one
// teep share the namespace.
type E2EEv4 struct{ cacheSalt string }

// NewE2EEv4 returns a v4 encryptor with a fresh secret cache salt.
func NewE2EEv4() *E2EEv4 {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		panic(fmt.Sprintf("nearcloud: generate cache salt: %v", err))
	}
	return &E2EEv4{cacheSalt: hex.EncodeToString(salt)}
}

// EncryptRequest encrypts body to the attested model key in raw.
func (e *E2EEv4) EncryptRequest(body []byte, raw *attestation.RawAttestation, endpoint e2ee.EndpointType) (e2ee.EncryptResult, error) {
	key, err := e2ee.ParseNearModelKey(raw.SigningKey)
	if err != nil {
		return e2ee.EncryptResult{}, err
	}
	return e.EncryptRequestWithModelKey(body, key, endpoint)
}

// EncryptRequestWithModelKey encrypts body to the key of the acquired authorization.
func (e *E2EEv4) EncryptRequestWithModelKey(body []byte, key e2ee.NearModelKey, endpoint e2ee.EndpointType) (e2ee.EncryptResult, error) {
	out, session, err := e2ee.EncryptNearV4(body, key, endpoint, e.cacheSalt)
	if err != nil {
		return e2ee.EncryptResult{}, err
	}
	return e2ee.EncryptResult{Body: out, Session: session}, nil
}

// CoversE2EE reports whether v4 through the gateway covers endpoint.
func (e *E2EEv4) CoversE2EE(endpoint e2ee.EndpointType) bool { return e2ee.NearV4Covers(endpoint) }
