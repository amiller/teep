package nearcloud

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/neardirect"
)

// Preparer sends the acquired model key as a gateway routing hint.
// The gateway can ignore the hint; E2EE response authentication remains required.
type Preparer struct {
	apiKey string
	near   *neardirect.Preparer
}

// NewPreparer creates a stateless NearCloud request preparer.
func NewPreparer(apiKey string) *Preparer {
	return &Preparer{apiKey: apiKey, near: neardirect.NewPreparer(apiKey)}
}

// PrepareRequest canonicalizes the authenticated Ed25519 key and replaces any inbound hint.
func (p *Preparer) PrepareRequest(req *http.Request, headers http.Header, meta *e2ee.ChutesE2EE, stream bool, path string, authenticated provider.PreparationData) error {
	key := authenticated.ModelKey.Hex()
	if key == "" {
		return errors.New("NearCloud requires a validated model routing key")
	}
	if headers.Get("X-Encryption-Version") == "4" {
		if err := prepareV4(req, headers, p.apiKey); err != nil {
			return err
		}
	} else if err := p.near.PrepareRequest(req, headers, meta, stream, path, authenticated); err != nil {
		return err
	}
	for name := range req.Header {
		if http.CanonicalHeaderKey(name) == "X-Model-Pub-Key" {
			delete(req.Header, name)
		}
	}
	req.Header.Set("X-Model-Pub-Key", key)
	return nil
}

// prepareV4 sets the E2EE v4 headers. x-no-aliasing makes the gateway refuse
// a model alias, whose resolved name would not match the encrypted model.
func prepareV4(req *http.Request, headers http.Header, apiKey string) error {
	names := []string{"X-Signing-Algo", "X-Client-Pub-Key", "X-Encryption-Version"}
	for _, name := range names {
		if len(headers.Values(name)) != 1 || headers.Get(name) == "" {
			return fmt.Errorf("incomplete NEAR E2EE v4 headers: %s", name)
		}
	}
	if len(headers) != len(names) || headers.Get("X-Signing-Algo") != "ed25519" {
		return errors.New("invalid NEAR E2EE v4 protocol headers")
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	for _, name := range names {
		req.Header.Set(name, headers.Get(name))
	}
	req.Header.Set("X-No-Aliasing", "true")
	return nil
}
