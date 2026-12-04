package nearcloud_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/nearcloud"
	"github.com/13rac1/teep/internal/tlsct"
)

// TestLiveNearV4ReplyKeySwap sends one v4 request as prepared and one whose
// X-Client-Pub-Key a relay replaced. The model must answer the first with a
// response that authenticates and refuse the second, because the request AAD
// binds the reply key.
func TestLiveNearV4ReplyKeySwap(t *testing.T) {
	apiKey := os.Getenv("NEARAI_API_KEY")
	if os.Getenv("TEEP_LIVE_TESTS") == "" || apiKey == "" {
		t.Skip("TEEP_LIVE_TESTS or NEARAI_API_KEY not set")
	}
	model := os.Getenv("NEARAI_E2EE_MODEL")
	if model == "" {
		model = "z-ai/glm-5.3-flash"
	}
	raw, err := nearcloud.NewAttester(apiKey).FetchAttestation(t.Context(), model, attestation.NewNonce())
	if err != nil {
		t.Fatal(err)
	}
	modelKey, err := e2ee.ParseNearModelKey(raw.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	route, err := provider.NewResolvedRoute("https://"+nearcloud.GatewayHost(), "")
	if err != nil {
		t.Fatal(err)
	}
	prov := &provider.Provider{Name: "nearcloud", E2EE: true, Encryptor: nearcloud.NewEncryptor(4), Preparer: nearcloud.NewPreparer(apiKey)}
	client := tlsct.NewHTTPClient(2 * time.Minute)
	body := fmt.Appendf(nil, `{"model":%q,"messages":[{"role":"user","content":"Say hello in one word."}],"max_tokens":256}`, model)
	send := func(swap bool) (int, []byte, *e2ee.NearV4Session) {
		req, result, err := provider.PrepareInference(t.Context(), prov, route, &provider.InferenceInput{Body: body, ModelKey: modelKey, Path: "/v1/chat/completions", ContentType: "application/json", Endpoint: e2ee.EndpointChat})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { e2ee.ZeroSessions(result.Session, result.Chutes, result.EHBP) })
		if swap {
			other, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Client-Pub-Key", hex.EncodeToString(other))
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			t.Fatal(err)
		}
		session, ok := result.Session.(*e2ee.NearV4Session)
		if !ok {
			t.Fatalf("session %T", result.Session)
		}
		return resp.StatusCode, data, session
	}

	status, data, session := send(false)
	if status != http.StatusOK {
		t.Fatalf("control request: HTTP %d %s", status, data)
	}
	if _, err := e2ee.OpenNearV4Response(data, session); err != nil {
		t.Fatalf("control response: %v", err)
	}
	status, data, _ = send(true)
	if status != http.StatusBadRequest || !bytes.Contains(data, []byte("Decryption failed")) {
		t.Fatalf("swapped reply key: HTTP %d %s", status, data)
	}
	t.Logf("swapped reply key refused: HTTP %d %s", status, data)
}
