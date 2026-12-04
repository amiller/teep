package tinfoil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/13rac1/teep/internal/attestation"
)

// The deepseek-v4-1-flash enclave inf16-0 (TDX, four B200 GPUs), captured
// 2026-12-04 with teep verify --capture. Its collateral_format is v3: it
// carries config /tinfoil-inference/deepseek-v4-1-flash/v0.0.16, runtime
// tinfoilsh/cvmimage@v0.15.5+gpu and platform release platform-v0.1.18.
// sigstore_trusted_root.json is the Sigstore trusted root of the same day,
// from the Sigstore TUF repository.
const (
	fixtureDirectConfig = "testdata/v3_direct_tdx_b200_config.json"
	fixtureTrustedRoot  = "testdata/sigstore_trusted_root.json"
	fixtureConfigTime   = "2026-12-04T18:48:29Z"
	fixtureProject      = "tinfoil-inference/deepseek-v4-1-flash"
)

func fixtureVerifier(t *testing.T) *SigstoreVerifier {
	t.Helper()
	trusted, err := root.NewTrustedRootFromJSON(readFixture(t, fixtureTrustedRoot))
	if err != nil {
		t.Fatal(err)
	}
	return &SigstoreVerifier{trusted: trusted}
}

// verifyConfigFixture parses doc and verifies its v3 collateral at the
// capture time plus shift.
func verifyConfigFixture(t *testing.T, doc []byte, projects []string, shift time.Duration) *attestation.TinfoilSupplyChainResult {
	t.Helper()
	raw, err := parseV3Document(doc)
	if err != nil {
		t.Fatalf("parseV3Document: %v", err)
	}
	at, err := time.Parse(time.RFC3339, fixtureConfigTime)
	if err != nil {
		t.Fatal(err)
	}
	tdx := attestation.VerifyTDXQuoteOffline(t.Context(), raw.IntelQuote, at)
	if tdx.ParseErr != nil {
		t.Fatal(tdx.ParseErr)
	}
	result := &attestation.TinfoilSupplyChainResult{}
	verifyConfigSupplyChain(t.Context(), fixtureVerifier(t), raw, projects, tdx, result, at.Add(shift))
	return result
}

// mutateCollateral returns the fixture with its collateral changed by edit.
// The endorsed sections keep their bytes, so the document still parses.
// collateralEdit changes the members and collateral entries of a document.
type collateralEdit func(t *testing.T, doc map[string]json.RawMessage, entries []map[string]any) []map[string]any

func mutateCollateral(t *testing.T, edit collateralEdit) []byte {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(readFixture(t, fixtureDirectConfig), &doc); err != nil {
		t.Fatal(err)
	}
	var entries []map[string]any
	if err := json.Unmarshal(doc["collateral"], &entries); err != nil {
		t.Fatal(err)
	}
	entries = edit(t, doc, entries)
	b, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	doc["collateral"] = b
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func entryData(entries []map[string]any, id string) map[string]any {
	for _, e := range entries {
		if e["id"] == id {
			return e["data"].(map[string]any)
		}
	}
	return nil
}

func dropEntry(entries []map[string]any, match func(id string) bool) []map[string]any {
	out := entries[:0]
	for _, e := range entries {
		if !match(e["id"].(string)) {
			out = append(out, e)
		}
	}
	return out
}

func flipBase64(t *testing.T, data map[string]any, member, find string) {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(data[member].(string))
	if err != nil {
		t.Fatal(err)
	}
	b[bytes.Index(b, []byte(find))] ^= 1
	data[member] = base64.StdEncoding.EncodeToString(b)
}

func TestVerifyConfigSupplyChain_Captured(t *testing.T) {
	for _, projects := range [][]string{{fixtureProject}, {fixtureProject + "@v0.0.16"}} {
		r := verifyConfigFixture(t, readFixture(t, fixtureDirectConfig), projects, 0)
		if !r.SigstoreVerified || !r.CodeMatch || r.HWMatch == "" {
			t.Fatalf("%v: sigstore=%v (%v) code=%v (%v) hw=%q (%v)", projects,
				r.SigstoreVerified, r.SigstoreErr, r.CodeMatch, r.CodeMatchErr, r.HWMatch, r.HWMatchErr)
		}
		if !strings.Contains(r.HWMatch, "tdx-b200-1-5-20-prod") || !strings.Contains(r.WeightsDetail, "deepseek-ai/DeepSeek-V4.1-Flash") {
			t.Errorf("HWMatch %q, WeightsDetail %q", r.HWMatch, r.WeightsDetail)
		}
		// tinfoil-go VerifyV3At reports freshness_expires_at
		// 2026-12-08T23:31:20Z for this document: the runtime approval.
		if !strings.Contains(r.SigstoreDetail, "approvals valid until 2026-12-08T23:31:20Z") ||
			!strings.Contains(r.HWMatch, "approval valid until 2026-12-11T01:19:58Z") {
			t.Errorf("SigstoreDetail %q, HWMatch %q", r.SigstoreDetail, r.HWMatch)
		}
		var repos []string
		for _, c := range r.Components {
			if !c.SigstoreVerified {
				t.Errorf("component %s not verified: %v", c.Repo, c.SigstoreErr)
			}
			repos = append(repos, c.Repo)
		}
		if strings.Join(repos, ",") != "tinfoilsh/cvmimage,tinfoilsh/cvmimage,tinfoilsh/inference" {
			t.Errorf("components %v", repos)
		}
	}
}

// Each change must fail the factor that covers it, with the reason. The
// table follows the cases that tinfoil-go VerifyV3At rejects on the same
// document.
func TestVerifyConfigSupplyChain_Rejects(t *testing.T) {
	foreign := selfSignedRoot(t)
	tests := map[string]struct {
		edit     collateralEdit
		projects []string
		shift    time.Duration
		hw       bool // the failure is in HWMatchErr rather than SigstoreErr
		want     string
	}{
		"no pin":            {projects: []string{}, want: "no config project is pinned"},
		"other project":     {projects: []string{"tinfoil-inference/gemma4-31b"}, want: "not in config_project_allow"},
		"other revision":    {projects: []string{fixtureProject + "@v0.0.15"}, want: "not in config_project_allow"},
		"approval 8d old":   {shift: 8 * 24 * time.Hour, want: "outside 168h0m0s"},
		"before approval":   {shift: -3 * 24 * time.Hour, want: "signature timestamp is in the future"},
		"config byte":       {edit: editData("tinfoil-config", func(t *testing.T, d map[string]any) { t.Helper(); flipBase64(t, d, "config_base64", "--port") }), want: "is not the endorsed digest"},
		"foreign issuer":    {edit: editData("tinfoil-config", func(_ *testing.T, d map[string]any) { d["issuer_certificate_der"] = foreign }), want: "is not the pinned Tinfoil signing key"},
		"endorsement_ref":   {edit: editData("tinfoil-config", func(_ *testing.T, d map[string]any) { d["endorsement_ref"] = "sha256:" + strings.Repeat("0", 64) }), want: "does not name the verified statement"},
		"manifest byte":     {edit: editData("runtime", func(t *testing.T, d map[string]any) { t.Helper(); flipBase64(t, d, "manifest_base64", "mrtd") }), want: "is not the pinned digest"},
		"runtime tag":       {edit: editData("runtime", func(_ *testing.T, d map[string]any) { d["tag"] = "v0.15.4+gpu" }), want: "the runtime collateral names"},
		"no runtime":        {edit: drop("runtime"), want: "serves no runtime collateral"},
		"no container":      {edit: drop("container:"), want: "serves no build attestation"},
		"no runtime fresh":  {edit: drop("runtime-freshness"), want: "serves no freshness approval"},
		"swapped freshness": {edit: swapFreshness, want: "the freshness approval names"},
		"no platform":       {edit: drop("platform"), hw: true, want: "names no cvmimage platform release"},
		"no platform fresh": {edit: drop("platform-freshness"), hw: true, want: "serves no freshness approval"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			doc := readFixture(t, fixtureDirectConfig)
			if tc.edit != nil {
				doc = mutateCollateral(t, tc.edit)
			}
			projects := []string{fixtureProject}
			if tc.projects != nil {
				projects = tc.projects
			}
			r := verifyConfigFixture(t, doc, projects, tc.shift)
			err := r.SigstoreErr
			if tc.hw {
				err = r.HWMatchErr
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
			if !tc.hw && (r.SigstoreVerified || r.CodeMatch || r.CodeMatchErr == nil) {
				t.Errorf("sigstore=%v code=%v (%v) after a failed endorsement", r.SigstoreVerified, r.CodeMatch, r.CodeMatchErr)
			}
			if tc.hw && r.HWMatch != "" {
				t.Errorf("HWMatch %q after a failed platform endorsement", r.HWMatch)
			}
		})
	}
}

// A pinned model whose enclave serves v2 collateral fails before any request,
// and v3 collateral of a quote that is not TDX fails.
func TestVerifySupplyChain_ConfigCollateralMismatch(t *testing.T) {
	legacy, err := parseV3Document(readFixture(t, fixtureDirectTDXB200))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected request %s", r.URL)
		return nil, errors.New("no network")
	})}
	r := VerifySupplyChain(t.Context(), client, legacy, legacy.TinfoilCodeRelease.Repo, []string{fixtureProject}, nil, nil, nil, time.Now())
	if r.SigstoreErr == nil || !strings.Contains(r.SigstoreErr.Error(), "names no config") || r.SigstoreVerified {
		t.Errorf("v2 collateral with a pin: %v", r.SigstoreErr)
	}

	raw, err := parseV3Document(readFixture(t, fixtureDirectConfig))
	if err != nil {
		t.Fatal(err)
	}
	r = &attestation.TinfoilSupplyChainResult{}
	verifyConfigSupplyChain(t.Context(), fixtureVerifier(t), raw, []string{fixtureProject}, nil, r, time.Now())
	if r.SigstoreErr == nil || r.CodeMatchErr == nil || !strings.Contains(r.SigstoreErr.Error(), "only for a TDX quote") {
		t.Errorf("v3 collateral without a TDX quote: %v, %v", r.SigstoreErr, r.CodeMatchErr)
	}
}

func editData(id string, f func(*testing.T, map[string]any)) collateralEdit {
	return func(t *testing.T, _ map[string]json.RawMessage, entries []map[string]any) []map[string]any {
		t.Helper()
		f(t, entryData(entries, id))
		return entries
	}
}

func drop(prefix string) collateralEdit {
	return func(_ *testing.T, _ map[string]json.RawMessage, entries []map[string]any) []map[string]any {
		return dropEntry(entries, func(id string) bool {
			return id == prefix || (strings.HasSuffix(prefix, ":") && strings.HasPrefix(id, prefix))
		})
	}
}

func swapFreshness(_ *testing.T, _ map[string]json.RawMessage, entries []map[string]any) []map[string]any {
	r, p := entryData(entries, "runtime-freshness"), entryData(entries, "platform-freshness")
	r["sigstore_bundle"], p["sigstore_bundle"] = p["sigstore_bundle"], r["sigstore_bundle"]
	return entries
}

// The collateral format names one verification. A document that mixes the
// evidence of v2 and v3, or names an unknown format, does not parse.
func TestParseV3Document_CollateralFormat(t *testing.T) {
	tests := map[string]struct {
		edit collateralEdit
		want string
	}{
		"absent": {func(_ *testing.T, d map[string]json.RawMessage, e []map[string]any) []map[string]any {
			delete(d, "collateral_format")
			return e
		}, `which collateral_format "" does not use`},
		"v2": {func(_ *testing.T, d map[string]json.RawMessage, e []map[string]any) []map[string]any {
			d["collateral_format"] = json.RawMessage(`"` + CollateralFormatV2 + `"`)
			return e
		}, "which collateral_format"},
		"unknown": {func(_ *testing.T, d map[string]json.RawMessage, e []map[string]any) []map[string]any {
			d["collateral_format"] = json.RawMessage(`"https://tinfoil.sh/predicate/attestation-collaterals/v4"`)
			return e
		}, "unsupported collateral_format"},
		"v2 code entry": {func(_ *testing.T, _ map[string]json.RawMessage, e []map[string]any) []map[string]any {
			return append(e, map[string]any{"id": "code", "format": sigstoreCodeV1Format, "role": roleReferenceValues,
				"data": entryData(e, "platform")})
		}, `collateral "code" has format`},
		"second config entry": {func(_ *testing.T, _ map[string]json.RawMessage, e []map[string]any) []map[string]any {
			return append(e, map[string]any{"id": "extra", "format": configEndorsementV2Format, "role": roleReferenceValues,
				"data": entryData(e, "tinfoil-config")})
		}, "which belongs to another entry"},
		"container id": {func(_ *testing.T, _ map[string]json.RawMessage, e []map[string]any) []map[string]any {
			for _, x := range e {
				if strings.HasPrefix(x["id"].(string), "container:") {
					x["id"] = "container:sha256:" + strings.Repeat("a", 64)
				}
			}
			return e
		}, "holds the build of image"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := parseV3Document(mutateCollateral(t, tc.edit))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestParseV3Document_CapturedConfigCollateral(t *testing.T) {
	raw, err := parseV3Document(readFixture(t, fixtureDirectConfig))
	if err != nil {
		t.Fatal(err)
	}
	c := raw.TinfoilConfig
	if c == nil || raw.TinfoilCodeRelease.Repo != "" {
		t.Fatalf("config collateral %v, code release %+v", c, raw.TinfoilCodeRelease)
	}
	if c.Runtime.Tag != "v0.15.5+gpu" || c.Platform.Tag != "platform-v0.1.18" || len(c.Containers) != 1 ||
		len(c.Runtime.Freshness) == 0 || len(c.Platform.Freshness) == 0 || len(c.RuntimeManifest) == 0 {
		t.Errorf("config collateral %+v", c)
	}
	sum := sha256.Sum256(c.Config)
	if got := hex.EncodeToString(sum[:]); got != "eb7f44532ca398057fb74560c9ef265357296dacaa104d3c3e659bda139ea178" {
		t.Errorf("config SHA-256 %s", got)
	}
}

// The pinned key is the key that tinfoil-go embeds: its fingerprint is the
// key hint of the captured freshness approvals.
func TestSigningKeyPinned(t *testing.T) {
	_, spki, err := signingKey()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(spki)
	if got := base64.StdEncoding.EncodeToString(sum[:]); got != "J4/dwixneOvUPEEizF3WGcRiLOpQvzk5Kd8ThACLK60=" {
		t.Errorf("key hint %s", got)
	}
	if checkPinnedKey(append([]byte{}, spki[:len(spki)-1]...)) == nil {
		t.Error("a changed key matched the pin")
	}
}

func TestCheckProjectPin(t *testing.T) {
	const name = "/tinfoil-inference/deepseek-v4-1-flash/v0.0.16"
	tests := []struct {
		name     string
		projects []string
		ok       bool
	}{
		{name, []string{"tinfoil-inference/deepseek-v4-1-flash"}, true},
		{name, []string{"tinfoil-inference/deepseek-v4-1-flash@v0.0.16"}, true},
		{name, []string{"tinfoil-inference/other", "tinfoil-inference/deepseek-v4-1-flash"}, true},
		{name, []string{"tinfoil-inference/deepseek-v4-1-flash@v0.0.1"}, false},
		{name, []string{"tinfoil-inference/deepseek-v4"}, false},
		{name, nil, false},
		{"/tinfoil-inference/deepseek-v4-1-flash", []string{"tinfoil-inference/deepseek-v4-1-flash"}, false},
		{"tinfoil-inference/deepseek-v4-1-flash/v0.0.16", []string{"tinfoil-inference/deepseek-v4-1-flash"}, false},
		{"/Tinfoil-inference/deepseek-v4-1-flash/v0.0.16", []string{"Tinfoil-inference/deepseek-v4-1-flash"}, false},
	}
	for _, tc := range tests {
		if err := checkProjectPin(tc.name, tc.projects); (err == nil) != tc.ok {
			t.Errorf("checkProjectPin(%q, %v) = %v, want ok=%v", tc.name, tc.projects, err, tc.ok)
		}
	}
}

func TestRuntimeFromPin(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	got, err := runtimeFromPin("0.15.5+gpu@sha256:" + digest)
	if err != nil || got != (runtimeRef{Repo: RuntimeRepo, Tag: "v0.15.5+gpu", Digest: digest}) {
		t.Errorf("runtimeFromPin = %+v, %v", got, err)
	}
	for _, pin := range []string{"0.15.5+gpu", "0.15+gpu@sha256:" + digest, "0.15.5@sha256:" + strings.ToUpper(digest), "0.15.5@sha256:ab"} {
		if _, err := runtimeFromPin(pin); err == nil {
			t.Errorf("runtimeFromPin(%q) accepted", pin)
		}
	}
}

// A provenance requirement that teep does not read must fail: teep would
// otherwise treat it as met.
func TestReadWorkloadConfig(t *testing.T) {
	ok := `{"cvm-version":"v","containers":[{"image":"i","provenance":{"github":{"repository":"r","repository_id":"1","workflow":"w","ref":"f","commit":"c"}}}],"other":1}`
	if _, err := readWorkloadConfig([]byte(ok)); err != nil {
		t.Errorf("readWorkloadConfig: %v", err)
	}
	for name, config := range map[string]string{
		"unknown provenance kind": `{"cvm-version":"v","containers":[{"image":"i","provenance":{"gitlab":{}}}]}`,
		"unknown github member":   `{"cvm-version":"v","containers":[{"image":"i","provenance":{"github":{"repository":"r","repository_id":"1","workflow":"w","ref":"f","commit":"c","signer":"x"}}}]}`,
		"absent cvm-version":      `{"containers":[]}`,
		"absent commit":           `{"cvm-version":"v","containers":[{"image":"i","provenance":{"github":{"repository":"r","repository_id":"1","workflow":"w","ref":"f"}}}]}`,
	} {
		if _, err := readWorkloadConfig([]byte(config)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckRegistryLeafProfile(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issuerTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTmpl, issuerTmpl, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := url.Parse(PublicRegistryID)
	if err != nil {
		t.Fatal(err)
	}
	criticalSAN := func(tmpl *x509.Certificate) {
		v, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(PublicRegistryID)}})
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = nil
		tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Critical: true, Value: v}}
	}
	valid := func() *x509.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now, NotAfter: now.Add(10 * time.Minute),
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, URIs: []*url.URL{registry}}
		criticalSAN(tmpl)
		return tmpl
	}
	tests := map[string]struct {
		edit func(*x509.Certificate)
		key  *ecdsa.PrivateKey
		ok   bool
	}{
		"valid":            {edit: func(*x509.Certificate) {}, ok: true},
		"CA":               {edit: func(c *x509.Certificate) { c.IsCA = true }},
		"long validity":    {edit: func(c *x509.Certificate) { c.NotAfter = now.Add(11 * time.Minute) }},
		"server auth":      {edit: func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) }},
		"subject":          {edit: func(c *x509.Certificate) { c.Subject = pkix.Name{CommonName: "x"} }},
		"non-critical SAN": {edit: func(c *x509.Certificate) { c.ExtraExtensions[0].Critical = false }},
		"DNS SAN": {edit: func(c *x509.Certificate) {
			c.ExtraExtensions = nil
			c.URIs = []*url.URL{registry}
			c.DNSNames = []string{"x"}
		}},
		"root key": {edit: func(*x509.Certificate) {}, key: issuerKey},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			tmpl := valid()
			tc.edit(tmpl)
			key := leafKey
			if tc.key != nil {
				key = tc.key
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			if err := checkRegistryLeafProfile(leaf, issuer); (err == nil) != tc.ok {
				t.Errorf("checkRegistryLeafProfile = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestMatchPlatformPolicy(t *testing.T) {
	quote := make([]byte, 48)
	copy(quote[12:28], []byte{0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9, 0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06, 0x07})
	seam := make([]byte, 48)
	seam[0] = 0xd0
	tdx := func() *attestation.TDXVerifyResult {
		svn := make([]byte, 16)
		copy(svn, []byte{3, 1, 2, 0})
		return &attestation.TDXVerifyResult{PPID: "a3f1", MRSeam: seam, TDAttributes: []byte{0, 0, 0, 0x10, 0, 0, 0, 0},
			XFAM: []byte{0xe7, 2, 6, 0, 0, 0, 0, 0}, TeeTCBSVN: svn}
	}
	predicate := func(ppid, minSVN string) []byte {
		return []byte(`{"format":"` + predicatePlatformV2 + `","machines":{"` + ppid + `":"p"},"policies":{"p":{"platform":"tdx","tdx":{` +
			`"qe_vendor_id":"939a7233f79c4ca9940a0db3957f0607","minimum_tee_tcb_svn":"` + minSVN + `",` +
			`"mr_seam":"` + hex.EncodeToString(seam) + `","td_attributes":"0000001000000000","xfam":"e702060000000000",` +
			`"minimum_tcb_evaluation_data_number":19}}}}`)
	}
	q := hex.EncodeToString(quote)
	if _, err := matchPlatformPolicy(predicate("a3f1", "03010200000000000000000000000000"), tdx(), q); err != nil {
		t.Errorf("matchPlatformPolicy: %v", err)
	}
	if _, err := matchPlatformPolicy(predicate("a3f1", "03010100000000000000000000000000"), tdx(), q); err != nil {
		t.Errorf("lower minimum: %v", err)
	}
	bad := map[string]struct {
		pred []byte
		tdx  func(*attestation.TDXVerifyResult)
	}{
		"other machine": {predicate("b000", "03010200000000000000000000000000"), func(*attestation.TDXVerifyResult) {}},
		"svn below":     {predicate("a3f1", "03010300000000000000000000000000"), func(*attestation.TDXVerifyResult) {}},
		"one svn below": {predicate("a3f1", "03000500000000000000000000000000"), func(*attestation.TDXVerifyResult) {}},
		"mr_seam":       {predicate("a3f1", "03010200000000000000000000000000"), func(r *attestation.TDXVerifyResult) { r.MRSeam = make([]byte, 48) }},
		"td_attributes": {predicate("a3f1", "03010200000000000000000000000000"), func(r *attestation.TDXVerifyResult) { r.TDAttributes = make([]byte, 8) }},
		"xfam":          {predicate("a3f1", "03010200000000000000000000000000"), func(r *attestation.TDXVerifyResult) { r.XFAM = make([]byte, 8) }},
		"unknown member": {[]byte(strings.Replace(string(predicate("a3f1", "03010200000000000000000000000000")), `"xfam"`, `"x":1,"xfam"`, 1)),
			func(*attestation.TDXVerifyResult) {}},
	}
	for name, tc := range bad {
		r := tdx()
		tc.tdx(r)
		if _, err := matchPlatformPolicy(tc.pred, r, q); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	other := make([]byte, 48)
	if _, err := matchPlatformPolicy(predicate("a3f1", "03010200000000000000000000000000"), tdx(), hex.EncodeToString(other)); err == nil {
		t.Error("other QE vendor: accepted")
	}
}

// selfSignedRoot returns a base64 self-signed certificate of a key that is
// not the Tinfoil signing key, named like the registry root.
func selfSignedRoot(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Tinfoil config registry root"},
		NotBefore: time.Now().Add(-24 * time.Hour * 365), NotAfter: time.Now().Add(24 * time.Hour * 365), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}
