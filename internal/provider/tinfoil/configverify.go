package tinfoil

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	jsoncanonicalizer "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/digitorus/timestamp"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/jsonstrict"
)

// tinfoilSigningKeyPEM is Tinfoil's artifact signing key. It is the key of the
// root certificate of Tinfoil's config registry and the key that signs the
// freshness approvals of runtime and platform releases. teep trusts it at the
// same level as the Sigstore release identity of Tinfoil's GitHub
// repositories. The key is the one that tinfoil-go embeds
// (verify/internal/endorsement/signing_keys.go).
const tinfoilSigningKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcadRPBdmNf1LPWYcY9AZ2Crrqxsy
nqzLE7k3kahjPxIM42bgZbze0GnT/EmGqe1w6So5AhmXci8By8Azt8gAhw==
-----END PUBLIC KEY-----`

// TinfoilSigningKeySHA256 is the SHA-256 of the DER SubjectPublicKeyInfo of
// tinfoilSigningKeyPEM. teep accepts the key only when it has this
// fingerprint.
const TinfoilSigningKeySHA256 = "278fddc22c6778ebd43c4122cc5dd619c4622cea50bf393929df1384008b2bad"

// PublicRegistryID is the registry identity of Tinfoil's public config
// registry: the URI SAN of its signing certificates and the scope of its
// endorsements. teep accepts no other registry.
const PublicRegistryID = "https://registry.tinfoil.sh/scopes/public"

// Statement types and timestamp domains of v3 collateral.
const (
	inTotoStatementV1       = "https://in-toto.io/Statement/v1"
	inTotoPayloadType       = "application/vnd.in-toto+json"
	sigstoreBundleV03       = "application/vnd.dev.sigstore.bundle.v0.3+json"
	predicateConfigV2       = "https://tinfoil.sh/predicate/config-endorsement/v2"
	predicateApproval       = "https://tinfoil.sh/predicate/artifact-freshness/v1"
	predicatePlatformV2     = "https://tinfoil.sh/predicate/platform-endorsements/v2"
	predicateSLSAV1         = "https://slsa.dev/provenance/v1"
	configTimestampDomain   = "tinfoil-config-freshness/v2\x00"
	approvalTimestampDomain = "tinfoil-artifact-freshness/v1\x00"

	// sigstoreTSAPolicy is the TSA policy OID of Sigstore's timestamp
	// authority.
	sigstoreTSAPolicy = "1.3.6.1.4.1.57264.2"

	// registryCertValidity is the longest validity of a registry signing
	// certificate, and registryClockSkew how far the inner approval time may
	// follow the signature time.
	registryCertValidity = 10 * time.Minute
	registryClockSkew    = time.Minute

	// futureSkew is how far an approval or signature time may follow the
	// verification time.
	futureSkew = 5 * time.Minute

	// cvmimageRepoID and tinfoilOwnerID are the GitHub IDs of
	// tinfoilsh/cvmimage and of the tinfoilsh organization. A Fulcio
	// certificate carries them, so a renamed or recreated repository does
	// not match.
	cvmimageRepoID = "902195777"
	tinfoilOwnerID = "168487856"

	platformSubjectName = "platform-endorsements.json"
	maxLogEntries       = 8
	maxTimestampSize    = 64 << 10
)

// runtimeTagRE matches a full semantic version tag with optional build
// metadata, such as v0.15.5+gpu.
var runtimeTagRE = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// zeroRegister is a 48-byte TDX register of zeros, in hex.
var zeroRegister = strings.Repeat("0", 96)

// runtimeRef names a runtime image release of tinfoilsh/cvmimage.
type runtimeRef struct {
	Repo   string `json:"repo"`
	Tag    string `json:"tag"`
	Digest string `json:"digest"`
}

// statementSubject is one subject of an in-toto statement.
type statementSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// innerTimestamp is the RFC 3161 timestamp over the statement without it.
type innerTimestamp struct {
	RFC3161Timestamp []byte `json:"rfc3161Timestamp"`
}

// configStatement is the statement of a config-endorsement/v2 approval.
type configStatement struct {
	Type          string             `json:"_type"`
	Subject       []statementSubject `json:"subject"`
	PredicateType string             `json:"predicateType"`
	Predicate     struct {
		Scope     string         `json:"scope"`
		Runtime   runtimeRef     `json:"runtime"`
		Freshness innerTimestamp `json:"freshness"`
	} `json:"predicate"`
}

// approvalStatement is the statement of an artifact-freshness/v1 approval.
type approvalStatement struct {
	Type          string             `json:"_type"`
	Subject       []statementSubject `json:"subject"`
	PredicateType string             `json:"predicateType"`
	Predicate     struct {
		Kind      string         `json:"kind"`
		Repo      string         `json:"repo"`
		Tag       string         `json:"tag"`
		Freshness innerTimestamp `json:"freshness"`
	} `json:"predicate"`
}

// approvedArtifact is the release that a freshness approval names.
type approvedArtifact struct {
	Kind, Repo, Tag, Name, Digest string
}

// runtimeManifest is the manifest of a cvmimage runtime release. teep reads
// the version and the launch measurements.
type runtimeManifest struct {
	Version string `json:"version"`
	Root    string `json:"root"`
	Initrd  string `json:"initrd"`
	Kernel  string `json:"kernel"`
	Raw     string `json:"raw"`
	IGVM    struct {
		FormatVersion int    `json:"format_version"`
		SNP           string `json:"snp"`
		TDX           string `json:"tdx"`
		Cmdline       string `json:"cmdline"`
		SNPLaunch     struct {
			Measurement string `json:"measurement"`
		} `json:"snp_launch"`
		TDXLaunch struct {
			MRTD  string `json:"mrtd"`
			RTMR0 string `json:"rtmr0"`
			RTMR1 string `json:"rtmr1"`
			RTMR2 string `json:"rtmr2"`
			RTMR3 string `json:"rtmr3"`
		} `json:"tdx_launch"`
	} `json:"igvm"`
}

// workloadConfig holds the members of an endorsed config that teep reads. The
// other members belong to the guest that runs the config.
type workloadConfig struct {
	CVMVersion string `json:"cvm-version"`
	Containers []struct {
		Image      string `json:"image"`
		Provenance *struct {
			GitHub containerProvenance `json:"github"`
		} `json:"provenance,omitempty"`
	} `json:"containers,omitempty"`
	Models []struct {
		Name string `json:"name"`
		Repo string `json:"repo"`
		MPK  string `json:"mpk"`
	} `json:"models,omitempty"`
}

// containerProvenance is the build that a config requires for a container
// image: a run of a GitHub Actions workflow of a repository, at a ref and a
// source commit.
type containerProvenance struct {
	Repository   string `json:"repository"`
	RepositoryID string `json:"repository_id"`
	Workflow     string `json:"workflow"`
	Ref          string `json:"ref"`
	Commit       string `json:"commit"`
}

// platformPredicate is a platform-endorsements/v2 predicate: the machines
// Tinfoil endorses and the policy of each. teep reads the TDX policies.
type platformPredicate struct {
	Format   string            `json:"format"`
	Machines map[string]string `json:"machines"`
	Policies map[string]struct {
		Platform string             `json:"platform"`
		SEVSNP   json.RawMessage    `json:"sev_snp,omitempty"`
		TDX      *tdxPlatformPolicy `json:"tdx,omitempty"`
	} `json:"policies"`
}

// tdxPlatformPolicy is the TDX policy of an endorsed machine.
type tdxPlatformPolicy struct {
	QEVendorID              string `json:"qe_vendor_id"`
	MinimumTEETCBSVN        string `json:"minimum_tee_tcb_svn"`
	MRSeam                  string `json:"mr_seam"`
	TDAttributes            string `json:"td_attributes"`
	XFAM                    string `json:"xfam"`
	MinimumTCBEvaluationNum int    `json:"minimum_tcb_evaluation_data_number"`
}

// verifiedRelease is the signer of a verified release and the time of its
// freshness approval.
type verifiedRelease struct {
	signer     SignerIdentity
	approvedAt time.Time
}

// verifiedConfig is a config that the registry endorsement authenticates.
type verifiedConfig struct {
	name       string
	runtime    runtimeRef
	approvedAt time.Time
	workload   *workloadConfig
}

// verifyConfigSupplyChain verifies v3 collateral and records the result:
// the config endorsement, the container builds and the runtime release in
// SigstoreVerified; the quote against the runtime and the config in
// CodeMatch; the platform endorsement of the machine in HWMatch.
func verifyConfigSupplyChain(ctx context.Context, sv *SigstoreVerifier, raw *attestation.RawAttestation,
	projects []string, tdx *attestation.TDXVerifyResult,
	result *attestation.TinfoilSupplyChainResult, now time.Time,
) {
	if tdx == nil || tdx.ParseErr != nil {
		result.SigstoreErr = errors.New("teep verifies config collateral only for a TDX quote")
		result.CodeMatchErr = result.SigstoreErr
		return
	}
	c := raw.TinfoilConfig
	verifyPlatformV2(ctx, sv, c, tdx, raw.IntelQuote, result, now)
	manifest, workload, err := verifyConfigRelease(ctx, sv, c, projects, result, now)
	if err != nil {
		result.SigstoreErr = err
		result.Components = append(result.Components, attestation.TinfoilComponentResult{Repo: RuntimeRepo, SigstoreErr: err})
		result.CodeMatchErr = fmt.Errorf("no authenticated runtime to compare: %w", err)
		return
	}
	configDigest := sha256.Sum256(c.Config)
	if err := compareRuntimeTDX(manifest, configDigest[:], tdx); err != nil {
		result.CodeMatchErr = err
		return
	}
	result.CodeMatch = true
	result.CodeMatchDetail = fmt.Sprintf("TDX MRTD and RTMR0-3 match %s@%s, MR_CONFIG_ID is the endorsed config %x",
		RuntimeRepo, c.Runtime.Tag, configDigest[:8])
	result.WeightsDetail = weightsDetail(workload)
}

// RuntimeRepo is the GitHub repository of Tinfoil's runtime images.
const RuntimeRepo = PlatformRepo

// verifyConfigRelease verifies the config endorsement, the builds of the
// container images it requires, and the runtime release it names, and
// returns the runtime manifest.
func verifyConfigRelease(ctx context.Context, sv *SigstoreVerifier, c *attestation.TinfoilConfigCollateral,
	projects []string, result *attestation.TinfoilSupplyChainResult, now time.Time,
) (*runtimeManifest, *workloadConfig, error) {
	trusted, err := sv.trustedRoot(ctx)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := verifyConfigEndorsement(trusted, c, projects, now)
	if err != nil {
		return nil, nil, fmt.Errorf("config endorsement: %w", err)
	}
	containers, err := verifyContainers(ctx, sv, cfg.workload, c.Containers)
	if err != nil {
		return nil, nil, err
	}
	manifest, rt, err := verifyRuntime(ctx, sv, trusted, c, &cfg.runtime, now)
	if err != nil {
		return nil, nil, fmt.Errorf("runtime %s@%s: %w", cfg.runtime.Repo, cfg.runtime.Tag, err)
	}
	result.SigstoreVerified = true
	result.Components = append(result.Components, attestation.TinfoilComponentResult{
		Repo: RuntimeRepo, SigstoreVerified: true, OIDCIssuer: rt.signer.OIDCIssuer, SAN: rt.signer.SAN,
	})
	result.Components = append(result.Components, containers...)
	oldest := cfg.approvedAt
	if rt.approvedAt.Before(oldest) {
		oldest = rt.approvedAt
	}
	result.SigstoreDetail = fmt.Sprintf("config %s endorsed by %s; runtime %s@%s and %d container build(s) verified; approvals valid until %s",
		cfg.name, PublicRegistryID, cfg.runtime.Repo, cfg.runtime.Tag, len(containers), oldest.Add(FreshnessWindow).UTC().Format(time.RFC3339))
	return manifest, cfg.workload, nil
}

// weightsDetail describes the model packs that an endorsed config names, or
// returns "" when it names none. The config, which MR_CONFIG_ID binds, names
// each pack by its hash; the measured runtime loads the packs. teep does not
// read the packs.
func weightsDetail(w *workloadConfig) string {
	if len(w.Models) == 0 {
		return ""
	}
	packs := make([]string, 0, len(w.Models))
	for _, m := range w.Models {
		packs = append(packs, fmt.Sprintf("%s (%s) mpk %.16s...", m.Name, m.Repo, m.MPK))
	}
	return "the endorsed config, bound by MR_CONFIG_ID, names model pack(s) " + strings.Join(packs, ", ") +
		"; the measured runtime loads them"
}

// verifyConfigEndorsement authenticates the config that the enclave runs: a
// Rekor-logged, timestamped approval of its SHA-256 by the public registry,
// signed with a short-lived certificate that the registry root issues. The
// approval must name a project and revision that projects accept, and carry
// an inner timestamp no older than FreshnessWindow.
func verifyConfigEndorsement(trusted root.TrustedMaterial, c *attestation.TinfoilConfigCollateral, projects []string, now time.Time) (*verifiedConfig, error) {
	if len(c.ConfigBundle) == 0 {
		return nil, errors.New("the enclave names no endorsed config in its collateral")
	}
	b, err := parseApprovalBundle(c.ConfigBundle, true)
	if err != nil {
		return nil, err
	}
	payload := b.GetDsseEnvelope().GetPayload()
	var st configStatement
	if err := decodeStrict("config statement", payload, &st); err != nil {
		return nil, err
	}
	digest, err := checkStatement(st.Type, st.PredicateType, predicateConfigV2, st.Subject)
	if err != nil {
		return nil, err
	}
	name := st.Subject[0].Name
	if err := checkProjectPin(name, projects); err != nil {
		return nil, err
	}
	configDigest := sha256.Sum256(c.Config)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(configDigest[:])), []byte(digest)) != 1 {
		return nil, fmt.Errorf("config SHA-256 %x is not the endorsed digest %s", configDigest, digest)
	}
	signedAt, err := verifyRegistrySignature(trusted, b, c.ConfigIssuer, configDigest[:], st.Predicate.Scope, now)
	if err != nil {
		return nil, err
	}
	approvedAt, err := verifyInnerTimestamp(trusted, st.Predicate.Freshness.RFC3161Timestamp, configTimestampDomain, payload, now)
	if err != nil {
		return nil, fmt.Errorf("inner timestamp: %w", err)
	}
	if approvedAt.After(signedAt.Add(registryClockSkew)) {
		return nil, errors.New("the approval time follows the signature time")
	}
	if subtle.ConstantTimeCompare([]byte(endorsementRef(payload)), []byte(c.ConfigRef)) != 1 {
		return nil, fmt.Errorf("endorsement_ref %s does not name the verified statement", c.ConfigRef)
	}
	// The config is parsed only after its approval verifies.
	workload, err := readWorkloadConfig(c.Config)
	if err != nil {
		return nil, err
	}
	pinned, err := runtimeFromPin(workload.CVMVersion)
	if err != nil {
		return nil, err
	}
	if pinned != st.Predicate.Runtime {
		return nil, fmt.Errorf("the config pins runtime %v, the endorsement names %v", pinned, st.Predicate.Runtime)
	}
	return &verifiedConfig{name: name, runtime: pinned, approvedAt: approvedAt, workload: workload}, nil
}

// verifyRegistrySignature verifies the registry's signature over the config
// digest and returns the signature time that Sigstore's timestamp authority
// signed.
func verifyRegistrySignature(trusted root.TrustedMaterial, b *bundle.Bundle, issuerDER, digest []byte, scope string, now time.Time) (time.Time, error) {
	stamps, err := verify.VerifySignedTimestampWithThreshold(b, trusted, 1)
	if err != nil {
		return time.Time{}, fmt.Errorf("signature timestamp: %w", err)
	}
	signedAt := stamps[0].Time
	if signedAt.After(now.Add(futureSkew)) {
		return time.Time{}, errors.New("the signature timestamp is in the future")
	}
	leaf, issuer, err := checkRegistryCertificate(b.GetVerificationMaterial().GetCertificate().GetRawBytes(), issuerDER, signedAt)
	if err != nil {
		return time.Time{}, err
	}
	registryID := leaf.URIs[0].String()
	if registryID != PublicRegistryID || scope != PublicRegistryID {
		return time.Time{}, fmt.Errorf("registry %q with scope %q is not %s", registryID, scope, PublicRegistryID)
	}
	v, err := verify.NewVerifier(registryMaterial{TrustedMaterial: trusted, issuer: issuer},
		verify.WithSignedTimestamps(1), verify.WithTransparencyLog(1))
	if err != nil {
		return time.Time{}, err
	}
	id, err := verify.NewShortCertificateIdentity("", "^$", registryID, "")
	if err != nil {
		return time.Time{}, err
	}
	if _, err := v.Verify(b, verify.NewPolicy(verify.WithArtifactDigest("sha256", digest), verify.WithCertificateIdentity(id))); err != nil {
		return time.Time{}, fmt.Errorf("registry signature: %w", err)
	}
	return signedAt, nil
}

// registryMaterial is the Sigstore trusted root with the registry root
// certificate as the only certificate authority.
type registryMaterial struct {
	root.TrustedMaterial
	issuer *x509.Certificate
}

func (m registryMaterial) FulcioCertificateAuthorities() []root.CertificateAuthority {
	return []root.CertificateAuthority{&root.FulcioCertificateAuthority{Root: m.issuer}}
}

// checkRegistryCertificate checks that issuerDER is a self-signed certificate
// of the pinned Tinfoil key, and that leafDER is a registry signing
// certificate that it issued, valid at signedAt.
func checkRegistryCertificate(leafDER, issuerDER []byte, signedAt time.Time) (leaf, issuer *x509.Certificate, err error) {
	issuer, err = x509.ParseCertificate(issuerDER)
	if err != nil {
		return nil, nil, fmt.Errorf("registry root certificate: %w", err)
	}
	if err := checkPinnedKey(issuer.RawSubjectPublicKeyInfo); err != nil {
		return nil, nil, fmt.Errorf("registry root certificate: %w", err)
	}
	if err := issuer.CheckSignatureFrom(issuer); err != nil {
		return nil, nil, fmt.Errorf("registry root certificate: %w", err)
	}
	leaf, err = x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, nil, fmt.Errorf("registry signing certificate: %w", err)
	}
	if err := checkRegistryLeafProfile(leaf, issuer); err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(issuer)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: signedAt, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		return nil, nil, fmt.Errorf("registry signing certificate: %w", err)
	}
	return leaf, issuer, nil
}

// checkRegistryLeafProfile checks the profile of a registry signing
// certificate: a code-signing end-entity certificate with one critical URI
// SAN, no subject, at most registryCertValidity long, and a key that is not
// the root key.
func checkRegistryLeafProfile(leaf, issuer *x509.Certificate) error {
	if leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}) || len(leaf.UnknownExtKeyUsage) != 0 ||
		leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 || leaf.NotAfter.Sub(leaf.NotBefore) > registryCertValidity ||
		leaf.NotBefore.Before(issuer.NotBefore) || leaf.NotAfter.After(issuer.NotAfter) || len(leaf.Subject.Names) != 0 ||
		len(leaf.URIs) != 1 || len(leaf.DNSNames) != 0 || len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 {
		return errors.New("registry signing certificate has an invalid profile")
	}
	sanOID := asn1.ObjectIdentifier{2, 5, 29, 17}
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(sanOID) {
			continue
		}
		var names []asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &names)
		if !ext.Critical || err != nil || len(rest) != 0 || len(names) != 1 || names[0].Class != asn1.ClassContextSpecific ||
			names[0].Tag != 6 || names[0].IsCompound || string(names[0].Bytes) != leaf.URIs[0].String() {
			return errors.New("registry signing certificate needs exactly one critical URI SAN")
		}
	}
	if subtle.ConstantTimeCompare(leaf.RawSubjectPublicKeyInfo, issuer.RawSubjectPublicKeyInfo) == 1 {
		return errors.New("the registry root key signs a config directly")
	}
	return nil
}

// signingKey returns tinfoilSigningKeyPEM after it checks its fingerprint.
func signingKey() (crypto.PublicKey, []byte, error) {
	block, _ := pem.Decode([]byte(tinfoilSigningKeyPEM))
	if block == nil {
		return nil, nil, errors.New("tinfoil signing key is not PEM")
	}
	if err := checkPinnedKey(block.Bytes); err != nil {
		return nil, nil, err
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, nil, errors.New("tinfoil signing key is not ECDSA P-256")
	}
	return key, block.Bytes, nil
}

// checkPinnedKey checks that spki is the key with TinfoilSigningKeySHA256.
func checkPinnedKey(spki []byte) error {
	sum := sha256.Sum256(spki)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(TinfoilSigningKeySHA256)) != 1 {
		return fmt.Errorf("key %x is not the pinned Tinfoil signing key %s", sum, TinfoilSigningKeySHA256)
	}
	return nil
}

// verifyApproval verifies a Tinfoil freshness approval of want: a
// Rekor-logged statement signed with the pinned Tinfoil key, with an inner
// timestamp no older than FreshnessWindow. It returns the approval time.
func verifyApproval(trusted root.TrustedMaterial, bundleJSON []byte, want *approvedArtifact, now time.Time) (time.Time, error) {
	if len(bundleJSON) == 0 {
		return time.Time{}, errors.New("the enclave serves no freshness approval")
	}
	b, err := parseApprovalBundle(bundleJSON, false)
	if err != nil {
		return time.Time{}, err
	}
	payload := b.GetDsseEnvelope().GetPayload()
	var st approvalStatement
	if err := decodeStrict("freshness approval", payload, &st); err != nil {
		return time.Time{}, err
	}
	digest, err := checkStatement(st.Type, st.PredicateType, predicateApproval, st.Subject)
	if err != nil {
		return time.Time{}, err
	}
	got := approvedArtifact{Kind: st.Predicate.Kind, Repo: st.Predicate.Repo, Tag: st.Predicate.Tag, Name: st.Subject[0].Name, Digest: digest}
	if got != *want {
		return time.Time{}, fmt.Errorf("the freshness approval names %+v, want %+v", got, *want)
	}
	key, spki, err := signingKey()
	if err != nil {
		return time.Time{}, err
	}
	verifier, err := signature.LoadVerifier(key, crypto.SHA256)
	if err != nil {
		return time.Time{}, err
	}
	hint := sha256.Sum256(spki)
	material := keyMaterial{TrustedMaterial: trusted, hint: base64.StdEncoding.EncodeToString(hint[:]),
		key: root.NewExpiringKey(verifier, time.Time{}, time.Time{})}
	v, err := verify.NewVerifier(material, verify.WithNoObserverTimestamps(), verify.WithTransparencyLog(1))
	if err != nil {
		return time.Time{}, err
	}
	digestBytes, err := hex.DecodeString(digest)
	if err != nil {
		return time.Time{}, err
	}
	if _, err := v.Verify(b, verify.NewPolicy(verify.WithArtifactDigest("sha256", digestBytes), verify.WithKey())); err != nil {
		return time.Time{}, fmt.Errorf("freshness approval signature: %w", err)
	}
	approvedAt, err := verifyInnerTimestamp(trusted, st.Predicate.Freshness.RFC3161Timestamp, approvalTimestampDomain, payload, now)
	if err != nil {
		return time.Time{}, fmt.Errorf("freshness approval inner timestamp: %w", err)
	}
	return approvedAt, nil
}

// keyMaterial is the Sigstore trusted root with the pinned Tinfoil key as
// the only public key.
type keyMaterial struct {
	root.TrustedMaterial
	hint string
	key  *root.ExpiringKey
}

func (m keyMaterial) PublicKeyVerifier(hint string) (root.TimeConstrainedVerifier, error) {
	if subtle.ConstantTimeCompare([]byte(hint), []byte(m.hint)) != 1 {
		return nil, fmt.Errorf("key hint %q is not the pinned Tinfoil signing key", hint)
	}
	return m.key, nil
}

// parseApprovalBundle parses a v0.3 DSSE bundle with one signature and
// Rekor v2 inclusion proofs. A certified bundle has a signing certificate and
// one signature timestamp; a keyed one has a key hint and no timestamp.
func parseApprovalBundle(bundleJSON []byte, certified bool) (*bundle.Bundle, error) {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return nil, fmt.Errorf("parse bundle: %w", err)
	}
	env := b.GetDsseEnvelope()
	if b.GetMediaType() != sigstoreBundleV03 || env == nil || env.GetPayloadType() != inTotoPayloadType || len(env.GetSignatures()) != 1 {
		return nil, errors.New("bundle is not a v0.3 in-toto DSSE bundle with one signature")
	}
	vm := b.GetVerificationMaterial()
	stamps := vm.GetTimestampVerificationData().GetRfc3161Timestamps()
	if certified != (vm.GetCertificate() != nil) || (certified && len(stamps) != 1) || (!certified && len(stamps) != 0) {
		return nil, fmt.Errorf("bundle has the wrong verification material (certificate %t, %d timestamps)", vm.GetCertificate() != nil, len(stamps))
	}
	if certified && len(stamps[0].GetSignedTimestamp()) > maxTimestampSize {
		return nil, errors.New("bundle signature timestamp is too large")
	}
	entries := vm.GetTlogEntries()
	if len(entries) == 0 || len(entries) > maxLogEntries {
		return nil, fmt.Errorf("bundle has %d Rekor entries", len(entries))
	}
	for _, e := range entries {
		if e.GetKindVersion().GetKind() != "hashedrekord" || e.GetKindVersion().GetVersion() != "0.0.2" ||
			e.GetIntegratedTime() != 0 || e.GetInclusionProof() == nil || e.GetInclusionPromise() != nil {
			return nil, errors.New("bundle needs Rekor v2 inclusion proofs")
		}
	}
	return &b, nil
}

// checkStatement checks the type and the one subject of a statement and
// returns its SHA-256 digest.
func checkStatement(typ, predicateType, wantPredicate string, subjects []statementSubject) (string, error) {
	if typ != inTotoStatementV1 || predicateType != wantPredicate {
		return "", fmt.Errorf("statement %q with predicate %q, want %q", typ, predicateType, wantPredicate)
	}
	if len(subjects) != 1 || len(subjects[0].Digest) != 1 {
		return "", errors.New("statement needs exactly one subject with one digest")
	}
	digest := subjects[0].Digest["sha256"]
	if err := checkLowerHex("statement subject digest", digest, hexFieldLen); err != nil {
		return "", err
	}
	return digest, nil
}

// verifyInnerTimestamp verifies the RFC 3161 timestamp of a statement: a
// response of Sigstore's timestamp authority over domain and the canonical
// statement without the timestamp. The time must be within FreshnessWindow
// before now and not after now plus futureSkew.
func verifyInnerTimestamp(trusted root.TrustedMaterial, response []byte, domain string, payload []byte, now time.Time) (time.Time, error) {
	if len(response) == 0 || len(response) > maxTimestampSize {
		return time.Time{}, errors.New("the timestamp is absent or too large")
	}
	ts, err := timestamp.ParseResponse(response)
	if err != nil {
		return time.Time{}, err
	}
	if ts.HashAlgorithm != crypto.SHA256 || ts.Policy.String() != sigstoreTSAPolicy {
		return time.Time{}, fmt.Errorf("timestamp hash %v policy %s, want SHA-256 and %s", ts.HashAlgorithm, ts.Policy, sigstoreTSAPolicy)
	}
	input, err := timestampInput(domain, payload)
	if err != nil {
		return time.Time{}, err
	}
	var errs []error
	for _, tsa := range trusted.TimestampingAuthorities() {
		verified, err := tsa.Verify(response, input)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !verified.Time.Equal(ts.Time) {
			errs = append(errs, fmt.Errorf("verified time %s is not the timestamp time %s", verified.Time, ts.Time))
			continue
		}
		if age := now.Sub(ts.Time); age > FreshnessWindow || age < -futureSkew {
			return time.Time{}, fmt.Errorf("approved %s, outside %s of %s",
				ts.Time.UTC().Format(time.RFC3339), FreshnessWindow, now.UTC().Format(time.RFC3339))
		}
		return ts.Time, nil
	}
	return time.Time{}, fmt.Errorf("no trusted timestamp authority signed the timestamp: %w", errors.Join(errs...))
}

// timestampInput returns domain followed by the RFC 8785 canonical form of
// the statement without predicate.freshness. The caller has decoded the
// statement strictly, so its members are the ones the signer timestamped.
func timestampInput(domain string, payload []byte) ([]byte, error) {
	var st map[string]json.RawMessage
	if err := json.Unmarshal(payload, &st); err != nil {
		return nil, err
	}
	var predicate map[string]json.RawMessage
	if err := json.Unmarshal(st["predicate"], &predicate); err != nil {
		return nil, err
	}
	delete(predicate, "freshness")
	p, err := json.Marshal(predicate)
	if err != nil {
		return nil, err
	}
	st["predicate"] = p
	core, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	canonical, err := jsoncanonicalizer.Transform(core)
	if err != nil {
		return nil, err
	}
	return append([]byte(domain), canonical...), nil
}

// endorsementRef returns "sha256:" and the SHA-256 of the DSSE
// pre-authentication encoding of payload.
func endorsementRef(payload []byte) string {
	pae := "DSSEv1 " + strconv.Itoa(len(inTotoPayloadType)) + " " + inTotoPayloadType + " " + strconv.Itoa(len(payload)) + " "
	sum := sha256.Sum256(append([]byte(pae), payload...))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// checkProjectPin checks the config name /org/project/revision against the
// accepted projects (SEE: config.ValidateConfigProject).
func checkProjectPin(name string, projects []string) error {
	if len(projects) == 0 {
		return fmt.Errorf("config %s: no config project is pinned for this model (providers.tinfoil_v3_direct.config_project_allow)", name)
	}
	parts := strings.Split(name, "/")
	if len(parts) != 4 || parts[0] != "" {
		return fmt.Errorf("config name %q is not /org/project/revision", name)
	}
	project := parts[1] + "/" + parts[2]
	if err := config.ValidateConfigProject(project + "@" + parts[3]); err != nil {
		return fmt.Errorf("config name %q: %w", name, err)
	}
	for _, p := range projects {
		if p == project || p == project+"@"+parts[3] {
			return nil
		}
	}
	return fmt.Errorf("config %s is not in config_project_allow %v", name, projects)
}

// readWorkloadConfig reads the members of an endorsed config that teep
// reads. A provenance requirement that teep does not read fails: teep must
// not treat an unknown requirement as met.
func readWorkloadConfig(data []byte) (*workloadConfig, error) {
	var w workloadConfig
	unknown, missing, err := jsonstrict.Unmarshal(data, &w)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	for _, path := range unknown {
		if strings.Contains(path, ".provenance") {
			return nil, fmt.Errorf("config: unknown provenance requirement %q", path)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("config: absent members %v", missing)
	}
	return &w, nil
}

// runtimeFromPin reads the runtime release that a cvm-version value such as
// "0.15.5+gpu@sha256:<hex>" pins.
func runtimeFromPin(pin string) (runtimeRef, error) {
	version, digest, ok := strings.Cut(pin, "@sha256:")
	ref := runtimeRef{Repo: RuntimeRepo, Tag: "v" + strings.TrimPrefix(version, "v"), Digest: digest}
	if !ok || !runtimeTagRE.MatchString(ref.Tag) || checkLowerHex("cvm-version digest", digest, hexFieldLen) != nil {
		return runtimeRef{}, fmt.Errorf("cvm-version %q does not pin a runtime manifest", pin)
	}
	return ref, nil
}

// verifyContainers verifies the build of every container image for which the
// config requires one, and returns one component per build.
func verifyContainers(ctx context.Context, sv *SigstoreVerifier, w *workloadConfig, bundles map[string][]byte) ([]attestation.TinfoilComponentResult, error) {
	var out []attestation.TinfoilComponentResult
	for i := range w.Containers {
		ctr := &w.Containers[i]
		if ctr.Provenance == nil {
			continue
		}
		req := ctr.Provenance.GitHub
		_, digest, ok := strings.Cut(ctr.Image, "@sha256:")
		if !ok || checkLowerHex("container image digest", digest, hexFieldLen) != nil {
			return nil, fmt.Errorf("config container %d image %q is not pinned by digest", i, ctr.Image)
		}
		if !isValidSigstoreRepo(req.Repository) {
			return nil, fmt.Errorf("config container %d names an invalid repository %q", i, req.Repository)
		}
		bundleJSON, ok := bundles[digest]
		if !ok {
			return nil, fmt.Errorf("container image sha256:%s: the enclave serves no build attestation", digest)
		}
		san := "https://github.com/" + req.Repository + "/.github/workflows/" + req.Workflow + "@" + req.Ref
		res, err := sv.verifyBundleResult(ctx, bundleJSON, digest, "^"+regexp.QuoteMeta(san)+"$")
		if err != nil {
			return nil, fmt.Errorf("container image sha256:%s: %w", digest, err)
		}
		cert := res.Signature.Certificate
		if res.Statement.GetPredicateType() != predicateSLSAV1 || cert.RunnerEnvironment != "github-hosted" ||
			cert.SourceRepositoryURI != "https://github.com/"+req.Repository || cert.SourceRepositoryIdentifier != req.RepositoryID ||
			cert.SourceRepositoryRef != req.Ref || cert.SourceRepositoryDigest != req.Commit {
			return nil, fmt.Errorf("container image sha256:%s: the build is not %s %s at %s (%s)", digest, req.Repository, req.Ref, req.Commit, req.Workflow)
		}
		out = append(out, attestation.TinfoilComponentResult{
			Repo: req.Repository, SigstoreVerified: true, OIDCIssuer: cert.Issuer, SAN: cert.SubjectAlternativeName,
		})
	}
	return out, nil
}

// verifyRuntime verifies the runtime release that the endorsed config pins:
// the SLSA provenance of its manifest from the cvmimage release workflow at
// the release tag, and Tinfoil's freshness approval of the manifest.
func verifyRuntime(ctx context.Context, sv *SigstoreVerifier, trusted root.TrustedMaterial, c *attestation.TinfoilConfigCollateral,
	want *runtimeRef, now time.Time,
) (*runtimeManifest, verifiedRelease, error) {
	if c.Runtime.Repo == "" {
		return nil, verifiedRelease{}, errors.New("the enclave serves no runtime collateral")
	}
	if (runtimeRef{Repo: c.Runtime.Repo, Tag: c.Runtime.Tag, Digest: c.Runtime.Digest}) != *want {
		return nil, verifiedRelease{}, fmt.Errorf("the runtime collateral names %s@%s", c.Runtime.Repo, c.Runtime.Tag)
	}
	manifest, err := readManifest(c.RuntimeManifest, want)
	if err != nil {
		return nil, verifiedRelease{}, err
	}
	releaseTag, _, _ := strings.Cut(want.Tag, "+")
	subject := "tinfoil-inference-" + want.Tag + "-manifest.json"
	res, err := sv.verifyBundleResult(ctx, c.RuntimeBundle, want.Digest,
		`^https://github\.com/tinfoilsh/cvmimage/\.github/workflows/release\.yml@refs/tags/`+regexp.QuoteMeta(releaseTag)+`$`)
	if err != nil {
		return nil, verifiedRelease{}, err
	}
	if err := checkCvmimageBuild(res, predicateSLSAV1, releaseTag); err != nil {
		return nil, verifiedRelease{}, err
	}
	matches := 0
	for _, s := range res.Statement.GetSubject() {
		if s.GetName() == subject {
			if s.GetDigest()["sha256"] != want.Digest {
				return nil, verifiedRelease{}, fmt.Errorf("the release subject %s has another digest", subject)
			}
			matches++
		}
	}
	if matches != 1 {
		return nil, verifiedRelease{}, fmt.Errorf("the release has %d subjects named %s", matches, subject)
	}
	approvedAt, err := verifyApproval(trusted, c.Runtime.Freshness,
		&approvedArtifact{Kind: "runtime", Repo: RuntimeRepo, Tag: releaseTag, Name: subject, Digest: want.Digest}, now)
	if err != nil {
		return nil, verifiedRelease{}, err
	}
	cert := res.Signature.Certificate
	return manifest, verifiedRelease{SignerIdentity{OIDCIssuer: cert.Issuer, SAN: cert.SubjectAlternativeName}, approvedAt}, nil
}

// checkCvmimageBuild checks that a verified bundle is a statement of the
// expected predicate type from a GitHub-hosted run of tinfoilsh/cvmimage at
// tag.
func checkCvmimageBuild(res *verify.VerificationResult, predicateType, tag string) error {
	cert := res.Signature.Certificate
	if res.Statement.GetPredicateType() != predicateType || cert.RunnerEnvironment != "github-hosted" ||
		cert.SourceRepositoryIdentifier != cvmimageRepoID || cert.SourceRepositoryOwnerIdentifier != tinfoilOwnerID ||
		cert.SourceRepositoryRef != "refs/tags/"+tag {
		return fmt.Errorf("the bundle is not a %s statement of a GitHub-hosted tinfoilsh/cvmimage build of %s", predicateType, tag)
	}
	return nil
}

// readManifest checks that data is the manifest that want pins and decodes
// it. Its RTMRs must be zero: the runtime measures everything into MRTD.
func readManifest(data []byte, want *runtimeRef) (*runtimeManifest, error) {
	sum := sha256.Sum256(data)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(want.Digest)) != 1 {
		return nil, fmt.Errorf("the runtime manifest SHA-256 %x is not the pinned digest", sum)
	}
	var m runtimeManifest
	if err := decodeStrict("runtime manifest", data, &m); err != nil {
		return nil, err
	}
	t := &m.IGVM.TDXLaunch
	if m.Version != want.Tag || m.IGVM.FormatVersion != 1 {
		return nil, fmt.Errorf("runtime manifest version %q format %d, want %q format 1", m.Version, m.IGVM.FormatVersion, want.Tag)
	}
	if err := checkLowerHex("runtime manifest mrtd", t.MRTD, len(zeroRegister)); err != nil {
		return nil, err
	}
	if t.RTMR0 != zeroRegister || t.RTMR1 != zeroRegister || t.RTMR2 != zeroRegister || t.RTMR3 != zeroRegister {
		return nil, errors.New("runtime manifest format 1 needs zero RTMRs")
	}
	return &m, nil
}

// compareRuntimeTDX compares the quote with the runtime manifest and the
// endorsed config: MRTD and RTMR0-3 are the manifest's, and MR_CONFIG_ID is
// the SHA-256 of the config followed by 16 zero bytes.
func compareRuntimeTDX(m *runtimeManifest, configDigest []byte, tdx *attestation.TDXVerifyResult) error {
	t := &m.IGVM.TDXLaunch
	for _, r := range []struct {
		name, want string
		got        []byte
	}{
		{"MRTD", t.MRTD, tdx.MRTD},
		{"RTMR0", t.RTMR0, tdx.RTMRs[0][:]},
		{"RTMR1", t.RTMR1, tdx.RTMRs[1][:]},
		{"RTMR2", t.RTMR2, tdx.RTMRs[2][:]},
		{"RTMR3", t.RTMR3, tdx.RTMRs[3][:]},
	} {
		if !hexEqual(r.want, hex.EncodeToString(r.got)) {
			return fmt.Errorf("%s %x is not the runtime's %s", r.name, r.got, r.want)
		}
	}
	return checkConfigID(tdx.MRConfigID, configDigest)
}

// configID returns the MR_CONFIG_ID that a config with digest gives: the
// digest followed by zeros, or 48 zero bytes for no config.
func configID(digest []byte) []byte {
	id := make([]byte, 48)
	copy(id, digest)
	return id
}

func checkConfigID(got, digest []byte) error {
	if subtle.ConstantTimeCompare(got, configID(digest)) != 1 {
		return fmt.Errorf("MR_CONFIG_ID %x is not %x", got, configID(digest))
	}
	return nil
}

// verifyPlatformV2 verifies the platform endorsements that the enclave names
// and checks that they endorse the machine of the quote with a policy that
// the quote meets. The result goes to HWMatch or HWMatchErr.
func verifyPlatformV2(ctx context.Context, sv *SigstoreVerifier, c *attestation.TinfoilConfigCollateral, tdx *attestation.TDXVerifyResult,
	intelQuote string, result *attestation.TinfoilSupplyChainResult, now time.Time,
) {
	rel := &c.Platform
	detail, platform, err := checkPlatformV2(ctx, sv, c, tdx, intelQuote, now)
	if err != nil {
		result.Components = append(result.Components, attestation.TinfoilComponentResult{Repo: PlatformRepo, SigstoreErr: err})
		result.HWMatchErr = fmt.Errorf("platform release %s@%s: %w", rel.Repo, rel.Tag, err)
		return
	}
	result.Components = append(result.Components, attestation.TinfoilComponentResult{
		Repo: PlatformRepo, SigstoreVerified: true, OIDCIssuer: platform.signer.OIDCIssuer, SAN: platform.signer.SAN,
	})
	result.HWMatch = fmt.Sprintf("%s@%s policy %s; approval valid until %s", PlatformRepo, rel.Tag, detail,
		platform.approvedAt.Add(FreshnessWindow).UTC().Format(time.RFC3339))
}

func checkPlatformV2(ctx context.Context, sv *SigstoreVerifier, c *attestation.TinfoilConfigCollateral, tdx *attestation.TDXVerifyResult,
	intelQuote string, now time.Time,
) (string, verifiedRelease, error) {
	rel := &c.Platform
	if rel.Repo != PlatformRepo || !strings.HasPrefix(rel.Tag, "platform-v") {
		return "", verifiedRelease{}, errors.New("the enclave names no cvmimage platform release")
	}
	trusted, err := sv.trustedRoot(ctx)
	if err != nil {
		return "", verifiedRelease{}, err
	}
	res, err := sv.verifyBundleResult(ctx, c.PlatformBundle, rel.Digest,
		`^https://github\.com/tinfoilsh/cvmimage/\.github/workflows/platform-release\.yml@refs/tags/`+regexp.QuoteMeta(rel.Tag)+`$`)
	if err != nil {
		return "", verifiedRelease{}, err
	}
	if err := checkCvmimageBuild(res, predicatePlatformV2, rel.Tag); err != nil {
		return "", verifiedRelease{}, err
	}
	if subjects := res.Statement.GetSubject(); len(subjects) != 1 || subjects[0].GetName() != platformSubjectName {
		return "", verifiedRelease{}, fmt.Errorf("the platform release subject is not %s", platformSubjectName)
	}
	approvedAt, err := verifyApproval(trusted, rel.Freshness,
		&approvedArtifact{Kind: "platform", Repo: PlatformRepo, Tag: rel.Tag, Name: platformSubjectName, Digest: rel.Digest}, now)
	if err != nil {
		return "", verifiedRelease{}, err
	}
	predicateJSON, err := protojson.Marshal(res.Statement.GetPredicate())
	if err != nil {
		return "", verifiedRelease{}, err
	}
	detail, err := matchPlatformPolicy(predicateJSON, tdx, intelQuote)
	cert := res.Signature.Certificate
	return detail, verifiedRelease{SignerIdentity{OIDCIssuer: cert.Issuer, SAN: cert.SubjectAlternativeName}, approvedAt}, err
}

// matchPlatformPolicy looks up the machine of the quote, by its PPID, in a
// platform-endorsements/v2 predicate and compares the quote with the TDX
// policy of the machine.
func matchPlatformPolicy(predicateJSON []byte, tdx *attestation.TDXVerifyResult, intelQuote string) (string, error) {
	var pred platformPredicate
	if err := decodeStrict("platform endorsements", predicateJSON, &pred); err != nil {
		return "", err
	}
	if pred.Format != predicatePlatformV2 {
		return "", fmt.Errorf("platform endorsements format %q, want %q", pred.Format, predicatePlatformV2)
	}
	name, ok := pred.Machines[tdx.PPID]
	if tdx.PPID == "" || !ok {
		return "", fmt.Errorf("the platform endorsements do not endorse the machine with PPID %q", tdx.PPID)
	}
	policy, ok := pred.Policies[name]
	if !ok || policy.Platform != "tdx" || policy.TDX == nil {
		return "", fmt.Errorf("machine policy %q is not a TDX policy", name)
	}
	if err := checkTDXPlatformPolicy(policy.TDX, tdx, intelQuote); err != nil {
		return "", fmt.Errorf("machine policy %q: %w", name, err)
	}
	return fmt.Sprintf("%s (machine %.16s...; QE vendor, MR_SEAM, TD_ATTRIBUTES, XFAM, TEE_TCB_SVN match; minimum_tcb_evaluation_data_number %d not compared)",
		name, tdx.PPID, policy.TDX.MinimumTCBEvaluationNum), nil
}

// checkTDXPlatformPolicy compares a quote with a TDX machine policy.
func checkTDXPlatformPolicy(p *tdxPlatformPolicy, tdx *attestation.TDXVerifyResult, intelQuote string) error {
	quote, err := hex.DecodeString(intelQuote)
	if err != nil || len(quote) < 28 {
		return errors.New("the TDX quote has no header")
	}
	minSVN, err := hex.DecodeString(p.MinimumTEETCBSVN)
	if err != nil || len(tdx.TeeTCBSVN) < 16 || !tcbSVNGTE(tdx.TeeTCBSVN[:16], minSVN) {
		return fmt.Errorf("TEE_TCB_SVN %x is below %s", tdx.TeeTCBSVN, p.MinimumTEETCBSVN)
	}
	for _, f := range []struct {
		name, want string
		got        []byte
	}{
		{"qe_vendor_id", p.QEVendorID, quote[12:28]},
		{"mr_seam", p.MRSeam, tdx.MRSeam},
		{"td_attributes", p.TDAttributes, tdx.TDAttributes},
		{"xfam", p.XFAM, tdx.XFAM},
	} {
		if !hexEqual(f.want, hex.EncodeToString(f.got)) {
			return fmt.Errorf("%s %x is not %s", f.name, f.got, f.want)
		}
	}
	return nil
}

// decodeStrict decodes data into v and refuses unknown and absent members.
func decodeStrict(label string, data []byte, v any) error {
	unknown, missing, err := jsonstrict.Unmarshal(data, v)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if len(unknown) > 0 || len(missing) > 0 {
		return fmt.Errorf("%s schema mismatch: unexpected %v, absent %v", label, unknown, missing)
	}
	return nil
}
