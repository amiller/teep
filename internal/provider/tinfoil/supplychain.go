package tinfoil

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/attestation"
)

// VerifySupplyChain checks a Tinfoil enclave's quote against its signed
// releases.
//
// For v2 collateral these are the code release for RTMR1 and RTMR2 (TDX) or
// the launch measurement (SEV-SNP), and, for TDX, the platform release for
// MRTD and RTMR0. repo is the code repo the caller expects; the release the
// enclave names in its collateral must be in it.
//
// For v3 collateral these are the config that Tinfoil's registry endorses,
// whose project must be in projects, the runtime release that the config
// pins, for MRTD and RTMR0-3, and the platform release, which must endorse
// the machine. MR_CONFIG_ID must be the SHA-256 of the config.
//
// now is the time freshness witnesses and approvals are checked against;
// zero means the wall clock. With client nil (offline) it runs only the checks
// that need no network: the GPU binding flags and the TDX policy.
func VerifySupplyChain(
	ctx context.Context,
	client *http.Client,
	raw *attestation.RawAttestation,
	repo string,
	projects []string,
	tdx *attestation.TDXVerifyResult,
	sev *attestation.SEVVerifyResult,
	mrSeamAllow map[string]struct{},
	now time.Time,
) *attestation.TinfoilSupplyChainResult {
	result := &attestation.TinfoilSupplyChainResult{}
	if now.IsZero() {
		now = time.Now()
	}

	bindingDetail := ""
	if tdx != nil {
		bindingDetail = tdx.ReportDataBindingDetail
	} else if sev != nil {
		bindingDetail = sev.ReportDataBindingDetail
	}
	result.GPUHashBound = strings.Contains(bindingDetail, "gpu_bound=true")
	result.NVSwitchHashBound = strings.Contains(bindingDetail, "nvswitch_bound=true")
	result.NVSwitchExpected = strings.Contains(bindingDetail, "nvswitch_bound=")

	tdxOK := tdx != nil && tdx.ParseErr == nil
	if tdxOK {
		var configDigest []byte
		if raw.TinfoilConfig != nil {
			sum := sha256.Sum256(raw.TinfoilConfig.Config)
			configDigest = sum[:]
		}
		pol := CheckTDXPolicy(tdx, mrSeamAllow, configDigest)
		result.TDXPolicyErr = pol.Err()
		if result.TDXPolicyErr == nil {
			result.TDXPolicyDetail = "Tinfoil TDX policy: TD_ATTRIBUTES, XFAM, MR_SEAM, MR_CONFIG_ID, MR_OWNER, MR_OWNER_CONFIG, RTMR3, TEE_TCB_SVN all pass"
			if configDigest != nil {
				result.TDXPolicyDetail += fmt.Sprintf(" (MR_CONFIG_ID is the carried config %x; sigstore_code_verified authenticates it)", configDigest[:8])
			}
		} else {
			result.TDXPolicyDetail = fmt.Sprintf("Tinfoil TDX policy checks failed: %v", result.TDXPolicyErr)
		}
	}
	if client == nil {
		return result
	}
	sv := NewSigstoreVerifier(client)
	if raw.TinfoilConfig != nil {
		verifyConfigSupplyChain(ctx, sv, raw, projects, tdx, result, now)
		return result
	}
	if len(projects) > 0 {
		result.SigstoreErr = fmt.Errorf("config_project_allow pins %v, but the enclave serves v2 collateral, which names no config", projects)
		return result
	}

	code := raw.TinfoilCodeRelease
	predicateBytes, predicateType, signer, err := verifyNamedRelease(ctx, sv, code, "code", repo, now)
	if err != nil {
		result.SigstoreErr = err
		result.Components = append(result.Components, attestation.TinfoilComponentResult{Repo: repo, SigstoreErr: err})
		return result
	}
	result.SigstoreVerified = true
	result.Components = append(result.Components, attestation.TinfoilComponentResult{
		Repo: repo, SigstoreVerified: true, OIDCIssuer: signer.OIDCIssuer, SAN: signer.SAN,
	})
	result.SigstoreDetail = fmt.Sprintf("Sigstore DSSE verified for %s@%s, witnessed fresh (predicate: %s)",
		repo, code.Tag, predicateType)

	if predicateType != PredicateMultiPlatform {
		result.CodeMatchErr = fmt.Errorf("unexpected predicate type %q, want %q", predicateType, PredicateMultiPlatform)
		return result
	}
	codeMeasurements, err := ParseMultiPlatformPredicate(predicateBytes)
	if err != nil {
		result.CodeMatchErr = fmt.Errorf("parse multi-platform predicate: %w", err)
		return result
	}

	switch {
	case tdxOK:
		enclave := EnclaveMeasurementsFromTDX(tdx)
		if err := CompareMultiPlatformTDX(codeMeasurements, enclave); err != nil {
			result.CodeMatchErr = err
		} else {
			result.CodeMatch = true
			result.CodeMatchDetail = fmt.Sprintf("TDX code measurements match %s@%s (RTMR1=%.16s..., RTMR2=%.16s...)",
				repo, code.Tag, codeMeasurements.RTMR1, codeMeasurements.RTMR2)
		}
		verifyPlatform(ctx, sv, raw.TinfoilPlatformRelease, enclave, result, now)

	case sev != nil && sev.ParseErr == nil:
		enclave := EnclaveMeasurementsFromSEV(sev)
		if err := CompareMultiPlatformSEVSNP(codeMeasurements, enclave); err != nil {
			result.CodeMatchErr = err
		} else {
			result.CodeMatch = true
			result.CodeMatchDetail = fmt.Sprintf("SEV-SNP launch measurement matches %s@%s (%.16s...)",
				repo, code.Tag, codeMeasurements.SNPMeasurement)
		}

	default:
		result.CodeMatchErr = errors.New("no parseable TDX or SEV-SNP result for code measurement comparison")
	}
	return result
}

// verifyPlatform matches the TDX MRTD and RTMR0 against the platform release
// the enclave names.
func verifyPlatform(ctx context.Context, sv *SigstoreVerifier, rel attestation.TinfoilRelease,
	enclave *EnclaveMeasurements, result *attestation.TinfoilSupplyChainResult, now time.Time,
) {
	predicateBytes, predicateType, signer, err := verifyNamedRelease(ctx, sv, rel, "platform", PlatformRepo, now)
	if err == nil && predicateType != PredicatePlatformEndorsements {
		err = fmt.Errorf("unexpected platform predicate type %q", predicateType)
	}
	if err != nil {
		result.Components = append(result.Components, attestation.TinfoilComponentResult{Repo: PlatformRepo, SigstoreErr: err})
		result.HWMatchErr = fmt.Errorf("platform release: %w", err)
		return
	}
	result.Components = append(result.Components, attestation.TinfoilComponentResult{
		Repo: PlatformRepo, SigstoreVerified: true, OIDCIssuer: signer.OIDCIssuer, SAN: signer.SAN,
	})
	entries, err := ParsePlatformMeasurements(predicateBytes)
	if err != nil {
		result.HWMatchErr = err
		return
	}
	shape, err := MatchHardwareMeasurements(entries, enclave)
	if err != nil {
		result.HWMatchErr = fmt.Errorf("%s@%s: %w", PlatformRepo, rel.Tag, err)
		return
	}
	result.HWMatch = shape + " in " + PlatformRepo + "@" + rel.Tag
}

// verifyNamedRelease verifies the release named in one collateral entry,
// which must belong to wantRepo.
func verifyNamedRelease(ctx context.Context, sv *SigstoreVerifier, rel attestation.TinfoilRelease, entry, wantRepo string, now time.Time,
) (predicateBytes []byte, predicateType string, signer SignerIdentity, err error) {
	if rel.Repo == "" {
		return nil, "", SignerIdentity{}, fmt.Errorf("the enclave names no %s release in its collateral", entry)
	}
	if rel.Repo != wantRepo {
		return nil, "", SignerIdentity{}, fmt.Errorf("the enclave's %s release is in %s, want %s", entry, rel.Repo, wantRepo)
	}
	return sv.VerifyRelease(ctx, rel, now)
}
