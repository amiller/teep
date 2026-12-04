package tinfoil

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/13rac1/teep/internal/attestation"
)

// Collateral formats. collateral_format names the verification that the
// collateral of a document needs. A document without the member carries v2
// collateral: a code release of a GitHub repository. v3 collateral carries a
// config that a Tinfoil config registry endorses, and the runtime image that
// the config names.
const (
	CollateralFormatV2 = "https://tinfoil.sh/predicate/attestation-collaterals/v2"
	CollateralFormatV3 = "https://tinfoil.sh/predicate/attestation-collaterals/v3"

	configEndorsementV2Format   = "https://tinfoil.sh/collateral/config-endorsement/v2"
	igvmRuntimeV1Format         = "https://tinfoil.sh/collateral/igvm-runtime/v1"
	artifactFreshnessV1Format   = "https://tinfoil.sh/collateral/artifact-freshness/v1"
	containerProvenanceV1Format = "https://tinfoil.sh/collateral/container-provenance/v1"

	collateralIDConfig     = "tinfoil-config"
	collateralIDRuntime    = "runtime"
	collateralIDContainer  = "container:sha256:"
	collateralFreshnessIDs = "-freshness"
)

// v3OnlyFormats and v2OnlyFormats are the collateral formats that belong to
// one collateral format only. A document that mixes them names one
// verification and carries the evidence of the other.
var (
	v3OnlyFormats = []string{configEndorsementV2Format, igvmRuntimeV1Format, artifactFreshnessV1Format}
	v2OnlyFormats = []string{sigstoreCodeV1Format, sigstoreFreshnessV1Format}
)

// v3ReferenceFormats are the formats of the v3 entries that teep reads. An
// entry of one of them under another ID is a second, conflicting copy.
var v3ReferenceFormats = []string{configEndorsementV2Format, igvmRuntimeV1Format, artifactFreshnessV1Format,
	containerProvenanceV1Format, sigstorePlatformV1Format}

// readCollateral reads the collateral of the verification that format names:
// the code and platform releases for v2, the config collateral for v3.
func readCollateral(format string, entries []v3Collateral) (code, platform attestation.TinfoilRelease, config *attestation.TinfoilConfigCollateral, err error) {
	v3 := format == CollateralFormatV3
	if !v3 && format != "" && format != CollateralFormatV2 {
		return code, platform, nil, fmt.Errorf("tinfoil: unsupported collateral_format %q", format)
	}
	foreign := v3OnlyFormats
	if v3 {
		foreign = v2OnlyFormats
	}
	for i := range entries {
		for _, f := range foreign {
			if entries[i].Format == f {
				return code, platform, nil, fmt.Errorf("tinfoil: collateral %q has format %q, which collateral_format %q does not use",
					entries[i].ID, f, format)
			}
		}
	}
	if !v3 {
		code, platform, err = readReleases(entries)
		return code, platform, nil, err
	}
	config, err = readConfigCollateral(entries)
	return code, platform, config, err
}

// readConfigCollateral returns the v3 collateral entries that teep verifies.
// An absent entry leaves its field empty; supply chain verification then
// fails with the reason. checkCollateral has already refused repeated IDs.
func readConfigCollateral(entries []v3Collateral) (*attestation.TinfoilConfigCollateral, error) {
	c := &attestation.TinfoilConfigCollateral{Containers: map[string][]byte{}}
	for i := range entries {
		e := &entries[i]
		var err error
		switch {
		case e.ID == collateralIDConfig:
			err = readConfigEntry(e, c)
		case e.ID == collateralIDRuntime:
			err = readRuntimeEntry(e, c)
		case e.ID == collateralIDPlatform:
			err = readPlatformEntry(e, c)
		case e.ID == collateralIDRuntime+collateralFreshnessIDs:
			c.Runtime.Freshness, err = readApprovalEntry(e)
		case e.ID == collateralIDPlatform+collateralFreshnessIDs:
			c.Platform.Freshness, err = readApprovalEntry(e)
		case strings.HasPrefix(e.ID, collateralIDContainer):
			err = readContainerEntry(e, c)
		case slices.Contains(v3ReferenceFormats, e.Format):
			err = fmt.Errorf("tinfoil: collateral %q has format %q, which belongs to another entry", e.ID, e.Format)
		}
		if err != nil {
			return nil, err
		}
	}
	return c, nil
}

// readEntry checks the format and role of a reference-values entry and
// decodes its data strictly.
func readEntry(e *v3Collateral, format string, v any) error {
	if e.Format != format || e.Role != roleReferenceValues {
		return fmt.Errorf("tinfoil: collateral %q has format %q and role %q, want %q and %q",
			e.ID, e.Format, e.Role, format, roleReferenceValues)
	}
	return unmarshalCollateral(e, v)
}

func readConfigEntry(e *v3Collateral, c *attestation.TinfoilConfigCollateral) error {
	var d struct {
		Config string          `json:"config_base64"`
		Ref    string          `json:"endorsement_ref"`
		Issuer string          `json:"issuer_certificate_der"`
		Bundle json.RawMessage `json:"sigstore_bundle"`
	}
	if err := readEntry(e, configEndorsementV2Format, &d); err != nil {
		return err
	}
	ref, ok := strings.CutPrefix(d.Ref, "sha256:")
	if !ok {
		return fmt.Errorf("tinfoil: collateral %q endorsement_ref %q is not a sha256 reference", e.ID, d.Ref)
	}
	if err := checkLowerHex("collateral "+e.ID+" endorsement_ref", ref, hexFieldLen); err != nil {
		return err
	}
	config, err := decodeCanonicalBase64("collateral "+e.ID+" config_base64", d.Config)
	if err != nil {
		return err
	}
	issuer, err := decodeCanonicalBase64("collateral "+e.ID+" issuer_certificate_der", d.Issuer)
	if err != nil {
		return err
	}
	if len(config) == 0 || len(issuer) == 0 {
		return fmt.Errorf("tinfoil: collateral %q has an empty config or issuer certificate", e.ID)
	}
	c.Config, c.ConfigRef, c.ConfigIssuer, c.ConfigBundle = config, d.Ref, issuer, d.Bundle
	return nil
}

func readRuntimeEntry(e *v3Collateral, c *attestation.TinfoilConfigCollateral) error {
	var d struct {
		Repo           string          `json:"repo"`
		Tag            string          `json:"tag"`
		Digest         string          `json:"digest"`
		Manifest       string          `json:"manifest_base64"`
		SigstoreBundle json.RawMessage `json:"sigstore_bundle"`
	}
	if err := readEntry(e, igvmRuntimeV1Format, &d); err != nil {
		return err
	}
	if err := checkReleaseName(e.ID, &v3ReleaseCollateral{Repo: d.Repo, Tag: d.Tag, Digest: d.Digest}); err != nil {
		return err
	}
	manifest, err := decodeCanonicalBase64("collateral "+e.ID+" manifest_base64", d.Manifest)
	if err != nil {
		return err
	}
	c.Runtime.Repo, c.Runtime.Tag, c.Runtime.Digest, c.RuntimeBundle = d.Repo, d.Tag, d.Digest, d.SigstoreBundle
	c.RuntimeManifest = manifest
	return nil
}

func readPlatformEntry(e *v3Collateral, c *attestation.TinfoilConfigCollateral) error {
	var d v3ReleaseCollateral
	if err := readEntry(e, sigstorePlatformV1Format, &d); err != nil {
		return err
	}
	if err := checkReleaseName(e.ID, &d); err != nil {
		return err
	}
	c.Platform.Repo, c.Platform.Tag, c.Platform.Digest, c.PlatformBundle = d.Repo, d.Tag, d.Digest, d.SigstoreBundle
	return nil
}

func readApprovalEntry(e *v3Collateral) ([]byte, error) {
	var d struct {
		SigstoreBundle json.RawMessage `json:"sigstore_bundle"`
	}
	if err := readEntry(e, artifactFreshnessV1Format, &d); err != nil {
		return nil, err
	}
	return d.SigstoreBundle, nil
}

func readContainerEntry(e *v3Collateral, c *attestation.TinfoilConfigCollateral) error {
	var d struct {
		Digest         string          `json:"digest"`
		SigstoreBundle json.RawMessage `json:"sigstore_bundle"`
	}
	if err := readEntry(e, containerProvenanceV1Format, &d); err != nil {
		return err
	}
	if err := checkLowerHex("collateral "+e.ID+" digest", d.Digest, hexFieldLen); err != nil {
		return err
	}
	if e.ID != collateralIDContainer+d.Digest {
		return fmt.Errorf("tinfoil: collateral %q holds the build of image sha256:%s", e.ID, d.Digest)
	}
	c.Containers[d.Digest] = d.SigstoreBundle
	return nil
}

// checkReleaseName checks the syntax of the release that an entry names.
func checkReleaseName(id string, c *v3ReleaseCollateral) error {
	if !isValidSigstoreRepo(c.Repo) || !releaseTagRE.MatchString(c.Tag) {
		return fmt.Errorf("tinfoil: collateral %q names an invalid release %q@%q", id, c.Repo, c.Tag)
	}
	return checkLowerHex("collateral "+id+" digest", c.Digest, hexFieldLen)
}
