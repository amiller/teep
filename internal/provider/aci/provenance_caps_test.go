package aci_test

import (
	"context"
	"testing"

	"github.com/13rac1/teep/internal/provider/aci"
)

// Phala's gateway of 2026-12-04 names its launcher source in
// source_provenance.image_provenance, adds build_output_sha256 and
// service_capabilities.tee_only. All are defined members, read by no check.
func TestParseCanonicalLauncherProvenanceAndTEEOnly(t *testing.T) {
	body := mutateCanonical(t, func(top map[string]any) {
		sp := attestationMap(top)["source_provenance"].(map[string]any)
		sp["image_provenance"] = map[string]any{
			"launcher_source": "https://github.com/redpill-ai/private-ai-launcher@eba94d9bf8dbffcbbfd4e193eefb2a7c7cf22b6e",
			"source_sha256":   "df6b9eea497171a0d193e5dd2cc7d376b1fb145344a447faa59eb17d233f8e40",
		}
		sp["build_output_sha256"] = "d3648a65032111475e6539b1e24c596069378b3b8722ce687bcccd652e3f31bf"
		top["service_capabilities"].(map[string]any)["tee_only"] = true
	})
	raw, err := aci.ParseCanonical(context.Background(), body, "phalacloud")
	if err != nil {
		t.Fatalf("ParseCanonical: %v", err)
	}
	if len(raw.UnknownFields) != 0 || len(raw.MissingFields) != 0 {
		t.Errorf("unknown %v missing %v", raw.UnknownFields, raw.MissingFields)
	}
}
