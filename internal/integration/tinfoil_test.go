package integration

import (
	"context"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/verify"
)

func TestIntegration_Tinfoil_Fixture(t *testing.T) {
	env := loadFixture(t, "tinfoil_v3_cloud_tinfoil")
	baseURL := extractBaseURL(t, env.entries)
	cfg, cp := buildVerifyRunConfig(env.manifest.Provider, baseURL)

	report, err := verify.Run(context.Background(), &verify.Options{
		Config:           cfg,
		Provider:         cp,
		ProviderName:     env.manifest.Provider,
		ModelName:        env.manifest.Model,
		Offline:          false,
		Client:           env.client,
		Nonce:            env.nonce,
		CapturedE2EE:     fixtureE2EEResult(env.manifest.E2EE),
		VerificationTime: fixtureVerificationTime(&env),
	})
	if err != nil {
		t.Fatalf("verify.Run: %v", err)
	}

	logReportFactors(t, report)
	assertNoEnforcedFailures(t, report)
	// The router is a gateway, so its evidence is asserted on the gateway
	// factors. SEE: TestVerifyRun_Tinfoil_Fixture.
	assertMustPass(t, report, []string{
		"nonce_match",
		"gateway_tee_quote_present",
		"gateway_tee_reportdata_binding",
		"signing_key_present",
		"e2ee_capable",
		"e2ee_usable",
		"tls_key_binding",
	})
	logReportResult(t, report)
}

func TestIntegration_TinfoilDirect_Fixture(t *testing.T) {
	env := loadFixture(t, "tinfoil_v3_direct_tinfoil")
	cfg, cp := buildVerifyRunConfig(env.manifest.Provider, "https://inference.tinfoil.sh")
	// The capture is of the TDX enclave inf16-0 (deepseek-v4-1-flash
	// v0.0.10+b200, four Blackwell GPUs), selected with enclaves.
	cp.Enclaves = []string{"deepseek-v4-1-flash-inf16-0.tinfoil.containers.tinfoil.dev"}

	report, err := verify.Run(context.Background(), &verify.Options{
		Config:           cfg,
		Provider:         cp,
		ProviderName:     env.manifest.Provider,
		ModelName:        env.manifest.Model,
		Offline:          false,
		Client:           env.client,
		Nonce:            env.nonce,
		CapturedE2EE:     fixtureE2EEResult(env.manifest.E2EE),
		VerificationTime: fixtureVerificationTime(&env),
	})
	if err != nil {
		t.Fatalf("verify.Run: %v", err)
	}

	logReportFactors(t, report)

	assertNoEnforcedFailures(t, report)
	assertMustPass(t, report, []string{
		"nonce_match",
		"tee_quote_present",
		"tee_quote_signature",
		"tee_reportdata_binding",
		"tee_measurement",
		"tee_boot_config",
		"signing_key_present",
		"nvidia_signature",
		"nvidia_nonce_client_bound",
		"nvidia_nras_verified",
		"cpu_gpu_chain",
		"sigstore_code_verified",
		"e2ee_capable",
		"e2ee_usable",
		"tls_key_binding",
	})
	logReportResult(t, report)
}

// The enclave serves v3 collateral: a config that Tinfoil's registry
// endorses and the runtime and platform releases it names. The capture has no
// API key, so e2ee_usable is the only enforced failure.
func TestIntegration_TinfoilDirectConfig_Fixture(t *testing.T) {
	env := loadFixture(t, "tinfoil_v3_direct_config")
	cfg, cp := buildVerifyRunConfig(env.manifest.Provider, "https://inference.tinfoil.sh")
	cp.Enclaves = []string{"deepseek-v4-1-flash-inf16-0.tinfoil.containers.tinfoil.dev"}
	run := func(projects []string) *attestation.VerificationReport {
		cp.ConfigProjectAllow = map[string][]string{env.manifest.Model: projects}
		report, err := verify.Run(context.Background(), &verify.Options{
			Config:           cfg,
			Provider:         cp,
			ProviderName:     env.manifest.Provider,
			ModelName:        env.manifest.Model,
			Client:           env.client,
			Nonce:            env.nonce,
			CapturedE2EE:     fixtureE2EEResult(env.manifest.E2EE),
			VerificationTime: fixtureVerificationTime(&env),
		})
		if err != nil {
			t.Fatalf("verify.Run: %v", err)
		}
		return report
	}

	report := run([]string{"tinfoil-inference/deepseek-v4-1-flash"})
	logReportFactors(t, report)
	failed := report.BlockedFactors()
	blocked := make([]string, 0, len(failed))
	for _, f := range failed {
		blocked = append(blocked, f.Name)
	}
	if len(blocked) != 1 || blocked[0] != "e2ee_usable" {
		t.Errorf("enforced failures %v, want only e2ee_usable", blocked)
	}
	assertMustPass(t, report, []string{
		"tee_measurement",
		"tee_hardware_config",
		"tee_boot_config",
		"measured_model_weights",
		"build_transparency_log",
		"sigstore_code_verified",
		"component_recognition",
		"provider_signer_recognition",
		"component_signature_recognition",
		"tls_key_binding",
		"cpu_gpu_chain",
	})

	report = run([]string{"tinfoil-inference/deepseek-v4-1-flash@v0.0.15"})
	assertMustFail(t, report, []string{"tee_measurement", "sigstore_code_verified", "measured_model_weights"},
		"the endorsed revision is not pinned")
}
