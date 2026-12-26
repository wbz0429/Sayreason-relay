package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadFromEnvDefaultsAndOverrides(t *testing.T) {
	t.Setenv("RELAY_LISTEN_ADDR", "127.0.0.1:7402")
	t.Setenv("ADMIN_BASE_URL", "https://admin.example.com/")
	t.Setenv("ADMIN_MAX_QPS", "15")
	t.Setenv("ADMIN_MAX_CONCURRENCY", "6")
	t.Setenv("RELAY_MAX_FRAME_BYTES", "12582912")
	t.Setenv("RELAY_DRAIN_PRE_DELAY_MS", "250")
	t.Setenv("RELAY_TICKET_TTL_SECONDS", "7200")
	t.Setenv("RELAY_MEDIA_ENDPOINT", "https://s3.example.com/")
	t.Setenv("RELAY_MEDIA_BUCKET", "relay-media")
	t.Setenv("RELAY_MEDIA_ACCESS_KEY", "ak")
	t.Setenv("RELAY_MEDIA_SECRET_KEY", "sk")
	t.Setenv("RELAY_MEDIA_FORCE_PATH_STYLE", "false")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv failed: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:7402" {
		t.Fatalf("unexpected ListenAddr: %s", cfg.ListenAddr)
	}
	if cfg.AdminBaseURL != "https://admin.example.com" {
		t.Fatalf("unexpected AdminBaseURL: %s", cfg.AdminBaseURL)
	}
	if cfg.AdminMaxQPS != 15 || cfg.AdminMaxConcurrency != 6 {
		t.Fatalf("unexpected guard caps: qps=%v conc=%d", cfg.AdminMaxQPS, cfg.AdminMaxConcurrency)
	}
	if cfg.MaxFrameBytes != 12582912 {
		t.Fatalf("unexpected MaxFrameBytes: %d", cfg.MaxFrameBytes)
	}
	if cfg.DrainPreDelay != 250*time.Millisecond {
		t.Fatalf("unexpected DrainPreDelay: %v", cfg.DrainPreDelay)
	}
	if cfg.TicketTTL != 2*time.Hour {
		t.Fatalf("unexpected TicketTTL: %v", cfg.TicketTTL)
	}
	if !cfg.MediaConfigured() || cfg.MediaForcePathStyle {
		t.Fatalf("expected MediaConfigured=true and ForcePathStyle=false")
	}
}

func TestConfigValidation(t *testing.T) {
	cfg := Default()
	cfg.AdminMaxQPS = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for AdminMaxQPS=0")
	}
	cfg = Default()
	cfg.MaxFrameBytes = 100
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for tiny MaxFrameBytes")
	}
	cfg = Default()
	cfg.PolicyStateFile = "relative/product-versions.json"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for relative RELAY_POLICY_STATE_FILE")
	}
	cfg = Default()
	cfg.PolicyStateFile = "/var/lib/sayreason-relay/product-versions.json"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected absolute RELAY_POLICY_STATE_FILE valid, got %v", err)
	}
}

func TestPolicyStateFileEnvLoad(t *testing.T) {
	t.Setenv("RELAY_POLICY_STATE_FILE", "/tmp/sayreason-policy-state.json")
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv with RELAY_POLICY_STATE_FILE failed: %v", err)
	}
	if cfg.PolicyStateFile != "/tmp/sayreason-policy-state.json" {
		t.Fatalf("unexpected PolicyStateFile: %q", cfg.PolicyStateFile)
	}
	t.Setenv("RELAY_POLICY_STATE_FILE", "product-versions.json")
	if _, err := LoadFromEnv(); err == nil {
		t.Fatal("expected relative RELAY_POLICY_STATE_FILE to fail LoadFromEnv")
	}
}

func TestSayreasonBrandDefaultAdminBaseURL(t *testing.T) {
	t.Setenv("SAYREASON_BRAND", "sayreason")
	t.Setenv("RELAY_BRAND", "")
	t.Setenv("RELAY_AUTH_MODE", "jwks_only")
	t.Setenv("SAYREASON_IDP_ORIGIN", "")
	t.Setenv("SAYREASON_ADMIN_ORIGIN", "")
	t.Setenv("ADMIN_BASE_URL", "")
	t.Setenv("RELAY_ADMIN_JWKS_URL", "")
	t.Setenv("SAYREASON_JWKS_URL", "")
	t.Setenv("SAYREASON_ADMIN_JWKS_URL", "")
	t.Setenv("RELAY_ADMIN_ISSUER", "")
	t.Setenv("SAYREASON_ADMIN_ISSUER", "")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv sayreason default failed: %v", err)
	}
	if cfg.AdminBaseURL != DefaultSayreasonAdminBaseURL {
		t.Fatalf("expected sayreason default AdminBaseURL %q, got %q", DefaultSayreasonAdminBaseURL, cfg.AdminBaseURL)
	}
	if cfg.EffectiveJWKSURL() != "https://user.sayreason.com/.well-known/jwks.json" {
		t.Fatalf("expected sayreason default JWKS URL, got %q", cfg.EffectiveJWKSURL())
	}
	if cfg.EffectiveIssuer() != "https://user.sayreason.com" {
		t.Fatalf("expected sayreason default issuer, got %q", cfg.EffectiveIssuer())
	}

	// DFCode brand retains legacy default.
	t.Setenv("SAYREASON_BRAND", "dfcode")
	cfgDF, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv dfcode default failed: %v", err)
	}
	if cfgDF.AdminBaseURL != DefaultAdminBaseURL {
		t.Fatalf("expected dfcode default AdminBaseURL %q, got %q", DefaultAdminBaseURL, cfgDF.AdminBaseURL)
	}
}

func TestSayreasonUnifiedEnvFallbacks(t *testing.T) {
	t.Setenv("SAYREASON_BRAND", "sayreason")
	t.Setenv("RELAY_AUTH_MODE", "jwks_only")
	t.Setenv("SAYREASON_IDP_ORIGIN", "")
	t.Setenv("SAYREASON_ADMIN_ORIGIN", "https://idp.corp.example.com/")
	t.Setenv("ADMIN_BASE_URL", "https://legacy.example.com")
	t.Setenv("RELAY_ADMIN_JWKS_URL", "")
	t.Setenv("SAYREASON_JWKS_URL", "https://idp.corp.example.com/.well-known/jwks.json")
	t.Setenv("SAYREASON_ADMIN_JWKS_URL", "https://admin-fallback.corp.example.com/.well-known/jwks.json")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv failed: %v", err)
	}
	if cfg.Brand != BrandSayreason || cfg.ServiceName() != "sayreason-relay" {
		t.Fatalf("unexpected brand/service: %s / %s", cfg.Brand, cfg.ServiceName())
	}
	if cfg.AdminBaseURL != "https://idp.corp.example.com" {
		t.Fatalf("expected SAYREASON_ADMIN_ORIGIN fallback, got %s", cfg.AdminBaseURL)
	}
	// SAYREASON_JWKS_URL must take precedence over SAYREASON_ADMIN_JWKS_URL (matching Peer Hub).
	if cfg.EffectiveJWKSURL() != "https://idp.corp.example.com/.well-known/jwks.json" {
		t.Fatalf("expected SAYREASON_JWKS_URL > SAYREASON_ADMIN_JWKS_URL, got %s", cfg.EffectiveJWKSURL())
	}

	// SAYREASON_ADMIN_JWKS_URL acts as fallback when SAYREASON_JWKS_URL is unset.
	t.Setenv("SAYREASON_JWKS_URL", "")
	cfgAdminFallback, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv admin jwks fallback failed: %v", err)
	}
	if cfgAdminFallback.EffectiveJWKSURL() != "https://admin-fallback.corp.example.com/.well-known/jwks.json" {
		t.Fatalf("expected SAYREASON_ADMIN_JWKS_URL fallback, got %s", cfgAdminFallback.EffectiveJWKSURL())
	}
	t.Setenv("SAYREASON_JWKS_URL", "https://idp.corp.example.com/.well-known/jwks.json")

	// Explicit SAYREASON_IDP_ORIGIN and RELAY_ADMIN_JWKS_URL must win over fallbacks.
	t.Setenv("SAYREASON_IDP_ORIGIN", "https://user.sayreason.com/")
	t.Setenv("RELAY_ADMIN_JWKS_URL", "https://user.sayreason.com/.well-known/jwks.json")
	cfg2, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv explicit override failed: %v", err)
	}
	if cfg2.AdminBaseURL != "https://user.sayreason.com" {
		t.Fatalf("expected SAYREASON_IDP_ORIGIN precedence, got %s", cfg2.AdminBaseURL)
	}
	if cfg2.EffectiveJWKSURL() != "https://user.sayreason.com/.well-known/jwks.json" {
		t.Fatalf("expected RELAY_ADMIN_JWKS_URL precedence, got %s", cfg2.EffectiveJWKSURL())
	}
}

func TestSayreasonContainerDeployAssets(t *testing.T) {
	root := filepath.Join("..", "..")
	mustContain := func(rel string, snippets ...string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		text := string(raw)
		for _, want := range snippets {
			if !strings.Contains(text, want) {
				t.Fatalf("%s missing expected content %q", rel, want)
			}
		}
	}
	mustNotContain := func(rel string, snippets ...string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		text := string(raw)
		for _, bad := range snippets {
			if strings.Contains(text, bad) {
				t.Fatalf("%s unexpectedly contains %q", rel, bad)
			}
		}
	}

	mustContain("Dockerfile",
		"golang:1.24-alpine AS builder",
		"CGO_ENABLED=0",
		"alpine:3.21 AS runtime",
		"USER 10001:10001",
		"HEALTHCHECK",
		"/readyz",
		"SAYREASON_BRAND=sayreason",
	)
	mustContain(".dockerignore", ".env", "bin", "deploy")
	mustContain("deploy/sayreason-relay@.service", "SAYREASON_BRAND=sayreason", "User=sayreason", "NoNewPrivileges=true")
	mustContain("deploy/dfcode-relay@.service", "User=dfcode-relay", "ExecStart=/usr/local/bin/dfcode-relay")
	mustContain("deploy/.env.example",
		"SAYREASON_BRAND=sayreason",
		"SAYREASON_IDP_ORIGIN=https://user.sayreason.com",
		"SAYREASON_JWKS_URL=https://user.sayreason.com/.well-known/jwks.json",
		"RELAY_ED25519_SEED_HEX=REPLACE_WITH_",
		"RELAY_INTERNAL_SECRET=REPLACE_WITH_",
		"PEER_HUB_OIDC_CLIENT_SECRET=REPLACE_WITH_",
		"NODE_EXTRA_CA_CERTS=/etc/ssl/certs/corp-ca.crt",
		"Form B",
		"Form C",
	)
	mustContain("deploy/docker-compose.sayreason.yml",
		"sayreason-peer-hub:",
		"sayreason-relay:",
		"sayreason-relay-2:",
		"sayreason-redis:",
		"sayreason-admin:",
		"sayreason-knowledge-hub:",
		"sayreason-superagent:",
		`user: "redis"`,
		"required: false",
		"RELAY_ADMIN_JWKS_URL: ${RELAY_ADMIN_JWKS_URL:-}",
		"RELAY_ADMIN_ISSUER: ${RELAY_ADMIN_ISSUER:-}",
		"SAYREASON_IDP_ORIGIN: ${SAYREASON_IDP_ORIGIN:-}",
		"SAYREASON_ADMIN_ORIGIN: ${SAYREASON_ADMIN_ORIGIN:-}",
		"PEER_HUB_JWKS_URL: ${PEER_HUB_JWKS_URL:-}",
		"PEER_HUB_DB: ${PEER_HUB_DB:-}",
		"NODE_EXTRA_CA_CERTS: ${NODE_EXTRA_CA_CERTS:-}",
		"RELAY_CORS_ORIGINS: ${RELAY_CORS_ORIGINS:-}",
	)
	mustNotContain("deploy/docker-compose.sayreason.yml",
		"SAYREASON_IDP_ORIGIN: ${SAYREASON_IDP_ORIGIN:-https://",
		"PEER_HUB_JWKS_URL: ${PEER_HUB_JWKS_URL:-${",
		"PEER_HUB_DB: ${PEER_HUB_DB:-/data/",
		"RELAY_CORS_ORIGINS: ${RELAY_CORS_ORIGINS:-*}",
	)
	mustContain("deploy/README-sayreason-deploy.md",
		"Form B",
		"Form C",
		"VACUUM INTO",
		"NODE_EXTRA_CA_CERTS=/etc/ssl/certs/corp-ca.crt",
		"Co-Deploying Alongside Legacy DFCode Services",
		"<STAGING_HOST_IP>",
	)
	mustNotContain("deploy/README-sayreason-deploy.md", "221.0.79.251")
}
