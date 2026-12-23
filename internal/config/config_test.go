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
}

func TestSayreasonUnifiedEnvFallbacks(t *testing.T) {
	t.Setenv("SAYREASON_BRAND", "sayreason")
	t.Setenv("RELAY_AUTH_MODE", "jwks_only")
	t.Setenv("SAYREASON_IDP_ORIGIN", "")
	t.Setenv("SAYREASON_ADMIN_ORIGIN", "https://idp.corp.example.com/")
	t.Setenv("ADMIN_BASE_URL", "https://legacy.example.com")
	t.Setenv("RELAY_ADMIN_JWKS_URL", "")
	t.Setenv("SAYREASON_ADMIN_JWKS_URL", "")
	t.Setenv("SAYREASON_JWKS_URL", "https://idp.corp.example.com/.well-known/jwks.json")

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
	if cfg.EffectiveJWKSURL() != "https://idp.corp.example.com/.well-known/jwks.json" {
		t.Fatalf("expected SAYREASON_JWKS_URL fallback, got %s", cfg.EffectiveJWKSURL())
	}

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
	)
	mustContain("deploy/README-sayreason-deploy.md", "Form B", "Form C", "VACUUM INTO", "221.0.79.251")
}
