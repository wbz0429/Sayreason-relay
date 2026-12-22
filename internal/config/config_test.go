package config

import (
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
