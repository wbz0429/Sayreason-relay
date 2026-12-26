package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	AuthModeLegacyGuard = "legacy_guard"
	AuthModeHybrid      = "hybrid"
	AuthModeJWKSOnly    = "jwks_only"

	BrandDFCode    = "dfcode"
	BrandSayreason = "sayreason"

	DefaultListenAddr            = ":7401"
	DefaultAdminBaseURL          = "https://user.dfcode.cn"
	DefaultSayreasonAdminBaseURL = "https://user.sayreason.com"
	DefaultAdminAudience        = "assistant-relay"
	DefaultJWKSRefreshSeconds   = 300
	DefaultAdminMaxQPS          = 20.0
	DefaultAdminMaxConcurrency  = 4
	DefaultAdminTimeoutMs       = 5000
	DefaultAdminCBThreshold     = 3
	DefaultAdminCBOpenSeconds   = 15
	DefaultTicketTTLSeconds     = 14400 // 4h
	DefaultTicketGraceSeconds   = 7200  // 2h
	DefaultGraceRenewalSeconds  = 1800  // 30m
	DefaultMaxFrameBytes        = 524288 // 512 KiB (configurable up to 12 MiB during transition)
	DefaultMaxMediaBytes        = 20 * 1024 * 1024
	DefaultMaxQueueFrames       = 256
	DefaultMaxQueueBytes        = 2 * 1024 * 1024
	DefaultMaxHostsPerUser      = 4
	DefaultMaxMobilesPerHost    = 4
	DefaultMaxHostsGlobal       = 50000
	DefaultDrainPreDelayMs      = 5000
	DefaultDrainBatchSize       = 200
	DefaultDrainBatchIntervalMs = 50
	DefaultDrainTimeoutMs       = 15000
	DefaultWSReadTimeoutSeconds = 90
	DefaultWSWriteWaitSeconds   = 10
	DefaultWSPingIntervalSec    = 30
	DefaultMediaPresignTTLSec   = 300
)

type Config struct {
	ListenAddr string
	NodeID     string
	LogLevel   string
	Brand      string // "dfcode" | "sayreason"

	// Public URL configuration
	PublicWSURL   string // e.g. wss://relay.dfcode.cn/v1/ws
	PublicBaseURL string // e.g. https://relay.dfcode.cn
	CORSOrigins   string // comma-separated origins or "*"

	// Auth mode & Admin identity verification (Phase A legacy_guard -> Phase B hybrid / jwks_only)
	AuthMode            string // "legacy_guard" | "hybrid" | "jwks_only"
	AdminBaseURL        string
	AdminJWKSURL        string
	AdminIssuer         string
	AdminAudience       string
	JWKSRefreshInterval time.Duration
	AdminMaxQPS         float64
	AdminMaxBurst       int
	AdminMaxConcurrency int
	AdminTimeout        time.Duration
	AdminCBThreshold    int
	AdminCBOpenDuration time.Duration

	// Ed25519 ticket signing & shard routing
	Ed25519SeedHex       string
	Ed25519SeedFile      string
	Ed25519PrevPubHex    []string
	ShardSecret          string
	TicketTTL            time.Duration
	TicketGraceWindow    time.Duration
	GraceRenewalTTL      time.Duration
	InternalRevokeSecret string
	PolicyStateFile      string

	// WebSocket & Hub limits
	MaxFrameBytes   int64
	MaxMediaBytes   int64
	MaxQueueFrames  int
	MaxQueueBytes   int
	MaxHostsPerUser int
	MaxMobilesHost  int
	MaxHostsGlobal  int
	WSReadTimeout   time.Duration
	WSWriteWait     time.Duration
	WSPingInterval  time.Duration

	// Graceful drain settings
	DrainPreDelay      time.Duration
	DrainBatchSize     int
	DrainBatchInterval time.Duration
	DrainTimeout       time.Duration

	// Optional Redis broker
	RedisURL string

	// Optional S3/OSS/COS/MinIO media offload
	MediaEndpoint       string
	MediaPublicEndpoint string
	MediaBucket         string
	MediaRegion         string
	MediaAccessKey      string
	MediaSecretKey      string
	MediaForcePathStyle bool
	MediaPresignTTL     time.Duration
}

func LoadFromEnv() (Config, error) {
	cfg := Default()

	if v := strings.TrimSpace(os.Getenv("RELAY_LISTEN_ADDR")); v != "" {
		cfg.ListenAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_NODE_ID")); v != "" {
		cfg.NodeID = v
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_LOG_LEVEL")); v != "" {
		cfg.LogLevel = strings.ToLower(v)
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_PUBLIC_WS_URL")); v != "" {
		cfg.PublicWSURL = v
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_PUBLIC_BASE_URL")); v != "" {
		cfg.PublicBaseURL = v
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_CORS_ORIGINS")); v != "" {
		cfg.CORSOrigins = v
	}

	if v := strings.TrimSpace(os.Getenv("SAYREASON_BRAND")); v != "" {
		cfg.Brand = strings.ToLower(v)
	} else if v := strings.TrimSpace(os.Getenv("RELAY_BRAND")); v != "" {
		cfg.Brand = strings.ToLower(v)
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_AUTH_MODE")); v != "" {
		cfg.AuthMode = strings.ToLower(v)
	} else if v := strings.TrimSpace(os.Getenv("AUTH_MODE")); v != "" {
		cfg.AuthMode = strings.ToLower(v)
	}
	if v := strings.TrimSpace(os.Getenv("SAYREASON_IDP_ORIGIN")); v != "" {
		cfg.AdminBaseURL = strings.TrimRight(v, "/")
	} else if v := strings.TrimSpace(os.Getenv("SAYREASON_ADMIN_ORIGIN")); v != "" {
		cfg.AdminBaseURL = strings.TrimRight(v, "/")
	} else if v := strings.TrimSpace(os.Getenv("ADMIN_BASE_URL")); v != "" {
		cfg.AdminBaseURL = strings.TrimRight(v, "/")
	} else if cfg.Brand == BrandSayreason {
		cfg.AdminBaseURL = DefaultSayreasonAdminBaseURL
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_ADMIN_JWKS_URL")); v != "" {
		cfg.AdminJWKSURL = v
	} else if v := strings.TrimSpace(os.Getenv("SAYREASON_JWKS_URL")); v != "" {
		cfg.AdminJWKSURL = v
	} else if v := strings.TrimSpace(os.Getenv("SAYREASON_ADMIN_JWKS_URL")); v != "" {
		cfg.AdminJWKSURL = v
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_ADMIN_ISSUER")); v != "" {
		cfg.AdminIssuer = strings.TrimRight(v, "/")
	} else if v := strings.TrimSpace(os.Getenv("SAYREASON_ADMIN_ISSUER")); v != "" {
		cfg.AdminIssuer = strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_ADMIN_AUDIENCE")); v != "" {
		cfg.AdminAudience = v
	}
	if err := parseEnvSec("RELAY_JWKS_REFRESH_SECONDS", &cfg.JWKSRefreshInterval); err != nil {
		return cfg, err
	}
	if err := parseEnvFloat("ADMIN_MAX_QPS", &cfg.AdminMaxQPS); err != nil {
		return cfg, err
	}
	if err := parseEnvInt("ADMIN_MAX_BURST", &cfg.AdminMaxBurst); err != nil {
		return cfg, err
	}
	if err := parseEnvInt("ADMIN_MAX_CONCURRENCY", &cfg.AdminMaxConcurrency); err != nil {
		return cfg, err
	}
	if err := parseEnvMs("ADMIN_TIMEOUT_MS", &cfg.AdminTimeout); err != nil {
		return cfg, err
	}
	if err := parseEnvInt("ADMIN_CB_THRESHOLD", &cfg.AdminCBThreshold); err != nil {
		return cfg, err
	}
	if err := parseEnvSec("ADMIN_CB_OPEN_SECONDS", &cfg.AdminCBOpenDuration); err != nil {
		return cfg, err
	}

	cfg.Ed25519SeedHex = strings.TrimSpace(os.Getenv("RELAY_ED25519_SEED_HEX"))
	cfg.Ed25519SeedFile = strings.TrimSpace(os.Getenv("RELAY_ED25519_SEED_FILE"))
	if v := strings.TrimSpace(os.Getenv("RELAY_ED25519_PREV_PUBKEYS_HEX")); v != "" {
		for _, part := range strings.Split(v, ",") {
			if p := strings.TrimSpace(part); p != "" {
				cfg.Ed25519PrevPubHex = append(cfg.Ed25519PrevPubHex, p)
			}
		}
	}
	cfg.ShardSecret = strings.TrimSpace(os.Getenv("RELAY_SHARD_SECRET"))
	if err := parseEnvSec("RELAY_TICKET_TTL_SECONDS", &cfg.TicketTTL); err != nil {
		return cfg, err
	}
	if err := parseEnvSec("RELAY_TICKET_GRACE_SECONDS", &cfg.TicketGraceWindow); err != nil {
		return cfg, err
	}
	if err := parseEnvSec("RELAY_GRACE_RENEWAL_SECONDS", &cfg.GraceRenewalTTL); err != nil {
		return cfg, err
	}
	cfg.InternalRevokeSecret = strings.TrimSpace(os.Getenv("RELAY_INTERNAL_SECRET"))
	cfg.PolicyStateFile = strings.TrimSpace(os.Getenv("RELAY_POLICY_STATE_FILE"))

	if err := parseEnvInt64("RELAY_MAX_FRAME_BYTES", &cfg.MaxFrameBytes); err != nil {
		return cfg, err
	}
	if err := parseEnvInt64("RELAY_MAX_MEDIA_BYTES", &cfg.MaxMediaBytes); err != nil {
		return cfg, err
	}
	if err := parseEnvInt("RELAY_MAX_QUEUE_FRAMES", &cfg.MaxQueueFrames); err != nil {
		return cfg, err
	}
	if err := parseEnvInt("RELAY_MAX_QUEUE_BYTES", &cfg.MaxQueueBytes); err != nil {
		return cfg, err
	}
	if err := parseEnvInt("RELAY_MAX_HOSTS_PER_USER", &cfg.MaxHostsPerUser); err != nil {
		return cfg, err
	}
	if err := parseEnvInt("RELAY_MAX_MOBILES_PER_HOST", &cfg.MaxMobilesHost); err != nil {
		return cfg, err
	}
	if err := parseEnvInt("RELAY_MAX_HOSTS_GLOBAL", &cfg.MaxHostsGlobal); err != nil {
		return cfg, err
	}
	if err := parseEnvSec("RELAY_WS_READ_TIMEOUT_SECONDS", &cfg.WSReadTimeout); err != nil {
		return cfg, err
	}
	if err := parseEnvSec("RELAY_WS_WRITE_WAIT_SECONDS", &cfg.WSWriteWait); err != nil {
		return cfg, err
	}
	if err := parseEnvSec("RELAY_WS_PING_INTERVAL_SECONDS", &cfg.WSPingInterval); err != nil {
		return cfg, err
	}

	if err := parseEnvMs("RELAY_DRAIN_PRE_DELAY_MS", &cfg.DrainPreDelay); err != nil {
		return cfg, err
	}
	if err := parseEnvInt("RELAY_DRAIN_BATCH_SIZE", &cfg.DrainBatchSize); err != nil {
		return cfg, err
	}
	if err := parseEnvMs("RELAY_DRAIN_BATCH_INTERVAL_MS", &cfg.DrainBatchInterval); err != nil {
		return cfg, err
	}
	if err := parseEnvMs("RELAY_DRAIN_TIMEOUT_MS", &cfg.DrainTimeout); err != nil {
		return cfg, err
	}

	cfg.RedisURL = strings.TrimSpace(os.Getenv("REDIS_URL"))

	cfg.MediaEndpoint = strings.TrimRight(strings.TrimSpace(os.Getenv("RELAY_MEDIA_ENDPOINT")), "/")
	cfg.MediaPublicEndpoint = strings.TrimRight(strings.TrimSpace(os.Getenv("RELAY_MEDIA_PUBLIC_ENDPOINT")), "/")
	cfg.MediaBucket = strings.TrimSpace(os.Getenv("RELAY_MEDIA_BUCKET"))
	if v := strings.TrimSpace(os.Getenv("RELAY_MEDIA_REGION")); v != "" {
		cfg.MediaRegion = v
	}
	cfg.MediaAccessKey = strings.TrimSpace(os.Getenv("RELAY_MEDIA_ACCESS_KEY"))
	cfg.MediaSecretKey = strings.TrimSpace(os.Getenv("RELAY_MEDIA_SECRET_KEY"))
	if v := strings.TrimSpace(os.Getenv("RELAY_MEDIA_FORCE_PATH_STYLE")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return cfg, fmt.Errorf("invalid RELAY_MEDIA_FORCE_PATH_STYLE: %w", err)
		}
		cfg.MediaForcePathStyle = b
	}
	if err := parseEnvSec("RELAY_MEDIA_PRESIGN_TTL_SECONDS", &cfg.MediaPresignTTL); err != nil {
		return cfg, err
	}

	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func Default() Config {
	host, _ := os.Hostname()
	if host == "" {
		host = "relay"
	}
	var suffix [4]byte
	_, _ = rand.Read(suffix[:])
	return Config{
		ListenAddr:          DefaultListenAddr,
		NodeID:              fmt.Sprintf("%s-%s", host, hex.EncodeToString(suffix[:])),
		LogLevel:            "info",
		Brand:               BrandDFCode,
		CORSOrigins:         "*",
		AuthMode:            AuthModeLegacyGuard,
		AdminBaseURL:        DefaultAdminBaseURL,
		AdminAudience:       DefaultAdminAudience,
		JWKSRefreshInterval: time.Duration(DefaultJWKSRefreshSeconds) * time.Second,
		AdminMaxQPS:         DefaultAdminMaxQPS,
		AdminMaxConcurrency: DefaultAdminMaxConcurrency,
		AdminTimeout:        time.Duration(DefaultAdminTimeoutMs) * time.Millisecond,
		AdminCBThreshold:    DefaultAdminCBThreshold,
		AdminCBOpenDuration: time.Duration(DefaultAdminCBOpenSeconds) * time.Second,
		TicketTTL:           time.Duration(DefaultTicketTTLSeconds) * time.Second,
		TicketGraceWindow:   time.Duration(DefaultTicketGraceSeconds) * time.Second,
		GraceRenewalTTL:     time.Duration(DefaultGraceRenewalSeconds) * time.Second,
		MaxFrameBytes:       DefaultMaxFrameBytes,
		MaxMediaBytes:       DefaultMaxMediaBytes,
		MaxQueueFrames:      DefaultMaxQueueFrames,
		MaxQueueBytes:       DefaultMaxQueueBytes,
		MaxHostsPerUser:     DefaultMaxHostsPerUser,
		MaxMobilesHost:      DefaultMaxMobilesPerHost,
		MaxHostsGlobal:      DefaultMaxHostsGlobal,
		WSReadTimeout:       time.Duration(DefaultWSReadTimeoutSeconds) * time.Second,
		WSWriteWait:         time.Duration(DefaultWSWriteWaitSeconds) * time.Second,
		WSPingInterval:      time.Duration(DefaultWSPingIntervalSec) * time.Second,
		DrainPreDelay:       time.Duration(DefaultDrainPreDelayMs) * time.Millisecond,
		DrainBatchSize:      DefaultDrainBatchSize,
		DrainBatchInterval:  time.Duration(DefaultDrainBatchIntervalMs) * time.Millisecond,
		DrainTimeout:        time.Duration(DefaultDrainTimeoutMs) * time.Millisecond,
		MediaRegion:         "us-east-1",
		MediaForcePathStyle: true,
		MediaPresignTTL:     time.Duration(DefaultMediaPresignTTLSec) * time.Second,
	}
}

func (c Config) EffectiveJWKSURL() string {
	if strings.TrimSpace(c.AdminJWKSURL) != "" {
		return strings.TrimSpace(c.AdminJWKSURL)
	}
	if c.AuthMode == AuthModeHybrid || c.AuthMode == AuthModeJWKSOnly {
		return strings.TrimRight(c.AdminBaseURL, "/") + "/.well-known/jwks.json"
	}
	return ""
}

func (c Config) EffectiveIssuer() string {
	if strings.TrimSpace(c.AdminIssuer) != "" {
		return strings.TrimRight(strings.TrimSpace(c.AdminIssuer), "/")
	}
	return strings.TrimRight(c.AdminBaseURL, "/")
}

func (c Config) BrandDisplayName() string {
	if c.Brand == BrandSayreason {
		return "Sayreason"
	}
	return "DFCode"
}

func (c Config) ServiceName() string {
	if c.Brand == BrandSayreason {
		return "sayreason-relay"
	}
	return "dfcode-relay"
}

func (c Config) Validate() error {
	if c.Brand != BrandDFCode && c.Brand != BrandSayreason {
		return fmt.Errorf("SAYREASON_BRAND/RELAY_BRAND must be 'dfcode' or 'sayreason'")
	}
	if c.AuthMode != AuthModeLegacyGuard && c.AuthMode != AuthModeHybrid && c.AuthMode != AuthModeJWKSOnly {
		return fmt.Errorf("RELAY_AUTH_MODE/AUTH_MODE must be 'legacy_guard', 'hybrid', or 'jwks_only'")
	}
	if c.AdminMaxQPS <= 0 {
		return fmt.Errorf("ADMIN_MAX_QPS must be > 0")
	}
	if c.AdminMaxConcurrency <= 0 {
		return fmt.Errorf("ADMIN_MAX_CONCURRENCY must be > 0")
	}
	if c.TicketTTL <= 0 {
		return fmt.Errorf("RELAY_TICKET_TTL_SECONDS must be > 0")
	}
	if c.MaxFrameBytes < 1024 {
		return fmt.Errorf("RELAY_MAX_FRAME_BYTES must be >= 1024")
	}
	if c.MaxMediaBytes < 1024 {
		return fmt.Errorf("RELAY_MAX_MEDIA_BYTES must be >= 1024")
	}
	if c.MaxQueueFrames <= 0 || c.MaxQueueBytes < 1024 {
		return fmt.Errorf("outbound queue limits must be positive")
	}
	if c.MaxHostsPerUser <= 0 || c.MaxMobilesHost <= 0 || c.MaxHostsGlobal <= 0 {
		return fmt.Errorf("connection cap limits must be > 0")
	}
	if c.DrainBatchSize <= 0 {
		return fmt.Errorf("RELAY_DRAIN_BATCH_SIZE must be > 0")
	}
	if c.PolicyStateFile != "" {
		if !filepath.IsAbs(c.PolicyStateFile) || c.EffectiveIssuer() == "" {
			return fmt.Errorf("RELAY_POLICY_STATE_FILE requires an absolute path and Admin issuer")
		}
	}
	return nil
}

func (c Config) MediaConfigured() bool {
	return c.MediaEndpoint != "" && c.MediaBucket != "" && c.MediaAccessKey != "" && c.MediaSecretKey != ""
}

func parseEnvInt(key string, dst *int) error {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", key, err)
	}
	*dst = n
	return nil
}

func parseEnvInt64(key string, dst *int64) error {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", key, err)
	}
	*dst = n
	return nil
}

func parseEnvFloat(key string, dst *float64) error {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return nil
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", key, err)
	}
	*dst = n
	return nil
}

func parseEnvSec(key string, dst *time.Duration) error {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", key, err)
	}
	*dst = time.Duration(n) * time.Second
	return nil
}

func parseEnvMs(key string, dst *time.Duration) error {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", key, err)
	}
	*dst = time.Duration(n) * time.Millisecond
	return nil
}
