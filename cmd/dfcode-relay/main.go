package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/auth"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/broker"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/config"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/hub"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/media"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/server"
)

var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		svc := "dfcode-relay"
		if os.Getenv("SAYREASON_BRAND") == config.BrandSayreason || os.Getenv("RELAY_BRAND") == config.BrandSayreason {
			svc = "sayreason-relay"
		}
		fmt.Printf("%s %s\n", svc, version)
		return
	}

	cfg, err := config.LoadFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}

	logger := newLogger(cfg.LogLevel)
	slog.SetDefault(logger)

	signer, err := auth.NewSigner(auth.SignerOptions{
		Brand:       cfg.Brand,
		SeedHex:     cfg.Ed25519SeedHex,
		SeedFile:    cfg.Ed25519SeedFile,
		PrevPubKeys: cfg.Ed25519PrevPubHex,
		ShardSecret: cfg.ShardSecret,
	})
	if err != nil {
		logger.Error("failed to initialize Ed25519 signer", "err", err)
		os.Exit(1)
	}
	if signer.Ephemeral() {
		logger.Warn("using auto-generated ephemeral Ed25519 keypair (set RELAY_ED25519_SEED_HEX or RELAY_ED25519_SEED_FILE in production)", "kid", signer.KeyID())
	} else {
		logger.Info("loaded persistent Ed25519 keypair", "kid", signer.KeyID())
	}

	revocations := auth.NewRevocationStore(cfg.TicketTTL+cfg.TicketGraceWindow, nil)
	if cfg.PolicyStateFile != "" {
		if err := revocations.AttachPolicyStateFile(cfg.PolicyStateFile); err != nil {
			logger.Error("failed to initialize persistent policy state file", "path", cfg.PolicyStateFile, "err", err)
			os.Exit(1)
		}
		logger.Info("loaded persistent policy state file", "path", cfg.PolicyStateFile)
	}
	guard := auth.NewAdminGuard(auth.AdminGuardOptions{
		AdminBaseURL:   cfg.AdminBaseURL,
		MaxQPS:         cfg.AdminMaxQPS,
		MaxBurst:       cfg.AdminMaxBurst,
		MaxConcurrency: cfg.AdminMaxConcurrency,
		Timeout:        cfg.AdminTimeout,
		CBThreshold:    cfg.AdminCBThreshold,
		CBOpenDuration: cfg.AdminCBOpenDuration,
	})

	var jwksVerifier *auth.JWKSVerifier
	if jwksURL := cfg.EffectiveJWKSURL(); jwksURL != "" {
		v, err := auth.NewJWKSVerifier(auth.JWKSVerifierOptions{
			JWKSURL:  jwksURL,
			Issuer:   cfg.EffectiveIssuer(),
			Audience: cfg.AdminAudience,
			CacheTTL: cfg.JWKSRefreshInterval,
		})
		if err != nil {
			logger.Error("failed to initialize Admin JWKS verifier", "err", err)
			os.Exit(1)
		}
		jwksVerifier = v
		logger.Info("Admin JWKS verifier enabled", "jwksUrl", jwksURL, "issuer", cfg.EffectiveIssuer(), "audience", cfg.AdminAudience)
	}

	var brk broker.Broker
	if cfg.RedisURL != "" {
		rb, err := broker.NewRedisBroker(cfg.NodeID, cfg.RedisURL)
		if err != nil {
			logger.Error("failed to connect Redis broker", "err", err)
			os.Exit(1)
		}
		brk = rb
		logger.Info("initialized Redis broker", "nodeId", cfg.NodeID)
	} else {
		brk = broker.NewMemoryBroker(cfg.NodeID)
		logger.Info("initialized in-memory broker", "nodeId", cfg.NodeID)
	}
	defer func() { _ = brk.Close() }()

	var presigner *media.Presigner
	if cfg.MediaConfigured() {
		p, err := media.NewPresigner(media.PresignerOptions{
			Endpoint:       cfg.MediaEndpoint,
			PublicEndpoint: cfg.MediaPublicEndpoint,
			Bucket:         cfg.MediaBucket,
			Region:         cfg.MediaRegion,
			AccessKey:      cfg.MediaAccessKey,
			SecretKey:      cfg.MediaSecretKey,
			ForcePathStyle: cfg.MediaForcePathStyle,
			MaxBytes:       cfg.MaxMediaBytes,
			PresignTTL:     cfg.MediaPresignTTL,
		})
		if err != nil {
			logger.Error("failed to initialize media presigner", "err", err)
			os.Exit(1)
		}
		presigner = p
		logger.Info("media S3 SigV4 presigner enabled", "bucket", cfg.MediaBucket, "region", cfg.MediaRegion)
	}

	h := hub.New(hub.Options{
		BrandDisplayName:   cfg.BrandDisplayName(),
		MaxHostsPerUser:    cfg.MaxHostsPerUser,
		MaxMobilesPerHost:  cfg.MaxMobilesHost,
		MaxHostsGlobal:     cfg.MaxHostsGlobal,
		DrainBatchSize:     cfg.DrainBatchSize,
		DrainBatchInterval: cfg.DrainBatchInterval,
		Signer:             signer,
		Revocations:        revocations,
		Broker:             brk,
		Logger:             logger,
		PeerConfig: hub.PeerConfig{
			MaxFrameBytes:  cfg.MaxFrameBytes,
			MaxQueueFrames: cfg.MaxQueueFrames,
			MaxQueueBytes:  cfg.MaxQueueBytes,
			ReadTimeout:    cfg.WSReadTimeout,
			WriteWait:      cfg.WSWriteWait,
			PingInterval:   cfg.WSPingInterval,
		},
	})
	defer h.Close()

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()

	if err := h.StartBrokerSubscription(runCtx); err != nil {
		logger.Error("failed to start broker subscription", "err", err)
		os.Exit(1)
	}

	srv := server.New(server.Dependencies{
		Config:      cfg,
		Signer:      signer,
		Revocations: revocations,
		Guard:       guard,
		JWKS:        jwksVerifier,
		Broker:      brk,
		Hub:         h,
		Presigner:   presigner,
		Logger:      logger,
	})

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info(cfg.ServiceName()+" listening",
			"version", version,
			"brand", cfg.Brand,
			"authMode", cfg.AuthMode,
			"addr", cfg.ListenAddr,
			"nodeId", cfg.NodeID,
			"adminBaseUrl", cfg.AdminBaseURL,
			"maxFrameBytes", cfg.MaxFrameBytes,
		)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("http server failed", "err", err)
			os.Exit(1)
		}
	case sig := <-sigCh:
		logger.Info("received shutdown signal, initiating graceful drain", "signal", sig.String())
		drainCtx, cancelDrain := context.WithTimeout(context.Background(), cfg.DrainPreDelay+cfg.DrainTimeout)
		drained := srv.GracefulDrain(drainCtx)
		cancelDrain()
		logger.Info("graceful drain finished", "drainedConnections", drained)

		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Warn("http server shutdown error", "err", err)
		}
		cancelShutdown()
		cancelRun()
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}
