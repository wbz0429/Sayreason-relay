package auth

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSignerSignVerifyAndGrace(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	seed := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(seed)

	signer, err := NewSigner(SignerOptions{
		SeedHex:     hex.EncodeToString(seed),
		ShardSecret: "test-shard-secret",
		NowFunc:     func() time.Time { return now },
		RandFloatFunc: func() float64 {
			return 0.5 // midpoint -> 0.45 + 0.10 = 0.55
		},
	})
	if err != nil {
		t.Fatalf("NewSigner failed: %v", err)
	}
	if signer.Ephemeral() {
		t.Fatal("expected non-ephemeral signer")
	}

	ttl := 4 * time.Hour
	tok, expMs, renewAfterMs, err := signer.Sign(TicketClaims{
		Sub:  "user_abc",
		Emp:  "EMP001",
		Org:  "org_1",
		Dev:  "dev_123",
		Role: "mobile",
		AG:   3,
		Name: "Alice",
	}, ttl)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	// Verify JWT header fields
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT parts, got %d", len(parts))
	}
	hdrBytes, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var hdr map[string]string
	_ = json.Unmarshal(hdrBytes, &hdr)
	if hdr["alg"] != "EdDSA" || hdr["typ"] != "dfcode-relay+jwt" {
		t.Fatalf("unexpected JWT header: %+v", hdr)
	}

	// Verify renewAfter is inside [45%, 65%] of TTL (specifically 55% with RandFloat=0.5)
	expectedRenew := now.UnixMilli() + int64(float64(ttl.Milliseconds())*0.55)
	if renewAfterMs != expectedRenew {
		t.Fatalf("renewAfter mismatch: got %d want %d", renewAfterMs, expectedRenew)
	}
	if expMs != now.Add(ttl).Unix()*1000 {
		t.Fatalf("expiresAt mismatch: got %d", expMs)
	}

	// Verify shardKey = first 8 lowercase hex chars of HMAC-SHA256(shardSecret, userId)
	mac := hmac.New(sha256.New, []byte("test-shard-secret"))
	mac.Write([]byte("user_abc"))
	wantShard := hex.EncodeToString(mac.Sum(nil)[:4])
	if got := signer.ShardKey("user_abc"); got != wantShard || len(got) != 8 {
		t.Fatalf("shardKey mismatch: got %q want %q", got, wantShard)
	}

	// Offline verify succeeds
	claims, err := signer.Verify(tok)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if claims.Sub != "user_abc" || claims.Emp != "EMP001" || claims.Org != "org_1" ||
		claims.Dev != "dev_123" || claims.Role != "mobile" || claims.AG != 3 || claims.Name != "Alice" || claims.JTI == "" {
		t.Fatalf("claims mismatch: %+v", claims)
	}

	// Tampering payload must fail verification
	tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"evil","role":"mobile","exp":9999999999}`))
	if _, err := signer.Verify(parts[0] + "." + tamperedPayload + "." + parts[2]); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("expected ErrTokenInvalid for tampered token, got %v", err)
	}

	// Advance clock past expiry by 1h -> strict Verify fails, 2h VerifyWithGrace succeeds
	now = now.Add(ttl + time.Hour)
	if _, err := signer.Verify(tok); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
	if _, err := signer.VerifyWithGrace(tok, 2*time.Hour); err != nil {
		t.Fatalf("expected VerifyWithGrace within 2h to succeed, got %v", err)
	}

	// Advance clock past 2h grace -> VerifyWithGrace fails
	now = now.Add(2 * time.Hour)
	if _, err := signer.VerifyWithGrace(tok, 2*time.Hour); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired past grace window, got %v", err)
	}
}

func TestSignerSeedFileAndKeyRotation(t *testing.T) {
	dir := t.TempDir()
	seed1 := make([]byte, ed25519.SeedSize)
	seed2 := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(seed1)
	_, _ = rand.Read(seed2)

	seedFile := filepath.Join(dir, "seed.hex")
	if err := os.WriteFile(seedFile, []byte(hex.EncodeToString(seed1)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	s1, err := NewSigner(SignerOptions{SeedFile: seedFile})
	if err != nil {
		t.Fatalf("NewSigner from file failed: %v", err)
	}
	tokFromOldKey, _, _, err := s1.Sign(TicketClaims{Sub: "u1", Role: "host"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Rotated signer includes old pubkey in PrevPubKeys
	s2, err := NewSigner(SignerOptions{
		SeedHex:     hex.EncodeToString(seed2),
		PrevPubKeys: []string{s1.PublicKeyHex()},
	})
	if err != nil {
		t.Fatalf("rotated NewSigner failed: %v", err)
	}
	claims, err := s2.Verify(tokFromOldKey)
	if err != nil || claims.Sub != "u1" {
		t.Fatalf("expected rotated signer to verify token from previous key, err=%v", err)
	}
}
